from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import time
from collections import Counter
from collections.abc import Awaitable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TypeVar
from uuid import uuid4

import httpx
import polars as pl

from beesint_threat_report.cache.store import cache_key, get_or_fetch
from beesint_threat_report.config import Settings, load_settings, resolve_base_path, resolve_storage_options
from beesint_threat_report.extract import (
    breachdirectory,
    epss,
    feodo,
    greynoise,
    hibp,
    kev,
    nvd,
    openphish,
    ransomware_live,
    shodan_internetdb,
    spamhaus_drop,
    threatfox,
    urlhaus,
)
from beesint_threat_report.load.json_writer import build_report_payload, write_report_json
from beesint_threat_report.load.mitre_attack_map import mitre_technique_ids
from beesint_threat_report.load.parquet_writer import write_historical_parquet
from beesint_threat_report.load.pdf_context import (
    build_breach_items,
    build_c2_items,
    build_malicious_url_items,
    build_pdf_context,
)
from beesint_threat_report.load.pdf_renderer import render_html, render_pdf
from beesint_threat_report.publish.telemetry import log_run_summary, sentry_breadcrumb_run_step
from beesint_threat_report.publish.webhook import publish_status
from beesint_threat_report.transform import dedup, diffing, geoloc, mttk, ranking
from beesint_threat_report.transform import kpis as kpis_module
from beesint_threat_report.transform.openphish_merge import merge_openphish_urls
from beesint_threat_report.transform.ransomware import build_group_aggregates, build_sector_breakdown
from beesint_threat_report.transform.threatfox import merge_threatfox_ip_iocs
from beesint_threat_report.validate.frames import (
    validate_cve_frame,
    validate_feodo_frame,
    validate_ip_threat_frame,
    validate_kev_frame,
    validate_urlhaus_frame,
)
from beesint_threat_report.validate.schemas import (
    BreachEntry,
    EpssScore,
    FeodoIpRecord,
    GreyNoiseClassification,
    KevEntry,
    NvdCveRecord,
    OpenPhishEntry,
    RansomwareGroup,
    RansomwarePost,
    ShodanInternetDbRecord,
    SpamhausRange,
    ThreatFoxIoc,
    UrlhausEntry,
    validate_batch,
)

logger = logging.getLogger("beesint_threat_report.orchestrate")  # __name__ vaut "__main__" avec python -m
T = TypeVar("T")

_CVE_EMPTY_SCHEMA = {
    "cve_id": pl.Utf8,
    "published_date": pl.Datetime,
    "cvss_v3_score": pl.Float64,
    "cvss_v3_severity": pl.Utf8,
    "cvss_source": pl.Utf8,
    "vendor": pl.Utf8,
    "cwe_ids": pl.List(pl.Utf8),
    "description": pl.Utf8,
}
_KEV_EMPTY_SCHEMA = {
    "cve_id": pl.Utf8,
    "date_added": pl.Datetime,
    "due_date": pl.Datetime,
    "known_ransomware_campaign_use": pl.Utf8,
    "vendor_project": pl.Utf8,
    "product": pl.Utf8,
    "vulnerability_name": pl.Utf8,
    "short_description": pl.Utf8,
}
_FEODO_EMPTY_SCHEMA = {
    "ip_address": pl.Utf8,
    "status": pl.Utf8,
    "malware": pl.Utf8,
    "first_seen": pl.Datetime,
    "last_online": pl.Datetime,
    "country": pl.Utf8,
}
_URLHAUS_EMPTY_SCHEMA = {
    "url": pl.Utf8,
    "url_status": pl.Utf8,
    "date_added": pl.Datetime,
    "threat": pl.Utf8,
    "tags": pl.List(pl.Utf8),
}
# Cut plus large que le top-10 IP (table/carte) réservé au seul breakdown ASN — le géoloc
# ip-api.com reste borné (pas le feed complet) pour la même discipline de coût que
# Shodan/Spamhaus/GreyNoise, tout en donnant un signal de distribution ASN réel plutôt que 10
# lignes à count=1 chacune.
_ASN_BREAKDOWN_TOP_N = 60
RANSOMWARE_HISTORY_WEEKS = 12


def _records_to_frame(records: list, schema: dict) -> pl.DataFrame:
    if not records:
        return pl.DataFrame(schema=schema)
    rows = [r.model_dump() for r in records]
    # infer_schema_length=None : par défaut polars devine les types sur les 100 premières lignes,
    # un champ vide jusque-là puis rempli (ex. "vendor") faisait échouer toute la source.
    df = pl.DataFrame(rows, infer_schema_length=None).select(list(schema.keys()))
    # colonne optionnelle (ex. "vendor") a None sur TOUTES les lignes du batch -> polars
    # infere Null au lieu du dtype declare (Utf8), et le schema pandera strict
    # (validate_cve_frame etc.) rejette ensuite "expected String, got Null". Cast cible
    # uniquement ces colonnes-la : un cast sur .select() entier ecraserait aussi le dtype
    # Datetime(tz=UTC) deja correctement infere par polars depuis les valeurs (schema dict
    # ici ne declare pas la tz -> regression constatee : cast(pl.Datetime) forcait tz=None).
    null_cols = [c for c, dt in zip(df.columns, df.dtypes) if dt == pl.Null or dt == pl.List(pl.Null)]
    if null_cols:
        df = df.with_columns([pl.col(c).cast(schema[c]) for c in null_cols])
    return df


async def _fetch_geo_wrapped(client: httpx.AsyncClient, ip_records: list[FeodoIpRecord], batch_url: str) -> list[dict]:
    # cache.get_or_fetch attend list[dict] — le dict {ip: {...}} de geoloc est enveloppé
    # dans une liste à un élément pour respecter ce contrat générique.
    geo = await geoloc.enrich_ips_geoloc(client, ip_records, batch_url)
    return [geo]


def _read_json(base_path: str, storage_options: dict | None, relative_path: str):
    path = f"{base_path}/{relative_path}"
    if storage_options is None:
        p = Path(path)
        if not p.exists():
            return None
        return json.loads(p.read_text(encoding="utf-8"))
    import fsspec

    fs = fsspec.filesystem("s3", **storage_options)
    try:
        with fs.open(path, "r") as fh:
            return json.load(fh)
    except FileNotFoundError:
        # Objet absent (cold start) uniquement. Toute autre erreur S3 remonte : la traiter comme
        # "absent" faisait réécrire runs/index.json avec une seule entrée, historique perdu.
        return None


def _write_json(base_path: str, storage_options: dict | None, relative_path: str, payload) -> None:
    path = f"{base_path}/{relative_path}"
    body = json.dumps(payload)
    if storage_options is None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(body, encoding="utf-8")
        return
    import fsspec

    fs = fsspec.filesystem("s3", **storage_options)
    with fs.open(path, "w") as fh:
        fh.write(body)


def _write_quarantine(
    base_path: str, storage_options: dict | None, source: str, run_id: str, rejected: list[dict], valid_count: int
) -> str:
    """Retourne le statut de la source : "failed:schema_drift" si 100% des items sont rejetés
    (format upstream changé — cf. renommage first_seen_utc ThreatFox, des semaines passées
    inaperçues en "ok" avec 0 IOC), sinon "ok"."""
    if not rejected:
        return "ok"
    drift = valid_count == 0
    # un seul objet S3 par source/run : un PUT par item (ancien quarantine/{source}/{run_id}/{index}.json)
    # = 12k PUTs séquentiels quand threatfox rejetait 100% de ses IOCs -> run tué au timeout 30 min.
    _write_json(base_path, storage_options, f"quarantine/{source}/{run_id}.json", rejected)
    if drift:
        logger.error("%s: 100%% des %d items rejetés par le schéma — format upstream changé ?", source, len(rejected))
    try:
        import sentry_sdk

        # un seul message agrege par source/run — un capture_message par item rejete
        # produisait des milliers d'events Sentry en un seul run des qu'une source
        # rejetait massivement (cf. bug threatfox ci-dessus, ~5000 items en un run).
        sentry_sdk.capture_message(
            f"quarantine: {source} {len(rejected)} item(s) invalide(s) (run {run_id})",
            level="error" if drift else "warning",
        )
    except Exception:
        pass
    return "failed:schema_drift" if drift else "ok"


async def _run_nvd_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    period_start,
    period_end,
    base_path: str,
    storage_options: dict | None,
) -> tuple[pl.DataFrame, str]:
    try:
        # granularité jour (pas microseconde) — period_end dérive de datetime.now() à
        # chaque run, une clé au timestamp exact ne matcherait jamais deux runs successifs
        # et rendrait le cache inopérant (cf. test d'acceptation 2 "cache chaud").
        key = cache_key(
            "nvd_all",
            {
                "period_end_date": period_end.date().isoformat(),
                "window_days": settings.report_window_days,
                "max_results": settings.max_results_nvd,
            },
        )
        raw = await get_or_fetch(
            key,
            lambda: nvd.fetch_cves(
                client,
                period_start,
                period_end,
                settings.nvd_api_key,
                settings.max_results_nvd,
                settings.nvd_base_url,
            ),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, NvdCveRecord, source="nvd", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "nvd", run_id, rejected, len(valid))
        deduped = dedup.dedup_cves(valid)
        df = _records_to_frame(deduped, _CVE_EMPTY_SCHEMA)
        if df.height:
            df = validate_cve_frame(df)

        return df, status
    except Exception:
        logger.exception("nvd: échec de la source, run continue en dégradé")
        return pl.DataFrame(schema=_CVE_EMPTY_SCHEMA), "failed"


_KEV_HISTORY_WEEKS = 12


async def _run_kev_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    period_start,
    period_end,
    base_path: str,
    storage_options: dict | None,
    weekly_out: list[int] | None = None,
) -> tuple[pl.DataFrame, str]:
    try:
        key = cache_key("kev", {"feed_url": settings.kev_feed_url})
        raw = await get_or_fetch(
            key,
            lambda: kev.fetch_kev_feed(client, settings.kev_feed_url),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, KevEntry, source="kev", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "kev", run_id, rejected, len(valid))
        deduped = dedup.dedup_kev(valid)
        # Historique compté sur tout le catalogue, avant de ne garder que la période.
        if weekly_out is not None:
            weekly_out.extend(kev.weekly_added(deduped, period_end, _KEV_HISTORY_WEEKS))
        new_entries = kev.filter_new_entries(deduped, period_start, period_end)
        if len(new_entries) > settings.max_results_kev:
            logger.warning("kev: cap MAX_RESULTS_KEV=%s atteint, résultats tronqués", settings.max_results_kev)
            new_entries = new_entries[: settings.max_results_kev]
        df = _records_to_frame(new_entries, _KEV_EMPTY_SCHEMA)
        if df.height:
            df = validate_kev_frame(df)
        return df, status
    except Exception:
        logger.exception("kev: échec de la source, run continue en dégradé")
        return pl.DataFrame(schema=_KEV_EMPTY_SCHEMA), "failed"


async def _run_feodo_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    manifest: dict | None,
    base_path: str,
    storage_options: dict | None,
) -> tuple[pl.DataFrame, str]:
    try:
        key = cache_key("feodo", {"feed_url": settings.feodo_feed_url})
        raw = await get_or_fetch(
            key,
            lambda: feodo.fetch_feodo_snapshot(client, settings.feodo_feed_url),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, FeodoIpRecord, source="feodo", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "feodo", run_id, rejected, len(valid))
        deduped = dedup.dedup_feodo(valid)
        df = _records_to_frame(deduped, _FEODO_EMPTY_SCHEMA)
        if df.height:
            df = validate_feodo_frame(df.with_columns(pl.lit(None, dtype=pl.Boolean).alias("is_new")))
            previous = diffing.load_previous_snapshot(manifest, "feodo", settings)
            df = diffing.diff_snapshots(df, previous, "ip_address")
        return df, status
    except Exception:
        logger.exception("feodo: échec de la source, run continue en dégradé")
        return pl.DataFrame(schema=_FEODO_EMPTY_SCHEMA), "failed"


def _process_urlhaus(
    raw: list[dict],
    settings: Settings,
    run_id: str,
    manifest: dict | None,
    base_path: str,
    storage_options: dict | None,
) -> tuple[pl.DataFrame, str]:
    logger.info("urlhaus: statuts reçus %s", dict(Counter(item.get("url_status") for item in raw)))
    valid, rejected = validate_batch(raw, UrlhausEntry, source="urlhaus", run_id=run_id)
    status = _write_quarantine(base_path, storage_options, "urlhaus", run_id, rejected, len(valid))
    deduped = dedup.dedup_urlhaus(valid)
    df = _records_to_frame(deduped, _URLHAUS_EMPTY_SCHEMA)
    if df.height:
        df = validate_urlhaus_frame(df.with_columns(pl.lit(None, dtype=pl.Boolean).alias("is_new")))
        previous = diffing.load_previous_snapshot(manifest, "urlhaus", settings)
        df = diffing.diff_snapshots(df, previous, "url")
    return df, status


async def _run_urlhaus_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    manifest: dict | None,
    base_path: str,
    storage_options: dict | None,
) -> tuple[pl.DataFrame, str]:
    if not settings.threatfox_auth_key:  # une seule clé abuse.ch pour ThreatFox et URLhaus
        return pl.DataFrame(schema=_URLHAUS_EMPTY_SCHEMA), "skipped:no_auth_key"
    try:
        key = cache_key("urlhaus", {"feed_url": settings.urlhaus_feed_url})  # gabarit sans la clé
        raw = await get_or_fetch(
            key,
            lambda: urlhaus.fetch_urlhaus_online(client, settings.urlhaus_feed_url, settings.threatfox_auth_key),
            settings.cache_dir,
            settings.force_refresh,
        )
        # Des centaines de milliers de lignes : dans un fil à part, sinon la boucle asynchrone est
        # bloquée et les requêtes des autres sources expirent.
        return await asyncio.to_thread(_process_urlhaus, raw, settings, run_id, manifest, base_path, storage_options)
    except urlhaus.UrlhausError as exc:
        logger.error("urlhaus: échec de la source (%s), run continue en dégradé", exc)
        return pl.DataFrame(schema=_URLHAUS_EMPTY_SCHEMA), f"failed:{exc}"
    except Exception:
        logger.exception("urlhaus: échec de la source, run continue en dégradé")
        return pl.DataFrame(schema=_URLHAUS_EMPTY_SCHEMA), "failed"


async def _run_threatfox_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    period_end,
    base_path: str,
    storage_options: dict | None,
) -> tuple[list[ThreatFoxIoc], str]:
    if not settings.threatfox_auth_key:
        return [], "skipped:no_auth_key"
    try:
        key = cache_key(
            "threatfox",
            {"period_end_date": period_end.date().isoformat(), "days": settings.report_window_days},
        )
        raw = await get_or_fetch(
            key,
            lambda: threatfox.fetch_threatfox(
                client, settings.threatfox_auth_key, settings.report_window_days, settings.threatfox_base_url
            ),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, ThreatFoxIoc, source="threatfox", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "threatfox", run_id, rejected, len(valid))
        return valid, status
    except threatfox.ThreatFoxAuthError:
        logger.warning("threatfox: Auth-Key invalide, étape ignorée")
        return [], "skipped:invalid_auth_key"
    except Exception:
        logger.exception("threatfox: échec de la source, run continue en dégradé")
        return [], "failed"


async def _run_shodan_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    ips: list[str],
    base_path: str,
    storage_options: dict | None,
) -> tuple[dict[str, dict], str]:
    """N'appelle Shodan InternetDB QUE sur `ips` — déjà réduit au top-N post rank_top_n_ips par
    l'appelant (run()), jamais sur le feed FeodoTracker complet non trié (CDC §"Data source
    integration rule")."""
    if not ips:
        return {}, "skipped:no_c2_ips"
    try:
        key = cache_key("shodan_internetdb", {"ips": sorted(ips)})
        raw = await get_or_fetch(
            key,
            lambda: shodan_internetdb.fetch_internetdb_for_ips(client, ips, settings.shodan_internetdb_base_url),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, ShodanInternetDbRecord, source="shodan_internetdb", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "shodan_internetdb", run_id, rejected, len(valid))
        return {r.ip: {"ports": r.ports, "vulns": r.vulns} for r in valid}, status
    except Exception:
        logger.exception("shodan_internetdb: échec de la source, run continue en dégradé")
        return {}, "failed"


async def _run_spamhaus_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    ips: list[str],
    base_path: str,
    storage_options: dict | None,
) -> tuple[set[str], str]:
    if not ips:
        return set(), "skipped:no_c2_ips"
    try:
        # clé stable (pas par IP) : DROP+EDROP se téléchargent une seule fois par run, pas une
        # fois par IP contrairement à Shodan/GreyNoise (cf. extract/spamhaus_drop.py).
        key = cache_key(
            "spamhaus_drop", {"drop_url": settings.spamhaus_drop_url, "edrop_url": settings.spamhaus_edrop_url}
        )
        raw = await get_or_fetch(
            key,
            lambda: spamhaus_drop.fetch_spamhaus_ranges(
                client, settings.spamhaus_drop_url, settings.spamhaus_edrop_url
            ),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, SpamhausRange, source="spamhaus_drop", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "spamhaus_drop", run_id, rejected, len(valid))
        confirmed = spamhaus_drop.match_ips_against_ranges(ips, [r.cidr for r in valid])
        return confirmed, status
    except Exception:
        logger.exception("spamhaus_drop: échec de la source, run continue en dégradé")
        return set(), "failed"


async def _run_greynoise_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    ips: list[str],
    base_path: str,
    storage_options: dict | None,
) -> tuple[dict[str, str], str]:
    if not settings.greynoise_api_key:
        return {}, "skipped:no_api_key"
    if not ips:
        return {}, "skipped:no_c2_ips"
    try:
        key = cache_key("greynoise", {"ips": sorted(ips)})
        raw = await get_or_fetch(
            key,
            lambda: greynoise.fetch_greynoise_classifications(
                client, ips, settings.greynoise_api_key, settings.greynoise_base_url
            ),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, GreyNoiseClassification, source="greynoise", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "greynoise", run_id, rejected, len(valid))
        return {r.ip: r.classification for r in valid}, status
    except Exception:
        logger.exception("greynoise: échec de la source, run continue en dégradé")
        return {}, "failed"


async def _run_openphish_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    period_end,
    base_path: str,
    storage_options: dict | None,
) -> tuple[list[OpenPhishEntry], str]:
    """Remplace _run_phishtank_source (PhishTank : inscriptions fermées, plus de clé obtenable).
    OpenPhish est un flux public gratuit, aucune clé requise — jamais "skipped:no_api_key"."""
    try:
        key = cache_key("openphish", {"period_end_date": period_end.date().isoformat()})
        raw = await get_or_fetch(
            key,
            lambda: openphish.fetch_openphish_feed(client, settings.openphish_feed_url),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, OpenPhishEntry, source="openphish", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "openphish", run_id, rejected, len(valid))
        return valid, status
    except Exception:
        logger.exception("openphish: échec de la source, run continue en dégradé")
        return [], "failed"


async def _run_ransomware_live_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    period_start,
    period_end,
    base_path: str,
    storage_options: dict | None,
) -> tuple[list[RansomwarePost], list[RansomwarePost], list[RansomwareGroup], str]:
    """Ransomware Watch — section indépendante (cf. CLAUDE.md exception à "toujours enrichir une
    entité existante", aucune entité trackée ne couvre ce sujet). posts.json est un dump complet
    (~20 Mo, ~30k lignes) sans filtre de date côté serveur : on filtre les dicts BRUTS par
    fenêtre AVANT validate_batch (ordre inversé par rapport à hibp/kev) — valider la totalité du
    dump pour n'en garder qu'une fraction serait un gâchis qui empirera avec sa croissance."""
    try:
        posts_key = cache_key("ransomware_live_posts", {"date": period_end.strftime("%Y-%m-%d")})
        raw_posts = await get_or_fetch(
            posts_key,
            lambda: ransomware_live.fetch_ransomware_posts(client, settings.ransomware_live_posts_url),
            settings.cache_dir,
            settings.force_refresh,
        )
        groups_key = cache_key("ransomware_live_groups", {"date": period_end.strftime("%Y-%m-%d")})
        raw_groups = await get_or_fetch(
            groups_key,
            lambda: ransomware_live.fetch_ransomware_groups(client, settings.ransomware_live_groups_url),
            settings.cache_dir,
            settings.force_refresh,
        )

        window_raw = ransomware_live.filter_posts_by_window(raw_posts, period_start, period_end)
        last_n_weeks_raw = ransomware_live.filter_posts_last_n_weeks(
            raw_posts, period_end, weeks=RANSOMWARE_HISTORY_WEEKS
        )

        posts_this_week, rejected_posts = validate_batch(
            window_raw, RansomwarePost, source="ransomware_live", run_id=run_id
        )
        posts_status = _write_quarantine(
            base_path, storage_options, "ransomware_live_posts", run_id, rejected_posts, len(posts_this_week)
        )
        posts_last_n_weeks, _ = validate_batch(
            last_n_weeks_raw, RansomwarePost, source="ransomware_live", run_id=run_id
        )
        groups, rejected_groups = validate_batch(raw_groups, RansomwareGroup, source="ransomware_live", run_id=run_id)
        groups_status = _write_quarantine(
            base_path, storage_options, "ransomware_live_groups", run_id, rejected_groups, len(groups)
        )

        status = posts_status if posts_status != "ok" else groups_status
        return posts_this_week, posts_last_n_weeks, groups, status
    except Exception:
        logger.exception("ransomware_live: échec de la source, run continue en dégradé")
        return [], [], [], "failed"


async def _run_hibp_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    period_start,
    period_end,
    base_path: str,
    storage_options: dict | None,
) -> tuple[list[BreachEntry], str]:
    """Breaches This Week (CDC Phase P5) — HaveIBeenPwned, gratuit sans clé. Même style
    list-based que ThreatFox/OpenPhish (pas de DataFrame, pas de dedup — HIBP "Name" est déjà
    unique par construction sur un même pull)."""
    try:
        key = cache_key("hibp", {"breaches_url": settings.hibp_breaches_url})
        raw = await get_or_fetch(
            key,
            lambda: hibp.fetch_hibp_breaches(client, settings.hibp_breaches_url),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, BreachEntry, source="hibp", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "hibp", run_id, rejected, len(valid))
        new_entries = hibp.filter_new_breaches(valid, period_start, period_end)
        return new_entries, status
    except Exception:
        logger.exception("hibp: échec de la source, run continue en dégradé")
        return [], "failed"


async def _run_breachdirectory_source(
    client: httpx.AsyncClient,
    settings: Settings,
    domain: str | None,
) -> tuple[int, str]:
    """Cross-check secondaire (CDC Phase P5) — appelé une seule fois sur le domaine de la breach
    la plus impactante du run ("spotlight"), jamais bloquant : pas de clé -> skip avant tout appel
    réseau (même convention que _run_greynoise_source/_run_shodan_source sans IP)."""
    if not settings.rapidapi_key:
        return 0, "skipped:no_api_key"
    if not domain:
        return 0, "skipped:no_breach_this_run"
    try:
        found = await breachdirectory.check_breachdirectory(client, domain, settings.rapidapi_key)
        return found, "ok"
    except breachdirectory.QuotaExceededError:
        return 0, "skipped:quota_exceeded"
    except Exception:
        logger.exception("breachdirectory: échec de la source, run continue en dégradé")
        return 0, "failed"


async def _run_epss_source(
    client: httpx.AsyncClient,
    settings: Settings,
    run_id: str,
    cve_ids: list[str],
    base_path: str,
    storage_options: dict | None,
) -> tuple[dict[str, dict], str]:
    """Interroge EPSS sur les CVE critiques et KEV de ce run (quelques centaines), jamais sur un
    feed complet."""
    if not cve_ids:
        return {}, "skipped:no_cve_this_run"
    try:
        key = cache_key("epss", {"cve_ids": sorted(cve_ids)})
        raw = await get_or_fetch(
            key,
            lambda: epss.fetch_epss_scores(client, cve_ids, settings.epss_base_url),
            settings.cache_dir,
            settings.force_refresh,
        )
        valid, rejected = validate_batch(raw, EpssScore, source="epss", run_id=run_id)
        status = _write_quarantine(base_path, storage_options, "epss", run_id, rejected, len(valid))
        return {r.cve_id: {"epss_score": r.epss_score, "epss_percentile": r.epss_percentile} for r in valid}, status
    except Exception:
        logger.exception("epss: échec de la source, run continue en dégradé")
        return {}, "failed"


def _build_top_cves(
    ranked_cve_df: pl.DataFrame, kev_df: pl.DataFrame, epss_by_id: dict[str, dict] | None = None
) -> list[dict]:
    if ranked_cve_df.height == 0:
        return []
    kev_by_id = {row["cve_id"]: row for row in kev_df.to_dicts()} if kev_df.height else {}
    epss_by_id = epss_by_id or {}
    result = []
    for row in ranked_cve_df.to_dicts():
        kev_row = kev_by_id.get(row["cve_id"])
        epss_row = epss_by_id.get(row["cve_id"])
        cwe_ids = row.get("cwe_ids") or []
        result.append(
            {
                "cve_id": row["cve_id"],
                "description": row.get("description"),
                # round() : évite un artefact d'affichage type "9.700000000000001" si une valeur a
                # transité par une opération flottante en amont (tri/agrégation Polars) plutôt que
                # d'arriver telle quelle depuis le JSON NVD.
                "cvss_score": round(v, 1) if (v := row.get("cvss_v3_score")) is not None else None,
                "severity": row.get("cvss_v3_severity"),
                "cvss_source": row.get("cvss_source"),
                "vendor": row.get("vendor"),
                "product": None,
                "cwe": cwe_ids[0] if cwe_ids else None,
                "is_kev": kev_row is not None,
                "is_ransomware": bool(kev_row and kev_row.get("known_ransomware_campaign_use") == "Known"),
                "published_date": row["published_date"].isoformat()
                if hasattr(row["published_date"], "isoformat")
                else row["published_date"],
                "kev_added_date": kev_row["date_added"].isoformat()
                if kev_row and hasattr(kev_row["date_added"], "isoformat")
                else None,
                "epss_score": epss_row["epss_score"] if epss_row else None,
                "epss_percentile": epss_row["epss_percentile"] if epss_row else None,
            }
        )
    return result


def _build_top_ips(
    ranked_feodo_df: pl.DataFrame,
    geo: dict[str, dict],
    shodan: dict[str, dict] | None = None,
    spamhaus_confirmed: set[str] | None = None,
    greynoise_classifications: dict[str, str] | None = None,
) -> list[dict]:
    if ranked_feodo_df.height == 0:
        return []
    shodan = shodan or {}
    spamhaus_confirmed = spamhaus_confirmed or set()
    greynoise_classifications = greynoise_classifications or {}
    result = []
    for row in ranked_feodo_df.to_dicts():
        ip = row["ip_address"]
        g = geo.get(ip, {})
        s = shodan.get(ip)
        result.append(
            {
                "ip": ip,
                "lat": g.get("lat"),
                "lon": g.get("lon"),
                "country": g.get("country") or row.get("country"),
                "city": g.get("city"),
                "asn": g.get("asn"),
                "malware": row.get("malware"),
                "source": row.get("source", "feodo"),
                "first_seen": row["first_seen"].isoformat()
                if hasattr(row["first_seen"], "isoformat")
                else row["first_seen"],
                "last_seen": row["last_online"].isoformat()
                if row.get("last_online") is not None and hasattr(row["last_online"], "isoformat")
                else None,
                # Enrichissement post rank_top_n_ips (Shodan InternetDB, Spamhaus DROP/EDROP,
                # GreyNoise) — jamais calculé sur le feed FeodoTracker complet, seulement sur ce
                # top-N déjà réduit (cf. CDC "Data source integration rule").
                "open_ports": s.get("ports", []) if s else [],
                "known_cves": s.get("vulns", []) if s else [],
                "shodan_has_data": s is not None,
                "confirmed_by_spamhaus": ip in spamhaus_confirmed,
                "greynoise_classification": greynoise_classifications.get(ip),
                "mitre_techniques": mitre_technique_ids(row.get("malware")),
            }
        )
    return result


# Version de la façon de compter. 2 = critiques/élevées toutes notations confondues, liens
# malveillants URLhaus + OpenPhish (fin 2026). À incrémenter à chaque changement de définition : une
# tendance n'est affichée que si les deux rapports comparés ont compté pareil.
COUNTING_VERSION = 3

_MIN_WINDOW_DAYS = 6
_MAX_WINDOW_DAYS = 35

# Sources dont dépend chaque chiffre du rapport : une source en panne rend le chiffre indisponible,
# pas égal à zéro.
_METRIC_SOURCES = {
    "cve": ("nvd",),
    "kev": ("kev",),
    "c2": ("feodo", "threatfox"),
    "malicious_url": ("urlhaus", "openphish"),
    "threatfox": ("threatfox",),
    "ransomware": ("ransomware_live",),
    "breaches": ("hibp",),
}


def _published_entries(index: list[dict]) -> list[tuple[datetime, dict]]:
    entries = []
    for entry in index:
        if entry.get("status") not in ("success", "partial"):
            continue
        try:
            entries.append((datetime.fromisoformat(entry["period_end"]), entry))
        except (KeyError, TypeError, ValueError):
            continue
    return entries


def _resolve_period_start(index: list[dict], period_end: datetime, default_days: int) -> datetime:
    """Reprend là où le dernier rapport s'est arrêté : une semaine sans run (panne, cron coupé) ne
    laisse plus de trou. Bornes : au moins 6 jours (un run de test en milieu de semaine ne raccourcit
    pas le suivant), au plus 35."""
    ends = [end for end, _ in _published_entries(index) if (period_end - end) >= timedelta(days=_MIN_WINDOW_DAYS)]
    if not ends:
        return period_end - timedelta(days=default_days)
    earliest = period_end - timedelta(days=_MAX_WINDOW_DAYS)
    if max(ends) < earliest:
        logger.warning("fenêtre: dernier rapport trop ancien, limitée à %d jours", _MAX_WINDOW_DAYS)
        return earliest
    return max(ends)


def _previous_weekly_entry(index: list[dict], period_end: datetime) -> dict | None:
    """Rapport d'il y a une semaine (6 à 8 jours), seul point de comparaison honnête pour une
    tendance. Le manifest, lui, décrit le dernier run quel que soit son âge."""
    week = timedelta(days=7)
    candidates = [
        (abs((period_end - end) - week), entry)
        for end, entry in _published_entries(index)
        if abs((period_end - end) - week) <= timedelta(days=1)
    ]
    return min(candidates, key=lambda c: c[0])[1] if candidates else None


def _untrusted_trends(
    sources_status: dict[str, str], previous_entry: dict | None, period_start: datetime, period_end: datetime
) -> frozenset[str]:
    if previous_entry is None:
        return frozenset(_METRIC_SOURCES)
    previous_status = previous_entry.get("sources_status") or {}
    untrusted = {
        metric
        for metric, sources in _METRIC_SOURCES.items()
        if any(
            (sources_status.get(s) == "ok") != (previous_status.get(s) == "ok")
            or str(sources_status.get(s)).startswith("failed")
            for s in sources
        )
    }
    if previous_entry.get("counting_version") != COUNTING_VERSION:
        untrusted |= {"cve", "malicious_url", "c2"}
    # Compteurs "sur la période" : comparables seulement entre deux périodes de même longueur.
    try:
        previous_length = datetime.fromisoformat(previous_entry["period_end"]) - datetime.fromisoformat(
            previous_entry["period_start"]
        )
        same_length = abs(previous_length - (period_end - period_start)) <= timedelta(days=1)
    except (KeyError, TypeError, ValueError):
        same_length = False
    if not same_length:
        untrusted |= {"cve", "kev", "ransomware", "breaches"}
    return frozenset(untrusted)


def _unavailable_metrics(sources_status: dict[str, str]) -> list[str]:
    """Chiffres à afficher "N/A" : toutes leurs sources manquent (échec ou clé absente)."""
    return sorted(
        metric for metric, sources in _METRIC_SOURCES.items() if all(sources_status.get(s) != "ok" for s in sources)
    )


def _store_report_file(
    local_path: Path, relative_path: str, content_type: str, base_path: str, storage_options: dict | None
) -> str:
    """Range un fichier rendu à côté des autres rapports (disque ou S3) et rend sa clé."""
    if storage_options is None:
        final_path = Path(base_path) / relative_path
        final_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.replace(final_path)
        return str(final_path)
    import fsspec

    remote_path = f"{base_path}/{relative_path}"
    fsspec.filesystem("s3", **storage_options).put_file(str(local_path), remote_path, ContentType=content_type)
    local_path.unlink(missing_ok=True)
    return remote_path


def _drop_keyed_url_breadcrumb(crumb: dict, _hint: dict) -> dict | None:
    return None if "/files/exports/" in str(crumb.get("data") or "") else crumb


def _alert_failed_sources(sources_status: dict[str, str]) -> None:
    """Une source en panne n'arrête pas le rapport, mais doit se voir : annotation dans GitHub
    Actions et message Sentry. Best-effort."""
    failed = {name: status for name, status in sources_status.items() if status.startswith("failed")}
    if not failed:
        return
    summary = ", ".join(f"{name} ({status})" for name, status in sorted(failed.items()))
    print(f"::warning title=Sources en panne::{summary}")
    try:
        import sentry_sdk

        sentry_sdk.capture_message(f"threat-report: sources en panne: {summary}", level="error")
    except Exception:
        logger.debug("alerte Sentry non envoyée", exc_info=True)


async def _timed(name: str, step: Awaitable[T]) -> T:
    """Note la durée de chaque source : sans elle, un run lent ne dit pas laquelle traîne."""
    start = time.monotonic()
    try:
        return await step
    finally:
        logger.info("%s: %.0fs", name, time.monotonic() - start)


async def _run_geoloc(client: httpx.AsyncClient, settings: Settings, ip_frame: pl.DataFrame) -> tuple[dict, str]:
    """Géolocalisation du top _ASN_BREAKDOWN_TOP_N (contient le top 10 affiché)."""
    if not ip_frame.height:
        return {}, "ok"
    try:
        records = [FeodoIpRecord(**row) for row in ip_frame.select(list(_FEODO_EMPTY_SCHEMA.keys())).to_dicts()]
        key = cache_key("geoloc", {"ips": sorted(r.ip_address for r in records)})
        raw = await get_or_fetch(
            key,
            lambda: _fetch_geo_wrapped(client, records, settings.ip_api_batch_url),
            settings.cache_dir,
            settings.force_refresh,
        )
        geo = raw[0] if raw else {}
        return geo, "ok" if geo else "failed"
    except Exception as exc:
        logger.warning("geoloc: échec, pays non renseignés (%s)", type(exc).__name__)
        return {}, "failed"


async def run(force_refresh: bool = False, notify_subscribers: bool = False) -> dict:
    started_at = time.monotonic()
    settings = load_settings()
    settings = _override_force_refresh(settings, force_refresh)

    if settings.sentry_dsn:
        import sentry_sdk

        # include_local_variables=False + breadcrumbs filtrées : l'adresse d'export URLhaus contient
        # la clé abuse.ch, elle ne doit jamais partir chez un tiers.
        sentry_sdk.init(
            dsn=settings.sentry_dsn,
            environment=settings.environment,
            include_local_variables=False,
            before_breadcrumb=_drop_keyed_url_breadcrumb,
        )

    run_id = str(uuid4())
    period_end = datetime.now(UTC)

    # GITHUB_RUN_ID est fourni automatiquement par tout job GitHub Actions (pas besoin de le
    # déclarer dans le workflow) — remonté jusqu'au backend pour corréler un run interne à son
    # run GitHub Actions par ID exact plutôt que par une heuristique de proximité de timestamp
    # (tolérance 10 min côté backend, pouvait mal associer 2 runs proches).
    github_run_id = os.environ.get("GITHUB_RUN_ID") or None

    base_path = resolve_base_path(settings)
    storage_options = resolve_storage_options(settings)

    manifest = _read_json(base_path, storage_options, "manifest.json")
    is_cold_start = manifest is None
    run_index = _read_json(base_path, storage_options, "runs/index.json") or []
    period_start = _resolve_period_start(run_index, period_end, settings.report_window_days)
    previous_entry = _previous_weekly_entry(run_index, period_end)

    sources_status: dict[str, str] = {}

    # follow_redirects=True : openphish.com/feed.txt répond en 302 vers GitHub — non suivi par
    # défaut par httpx, ce qui faisait ingérer la page HTML de redirection comme si c'était le
    # flux texte lui-même (root cause du parsing OpenPhish cassé, cf. CLAUDE.md racine).
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        # Sources indépendantes : lancées ensemble, la durée totale est celle de la plus lente (NVD).
        # Chaque _run_*_source capture ses propres erreurs, gather() ne peut donc pas en propager.
        kev_weekly: list[int] = []
        window_args = (client, settings, run_id, period_start, period_end, base_path, storage_options)
        snapshot_args = (client, settings, run_id, manifest, base_path, storage_options)
        observed_args = (client, settings, run_id, period_end, base_path, storage_options)
        (
            (cve_df, nvd_status),
            (kev_df, kev_status),
            (feodo_df, feodo_status),
            (urlhaus_df, urlhaus_status),
            (threatfox_iocs, threatfox_status),
            (openphish_entries, openphish_status),
            (hibp_entries, hibp_status),
            (ransomware_posts_week, ransomware_posts_history, ransomware_groups, ransomware_live_status),
        ) = await asyncio.gather(
            _timed("nvd", _run_nvd_source(*window_args)),
            _timed("kev", _run_kev_source(*window_args, weekly_out=kev_weekly)),
            _timed("feodo", _run_feodo_source(*snapshot_args)),
            _timed("urlhaus", _run_urlhaus_source(*snapshot_args)),
            _timed("threatfox", _run_threatfox_source(*observed_args)),
            _timed("openphish", _run_openphish_source(*observed_args)),
            _timed("hibp", _run_hibp_source(*window_args)),
            _timed("ransomware_live", _run_ransomware_live_source(*window_args)),
        )
        for name, status in (
            ("nvd", nvd_status),
            ("kev", kev_status),
            ("feodo", feodo_status),
            ("urlhaus", urlhaus_status),
            ("threatfox", threatfox_status),
            ("openphish", openphish_status),
            ("hibp", hibp_status),
            ("ransomware_live", ransomware_live_status),
        ):
            sources_status[name] = status
            sentry_breadcrumb_run_step(f"extract_{name}", status)

        ip_frame = merge_threatfox_ip_iocs(feodo_df, threatfox_iocs)
        if ip_frame.height:
            ip_frame = validate_ip_threat_frame(ip_frame)

        # Merge OpenPhish AVANT rank_top_n_urls (cf. CDC "Data source integration rule") — les
        # entrées confirmées par 2 sources doivent pouvoir peser sur le cut top-N, pas seulement
        # sur l'affichage d'un item déjà retenu.
        url_frame = merge_openphish_urls(urlhaus_df, openphish_entries, observed_at=period_end)

        joined = (
            mttk.join_nvd_kev(cve_df, kev_df)
            if cve_df.height and kev_df.height
            else pl.DataFrame(schema={**_CVE_EMPTY_SCHEMA, "kev_date_added": pl.Datetime})
        )
        mean_time_to_kev = mttk.compute_mean_time_to_kev(joined)

        # EPSS AVANT le classement : sur toutes les critiques et les KEV du run (quelques centaines,
        # par lots de 100), sinon le top 10 est choisi sans savoir ce qui est réellement attaqué.
        critical_ids = (
            cve_df.filter(pl.col("cvss_v3_severity") == "CRITICAL")["cve_id"].to_list() if cve_df.height else []
        )
        kev_ids = set(kev_df["cve_id"].to_list()) if kev_df.height else set()
        epss_data, epss_status = await _run_epss_source(
            client, settings, run_id, sorted({*critical_ids, *kev_ids}), base_path, storage_options
        )
        sources_status["epss"] = epss_status
        sentry_breadcrumb_run_step("extract_epss", epss_status)

        ranked_cves = ranking.rank_top_n_cves(cve_df, n=10, kev_ids=kev_ids, epss=epss_data)
        ranked_ips = ranking.rank_top_n_ips(ip_frame, n=10) if ip_frame.height else ip_frame
        # n=50 (pas 10) : le JSON writer a besoin de jusqu'à 50 lignes pour la pagination frontend
        # (cf. json_writer.py, passthrough non modifié) ; le PDF, lui, doit rester exactement à 10
        # lignes — coupé côté pdf_context.py
        # (malicious_url_items[:10]) plutôt qu'ici, pour ne pas priver le JSON des 40 lignes en plus.
        ranked_urls = ranking.rank_top_n_urls(url_frame, n=50) if url_frame.height else url_frame
        ranked_breaches = ranking.rank_top_n_breaches(hibp_entries, n=10)
        # Set élargi (ASN breakdown uniquement, cf. _ASN_BREAKDOWN_TOP_N) — le tableau IP/carte
        # (ranked_ips ci-dessus) reste top-10.
        ranked_ips_for_asn = ranking.rank_top_n_ips(ip_frame, n=_ASN_BREAKDOWN_TOP_N) if ip_frame.height else ip_frame

        ip_list: list[str] = ranked_ips["ip_address"].to_list() if ranked_ips.height else []
        spotlight_domain = ranked_breaches[0].domain if ranked_breaches else None

        # Enrichissements, lancés ensemble. Shodan/Spamhaus/GreyNoise uniquement sur ip_list (déjà le
        # top-N, jamais le feed complet, cf. "Data source integration rule") ; toujours appelés, même
        # avec ip_list=[], pour que sources_status porte une entrée par source. BreachDirectory :
        # uniquement le domaine de la fuite la plus importante du run.
        enrich_args = (client, settings, run_id, ip_list, base_path, storage_options)
        (
            (geo, geoloc_status),
            (shodan_data, shodan_status),
            (spamhaus_confirmed, spamhaus_status),
            (greynoise_data, greynoise_status),
            (breachdirectory_count, breachdirectory_status),
        ) = await asyncio.gather(
            _run_geoloc(client, settings, ranked_ips_for_asn),
            _run_shodan_source(*enrich_args),
            _run_spamhaus_source(*enrich_args),
            _run_greynoise_source(*enrich_args),
            _run_breachdirectory_source(client, settings, spotlight_domain),
        )
        for name, status in (
            ("geoloc", geoloc_status),
            ("shodan_internetdb", shodan_status),
            ("spamhaus_drop", spamhaus_status),
            ("greynoise", greynoise_status),
            ("breachdirectory", breachdirectory_status),
        ):
            sources_status[name] = status
            sentry_breadcrumb_run_step(f"extract_{name}", status)
        _alert_failed_sources(sources_status)

        source_item_counts: dict[str, int] = {
            "nvd": cve_df.height,
            "kev": kev_df.height,
            "feodo": feodo_df.height,
            "urlhaus": urlhaus_df.height,
            "threatfox": len(threatfox_iocs),
            "openphish": len(openphish_entries),
            "shodan": len(shodan_data),
            "spamhaus": len(spamhaus_confirmed),
            "greynoise": len(greynoise_data),
            "hibp": len(hibp_entries),
            "epss": len(epss_data),
            "ransomware_live": len(ransomware_posts_week),
        }
        extract_done_at = time.monotonic()

        ransomware_active_groups_count = len(
            {ransomware_live.normalize_group_name(p.group_name) for p in ransomware_posts_week}
        )
        ransomware_victim_count = len(ransomware_posts_week)

        untrusted_trends = _untrusted_trends(sources_status, previous_entry, period_start, period_end)
        report_kpis = kpis_module.compute_kpis(
            cve_df,
            kev_df,
            ip_frame,
            url_frame,
            mean_time_to_kev,
            _kpis_from_manifest(previous_entry),
            threatfox_iocs=threatfox_iocs,
            ransomware_active_groups_count=ransomware_active_groups_count,
            ransomware_victim_count=ransomware_victim_count,
            untrusted_trends=untrusted_trends,
            period_start=period_start,
        )

        top_cves = _build_top_cves(ranked_cves, kev_df, epss_data)
        # Sur toutes les critiques, pas sur le top 10 (qui plafonnait ce compteur à 10).
        epss_high_priority_count = sum(
            1 for cve_id in critical_ids if ((epss_data.get(cve_id) or {}).get("epss_score") or 0) > 0.5
        )
        top_ips = _build_top_ips(ranked_ips, geo, shodan_data, spamhaus_confirmed, greynoise_data)
        c2_items = build_c2_items(top_ips)
        malicious_url_items = build_malicious_url_items(ranked_urls)

        # Pools "vrai volume" pour les 3 breakdowns (malware_family/ASN/threat_type) — jamais le
        # top-10 déjà réduit (c2_items/malicious_url_items) : root cause du bug "RÉPARTITION PAR
        # TYPE DE MENACE" affichant 10 alors que url_frame.height dépasse 16000. malware_family et
        # threat_type viennent de colonnes déjà présentes sur le feed complet (aucun coût API
        # additionnel) ; asn vient du géoloc élargi (ranked_ips_for_asn/geo) ci-dessus, borné à
        # _ASN_BREAKDOWN_TOP_N, jamais le feed complet.
        malware_family_pool_items = (
            [{"malware_family": v} for v in ip_frame["malware"].to_list()]
            if ip_frame.height and "malware" in ip_frame.columns
            else []
        )
        asn_pool_items = (
            [{"asn": geo.get(row["ip_address"], {}).get("asn")} for row in ranked_ips_for_asn.to_dicts()]
            if ranked_ips_for_asn.height
            else []
        )
        threat_type_pool_items = (
            [{"threat_type": v} for v in url_frame["threat"].to_list()]
            if url_frame.height and "threat" in url_frame.columns
            else []
        )

        # Ransomware Watch (section indépendante, cf. CLAUDE.md) — jointure groups.json par nom
        # normalisé (cf. ransomware_live.normalize_group_name).
        groups_by_normalized_name = {ransomware_live.normalize_group_name(g.name): g for g in ransomware_groups}
        ransomware_group_rows = build_group_aggregates(
            ransomware_posts_week, ransomware_posts_history, groups_by_normalized_name, period_end
        )
        ransomware_sector_breakdown = build_sector_breakdown(ransomware_posts_week)
        ransomware_watch_context = {
            "kpis": {
                "active_groups": report_kpis.ransomware_active_groups_count,
                "total_victims": report_kpis.ransomware_victim_count,
                "trend_pct": report_kpis.ransomware_victim_count_trend_pct,
            },
            "groups": ransomware_group_rows,
            "sector_breakdown": ransomware_sector_breakdown,
        }
        breach_items = build_breach_items(ranked_breaches, breachdirectory_count)
        breaches_new_count = len(hibp_entries)
        breaches_total_accounts_exposed = sum(e.pwn_count for e in hibp_entries)
        transform_done_at = time.monotonic()

        # load
        load_status = "success"
        s3_parquet_keys: dict[str, str] = {}
        period_end_str = period_end.strftime("%Y%m%d")
        for source, df in (("nvd", cve_df), ("kev", kev_df), ("feodo", feodo_df), ("urlhaus", urlhaus_df)):
            try:
                if df.height:
                    key = write_historical_parquet(df, source, period_end_str, run_id, base_path, storage_options)
                    s3_parquet_keys[source] = key
            except Exception:
                logger.exception("load: échec écriture parquet pour %s", source)
                load_status = "partial"

        pipeline_duration_seconds = time.monotonic() - started_at

        # "skipped*" (ThreatFox sans Auth-Key/Auth-Key invalide, lot 7 optionnel) ne dégrade
        # jamais le statut global — seul un "failed" (échec réel d'une source) le fait.
        report_status = (
            "success"
            if all(s == "ok" or s.startswith("skipped") for s in sources_status.values()) and load_status == "success"
            else "partial"
        )

        # PDF rendu AVANT la construction du payload JSON — sinon un échec PDF ne pourrait
        # mettre à jour `status` qu'après coup, sur un JSON déjà écrit sur disque (schéma
        # incohérent entre le fichier écrit et manifest.json/webhook, cf. §4 CDC "un seul
        # schéma de données à maintenir").
        s3_pdf_key: str | None = None
        s3_html_key: str | None = None
        report_name = f"reports/report-{period_end_str}-{run_id}"
        try:
            html = render_html(
                build_pdf_context(
                    run_id=run_id,
                    period_start=period_start,
                    period_end=period_end,
                    generated_at=datetime.now(UTC),
                    kpis=report_kpis,
                    cve_df=cve_df,
                    kev_df=kev_df,
                    epss_by_id=epss_data,
                    ip_frame=ip_frame,
                    c2_items=c2_items,
                    url_frame=url_frame,
                    asn_pool=asn_pool_items,
                    breach_items=breach_items,
                    breaches_count=breaches_new_count,
                    breaches_accounts=breaches_total_accounts_exposed,
                    ransomware_posts_week=ransomware_posts_week,
                    ransomware_posts_history=ransomware_posts_history,
                    sources_status=sources_status,
                    kev_weekly=kev_weekly,
                    previous_kev_count=(
                        previous_entry.get("kev_new_count")
                        if previous_entry and "kev" not in untrusted_trends
                        else None
                    ),
                )
            )
            local_dir = Path(settings.local_data_dir)
            local_dir.mkdir(parents=True, exist_ok=True)
            for extension, content_type in (("html", "text/html; charset=utf-8"), ("pdf", "application/pdf")):
                local_path = local_dir / f".tmp-report-{run_id}.{extension}"
                if extension == "html":
                    local_path.write_text(html, encoding="utf-8")
                else:
                    render_pdf(html, local_path)
                key = _store_report_file(
                    local_path, f"{report_name}.{extension}", content_type, base_path, storage_options
                )
                if extension == "html":
                    s3_html_key = key
                else:
                    s3_pdf_key = key
        except Exception:
            logger.exception("load: échec rendu web/PDF, run marqué partial")
            report_status = "partial" if report_status == "success" else report_status

        payload = build_report_payload(
            run_id=run_id,
            period_start=period_start.isoformat(),
            period_end=period_end.isoformat(),
            status=report_status,
            kpis=report_kpis,
            top_cves=top_cves,
            top_ips=top_ips,
            pipeline_duration_seconds=pipeline_duration_seconds,
            sources_status=sources_status,
            c2_items=c2_items,
            malicious_url_items=malicious_url_items,
            malicious_url_pool_total=url_frame.height,
            malware_family_pool=malware_family_pool_items,
            asn_pool=asn_pool_items,
            threat_type_pool=threat_type_pool_items,
            is_cold_start=is_cold_start,
            ransomware_watch=ransomware_watch_context,
            unavailable_metrics=_unavailable_metrics(sources_status),
        )

        s3_json_key = None
        try:
            s3_json_key = write_report_json(payload, period_end_str, run_id, base_path, storage_options)
        except Exception:
            logger.exception("load: échec écriture JSON, run marqué failed")
            report_status = "failed"
            payload["status"] = "failed"

        load_done_at = time.monotonic()
        step_durations: dict[str, float] = {
            "extract": extract_done_at - started_at,
            "transform": transform_done_at - extract_done_at,
            "load": load_done_at - transform_done_at,
        }

        run_entry = finalize_manifest_and_index(
            run_id=run_id,
            period_start=period_start.isoformat(),
            period_end=period_end.isoformat(),
            status=report_status,
            sources_status=sources_status,
            kpis=report_kpis,
            s3_json_key=s3_json_key,
            s3_pdf_key=s3_pdf_key,
            s3_html_key=s3_html_key,
            s3_parquet_keys=s3_parquet_keys,
            pipeline_duration_seconds=pipeline_duration_seconds,
            base_path=base_path,
            storage_options=storage_options,
            source_item_counts=source_item_counts,
            step_durations=step_durations,
            skip_email=not notify_subscribers,
            github_run_id=github_run_id,
            epss_high_priority_count=epss_high_priority_count,
            breaches_new_count=breaches_new_count,
            breaches_total_accounts_exposed=breaches_total_accounts_exposed,
        )

        # publish_status() est le seul appel du pipeline sans try/except propre — une URL de
        # webhook malformée (ex. httpx.InvalidURL, ni TransportError ni HTTPStatusError) sortait
        # non catchée de cette fonction et faisait planter tout le run. Le webhook est une
        # notification best-effort, jamais un point de blocage (CDC §4 "continue en dégradé").
        try:
            webhook_status = await publish_status(
                client, settings.backend_webhook_url, settings.threat_report_internal_secret, run_entry
            )
        except Exception as exc:
            logger.exception("publish_webhook: échec inattendu, run non bloqué")
            try:
                import sentry_sdk

                sentry_sdk.capture_exception()
            except Exception:
                pass
            # Nom d'exception (ex. "failed:InvalidURL") plutôt que "failed" générique — seul
            # indice diagnosticable sans accès aux logs GitHub Actions/Sentry.
            webhook_status = f"failed:{type(exc).__name__}"
        sentry_breadcrumb_run_step("publish_webhook", webhook_status)
        _annotate_webhook_status(run_id, webhook_status, base_path, storage_options)

        log_run_summary(run_id, pipeline_duration_seconds, sources_status, report_kpis)

    return payload


def _annotate_webhook_status(run_id: str, webhook_status: str, base_path: str, storage_options: dict | None) -> None:
    """Patch runs/index.json a posteriori avec le résultat du webhook — finalize_manifest_and_index()
    doit s'exécuter avant publish_status() (le payload webhook est run_entry lui-même), donc ce
    statut ne peut être connu qu'après coup. Avant ce patch, un échec de webhook n'était visible
    nulle part (ni runs/index.json, ni manifest.json) — seulement dans un log brut ou une breadcrumb
    Sentry, tous deux inaccessibles sans logs GitHub Actions/Sentry. Best-effort : une erreur ici ne
    doit jamais faire échouer le run (le statut est déjà loggé/Sentry par ailleurs)."""
    try:
        index = _read_json(base_path, storage_options, "runs/index.json") or []
        for entry in index:
            if entry.get("run_id") == run_id:
                entry["webhook_status"] = webhook_status
                break
        _write_json(base_path, storage_options, "runs/index.json", index)
    except Exception:
        logger.exception("annotate: échec écriture webhook_status dans runs/index.json")


def _override_force_refresh(settings: Settings, force_refresh: bool) -> Settings:
    if not force_refresh:
        return settings
    import dataclasses

    return dataclasses.replace(settings, force_refresh=True)


def _kpis_from_manifest(manifest: dict | None):
    """Reconstruit un ReportKpis minimal depuis manifest.json — seuls cve_critical_count,
    kev_new_count, c2_active_count, malicious_url_count, threatfox_malware_families_count,
    ransomware_victim_count et ransomware_active_groups_count sont réellement consommés en aval
    (compute_kpis ne calcule de trend que sur ces champs), les autres champs sont des
    placeholders neutres."""
    if manifest is None:
        return None
    return kpis_module.ReportKpis(
        cve_critical_count=manifest.get("cve_critical_count", 0),
        cve_critical_trend_pct=None,
        cve_high_count=0,
        kev_new_count=manifest.get("kev_new_count", 0),
        kev_urgent_count=0,
        kev_ransomware_count=0,
        mean_time_to_kev_days=None,
        c2_active_count=manifest.get("c2_active_count", 0),
        malicious_url_count=manifest.get("malicious_url_count", 0),
        top_countries=[],
        top_vendors=[],
        cwe_distribution=[],
        threatfox_malware_families_count=manifest.get("threatfox_malware_families_count", 0),
        ransomware_victim_count=manifest.get("ransomware_victim_count", 0),
        ransomware_active_groups_count=manifest.get("ransomware_active_groups_count", 0),
    )


def finalize_manifest_and_index(
    run_id: str,
    period_start: str,
    period_end: str,
    status: str,
    sources_status: dict[str, str],
    kpis,
    s3_json_key: str | None,
    s3_pdf_key: str | None,
    s3_parquet_keys: dict[str, str],
    pipeline_duration_seconds: float,
    base_path: str,
    storage_options: dict | None,
    source_item_counts: dict[str, int] | None = None,
    step_durations: dict[str, float] | None = None,
    skip_email: bool = False,
    github_run_id: str | None = None,
    epss_high_priority_count: int = 0,
    breaches_new_count: int = 0,
    breaches_total_accounts_exposed: int = 0,
    s3_html_key: str | None = None,
) -> dict:
    run_entry = {
        "run_id": run_id,
        "period_start": period_start,
        "period_end": period_end,
        "counting_version": COUNTING_VERSION,
        "status": status,
        "sources_status": sources_status,
        "source_item_counts": source_item_counts or {},
        "step_durations": step_durations or {},
        "cve_critical_count": kpis.cve_critical_count,
        "kev_new_count": kpis.kev_new_count,
        "c2_active_count": kpis.c2_active_count,
        "malicious_url_count": kpis.malicious_url_count,
        "threatfox_malware_families_count": kpis.threatfox_malware_families_count,
        # Compteurs légers pour les tendances multi-runs de la page publique globale — jamais de
        # liste/détail ici (ça vit uniquement dans le report-<run_id>.json complet), cf. décision
        # produit "index léger vs rapport complet".
        "ransomware_victim_count": kpis.ransomware_victim_count,
        "ransomware_active_groups_count": kpis.ransomware_active_groups_count,
        "epss_high_priority_count": epss_high_priority_count,
        "breaches_new_count": breaches_new_count,
        "breaches_total_accounts_exposed": breaches_total_accounts_exposed,
        "pipeline_duration_seconds": pipeline_duration_seconds,
        "s3_json_key": s3_json_key,
        "s3_pdf_key": s3_pdf_key,
        "s3_html_key": s3_html_key,
        "s3_parquet_keys": s3_parquet_keys,
        "skip_email": skip_email,
        "github_run_id": github_run_id,
        "created_at": datetime.now(UTC).isoformat(),
    }

    index = _read_json(base_path, storage_options, "runs/index.json") or []
    index.append(run_entry)
    # Re-lecture juste avant écriture : réduit (sans l'éliminer, pas de verrou distribué sur S3 —
    # surdimensionné pour un cron hebdo + déclenchement manuel occasionnel, la concurrence réelle
    # est rare) la fenêtre de race d'un run concurrent qui écrirait runs/index.json entre notre
    # lecture initiale et notre écriture. Sans ça, un run qui termine pendant que celui-ci tourne
    # encore voit son entrée silencieusement écrasée (root cause plausible d'un run visible dans
    # l'historique mais 404 sur pdf-url, ou d'un run qui disparaît complètement de l'historique).
    latest = _read_json(base_path, storage_options, "runs/index.json") or []
    known_run_ids = {entry.get("run_id") for entry in index}
    for entry in latest:
        if entry.get("run_id") not in known_run_ids:
            index.append(entry)
            known_run_ids.add(entry.get("run_id"))
    _write_json(base_path, storage_options, "runs/index.json", index)

    if status in {"success", "partial"}:
        _write_json(base_path, storage_options, "manifest.json", run_entry)

    return run_entry


def main() -> None:
    from dotenv import load_dotenv

    load_dotenv()
    # ponytail: root à WARNING pour couper le bruit des libs tierces (httpx logue chaque
    # requête HTTP en INFO, fontTools.subset logue chaque étape du PDF) — seul le pipeline
    # (logger "beesint_threat_report") reste en INFO. Étendre si un autre lib devient bruyante.
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("beesint_threat_report").setLevel(logging.INFO)

    parser = argparse.ArgumentParser()
    parser.add_argument("--force-refresh", action="store_true")
    parser.add_argument("--notify-subscribers", action="store_true")
    args = parser.parse_args()
    payload = asyncio.run(run(force_refresh=args.force_refresh, notify_subscribers=args.notify_subscribers))
    # Lu par l'étape "Healthcheck result" du workflow : un rapport partiel doit aussi alerter.
    if output_path := os.environ.get("GITHUB_OUTPUT"):
        with open(output_path, "a", encoding="utf-8") as fh:
            fh.write(f"report_status={payload['status']}\n")


if __name__ == "__main__":
    main()

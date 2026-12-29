from __future__ import annotations

from typing import Any

import polars as pl


def rank_top_n_cves(
    df: pl.DataFrame, n: int, kev_ids: set[str] | None = None, epss: dict[str, dict] | None = None
) -> pl.DataFrame:
    """Urgence réelle d'abord : déjà exploitée (KEV), puis probabilité d'attaque (EPSS), puis
    gravité (CVSS). Seules les critiques et les CVE du catalogue KEV entrent dans la liste."""
    if df.height == 0:
        return df
    kev_ids = kev_ids or set()
    epss = epss or {}
    ids = df["cve_id"].to_list()
    df = df.with_columns(
        pl.Series("_kev", [i in kev_ids for i in ids], dtype=pl.Boolean),
        pl.Series("_epss", [(epss.get(i) or {}).get("epss_score") or 0.0 for i in ids], dtype=pl.Float64),
    )
    if "cvss_v3_severity" in df.columns:
        df = df.filter((pl.col("cvss_v3_severity") == "CRITICAL").fill_null(False) | pl.col("_kev"))
    return (
        df.sort(
            by=["_kev", "_epss", "cvss_v3_score", "published_date", "cve_id"],
            descending=[True, True, True, True, False],
            nulls_last=True,
        )
        .head(n)
        .drop("_kev", "_epss")
    )


def rank_top_n_ips(df: pl.DataFrame, n: int) -> pl.DataFrame:
    """Serveurs encore actifs d'abord, puis les nouveaux."""
    return (
        df.with_columns((pl.col("status") == "online").fill_null(False).alias("_online"))
        .sort(by=["_online", "is_new", "first_seen", "ip_address"], descending=[True, True, True, False])
        .head(n)
        .drop("_online")
    )


def rank_top_n_urls(df: pl.DataFrame, n: int) -> pl.DataFrame:
    """Si une colonne "sources" (merge PhishTank, cf. transform/phishtank_merge.py) est présente,
    le nombre de sources confirmant l'URL prime sur les critères historiques — une entrée
    confirmée par 2 feeds passe devant une entrée à 1 seule source, cf. CDC "Data source
    integration rule". Rétro-compatible avec un df sans "sources" (tri inchangé)."""
    if "sources" in df.columns:
        df = df.with_columns(pl.col("sources").list.len().alias("_sources_count"))
        result = df.sort(
            by=["_sources_count", "is_new", "date_added", "url"],
            descending=[True, True, True, False],
        ).head(n)
        return result.drop("_sources_count")
    return df.sort(
        by=["is_new", "date_added", "url"],
        descending=[True, True, False],
    ).head(n)


def rank_top_n_breaches(entries: list[Any], n: int) -> list[Any]:
    """Classé par comptes exposés (pwn_count) décroissant — même principe "impact d'abord" que
    rank_top_n_ips (is_new prioritaire)/rank_top_n_urls (sources_count prioritaire).
    `entries` : list[BreachEntry] — pas un DataFrame polars, même style list-based que
    ThreatFoxIoc (cf. orchestrate.py::_run_threatfox_source, qui ne convertit jamais ThreatFox en
    DataFrame non plus)."""
    return sorted(entries, key=lambda entry: entry.pwn_count, reverse=True)[:n]

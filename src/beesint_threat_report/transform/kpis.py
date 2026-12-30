from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import polars as pl

from beesint_threat_report.load.countries import country_name

_URGENT_WINDOW_DAYS = 7
_TOP_N_AGGREGATES = 10


@dataclass(frozen=True)
class ReportKpis:
    cve_critical_count: int
    cve_critical_trend_pct: float | None  # vs run précédent, None si cold start
    cve_high_count: int
    kev_new_count: int
    kev_urgent_count: int  # subset avec dueDate <= J+7
    kev_ransomware_count: int  # knownRansomwareCampaignUse == "Known"
    mean_time_to_kev_days: float | None
    c2_active_count: int
    malicious_url_count: int
    top_countries: list[dict]  # [{country, count}], top 10
    top_vendors: list[dict]  # [{vendor, count}]
    cwe_distribution: list[dict]  # [{cwe_id, count}]
    threatfox_malware_families_count: int = 0  # familles distinctes sur IOC domaine/hash (lot 7)
    threatfox_malware_families_trend_pct: float | None = None
    kev_new_trend_pct: float | None = None
    c2_active_trend_pct: float | None = None
    malicious_url_trend_pct: float | None = None
    ransomware_active_groups_count: int = 0
    ransomware_active_groups_trend_pct: float | None = None
    ransomware_victim_count: int = 0
    ransomware_victim_count_trend_pct: float | None = None


def _trend_pct(current: int, previous: int | None) -> float | None:
    if previous is None or previous == 0:
        return None
    return round((current - previous) / previous * 100, 2)


def _top_value_counts(df: pl.DataFrame, column: str, count_alias: str, n: int) -> list[dict]:
    if df.height == 0 or column not in df.columns:
        return []
    counted = (
        df.filter(pl.col(column).is_not_null())
        .group_by(column)
        .agg(pl.len().alias(count_alias))
        .sort(count_alias, descending=True)
        .head(n)
    )
    return counted.to_dicts()


def compute_kpis(
    cve_df: pl.DataFrame,
    kev_df: pl.DataFrame,
    feodo_df: pl.DataFrame,
    url_df: pl.DataFrame,
    mean_time_to_kev: float | None,
    previous_kpis: ReportKpis | None,
    threatfox_iocs: list | None = None,
    ransomware_active_groups_count: int = 0,
    ransomware_victim_count: int = 0,
    untrusted_trends: frozenset[str] = frozenset(),
    period_start: datetime | None = None,
) -> ReportKpis:
    """`untrusted_trends` : familles de chiffres sans comparaison honnête possible avec la semaine
    passée (source en panne, durée ou définition différente) — tendance laissée à None."""

    def trend(metric: str, current: int, field: str) -> float | None:
        if metric in untrusted_trends or previous_kpis is None:
            return None
        return _trend_pct(current, getattr(previous_kpis, field))

    # Le compte vient de la gravité de chaque CVE, jamais d'un second appel filtré côté serveur :
    # le filtre NVD ignore les notes attribuées par CISA ou l'éditeur (plus de 9 critiques sur 10).
    if "cvss_v3_severity" in cve_df.columns:
        critical_df = cve_df.filter(pl.col("cvss_v3_severity") == "CRITICAL")
        cve_high_count = cve_df.filter(pl.col("cvss_v3_severity") == "HIGH").height
    else:
        critical_df, cve_high_count = cve_df, 0
    cve_critical_count = critical_df.height

    kev_new_count = kev_df.height
    if kev_df.height and "due_date" in kev_df.columns:
        urgent_cutoff = datetime.now(UTC) + timedelta(days=_URGENT_WINDOW_DAYS)
        kev_urgent_count = kev_df.filter(pl.col("due_date") <= urgent_cutoff).height
    else:
        kev_urgent_count = 0
    if kev_df.height and "known_ransomware_campaign_use" in kev_df.columns:
        kev_ransomware_count = kev_df.filter(pl.col("known_ransomware_campaign_use") == "Known").height
    else:
        kev_ransomware_count = 0

    c2_active_count = feodo_df.filter(pl.col("status") == "online").height if feodo_df.height else 0
    # Le flux URLhaus est tout le stock encore en ligne : seuls les liens ajoutés dans la période comptent.
    new_urls = url_df
    if url_df.height and period_start is not None:
        new_urls = url_df.filter(pl.col("date_added") >= period_start)
    malicious_url_count = new_urls.filter(pl.col("url_status") == "online").height if new_urls.height else 0

    top_countries = [
        {"country": row["country"], "country_name": country_name(row["country"]), "count": row["count"]}
        for row in _top_value_counts(feodo_df, "country", "count", _TOP_N_AGGREGATES)
    ]
    top_vendors = [
        {"vendor": row["vendor"], "count": row["count"]}
        for row in _top_value_counts(critical_df, "vendor", "count", _TOP_N_AGGREGATES)
    ]

    if critical_df.height and "cwe_ids" in critical_df.columns:
        cwe_counts = (
            critical_df.select(pl.col("cwe_ids").explode().alias("cwe_id"))
            .filter(pl.col("cwe_id").is_not_null())
            .group_by("cwe_id")
            .agg(pl.len().alias("count"))
            .sort("count", descending=True)
        )
        cwe_distribution = cwe_counts.to_dicts()
    else:
        cwe_distribution = []

    domain_hash_iocs = [i for i in (threatfox_iocs or []) if i.ioc_type in {"domain", "md5_hash", "sha256_hash"}]
    threatfox_malware_families_count = len({i.malware_printable for i in domain_hash_iocs})
    threatfox_malware_families_trend_pct = trend(
        "threatfox", threatfox_malware_families_count, "threatfox_malware_families_count"
    )

    return ReportKpis(
        cve_critical_count=cve_critical_count,
        cve_critical_trend_pct=trend("cve", cve_critical_count, "cve_critical_count"),
        cve_high_count=cve_high_count,
        kev_new_count=kev_new_count,
        kev_urgent_count=kev_urgent_count,
        kev_ransomware_count=kev_ransomware_count,
        mean_time_to_kev_days=mean_time_to_kev,
        c2_active_count=c2_active_count,
        malicious_url_count=malicious_url_count,
        top_countries=top_countries,
        top_vendors=top_vendors,
        cwe_distribution=cwe_distribution,
        threatfox_malware_families_count=threatfox_malware_families_count,
        threatfox_malware_families_trend_pct=threatfox_malware_families_trend_pct,
        kev_new_trend_pct=trend("kev", kev_new_count, "kev_new_count"),
        c2_active_trend_pct=trend("c2", c2_active_count, "c2_active_count"),
        malicious_url_trend_pct=trend("malicious_url", malicious_url_count, "malicious_url_count"),
        ransomware_active_groups_count=ransomware_active_groups_count,
        ransomware_active_groups_trend_pct=trend(
            "ransomware", ransomware_active_groups_count, "ransomware_active_groups_count"
        ),
        ransomware_victim_count=ransomware_victim_count,
        ransomware_victim_count_trend_pct=trend("ransomware", ransomware_victim_count, "ransomware_victim_count"),
    )

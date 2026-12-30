"""Petit rapport fictif, construit par le vrai `build_pdf_context` : mardi 29 décembre 2026."""

from datetime import UTC, date, datetime, timedelta

import polars as pl

from beesint_threat_report.load.pdf_context import build_c2_items, build_pdf_context
from beesint_threat_report.transform.kpis import ReportKpis
from beesint_threat_report.validate.schemas import RansomwarePost

NOW = datetime(2026, 12, 29, 23, tzinfo=UTC)
CVE = "CVE-2026-9001"
PHISHING_URL = "https://login.pages.dev/secret-path"

_SOURCES_OK = [
    "nvd", "kev", "epss", "ransomware_live", "hibp", "breachdirectory", "openphish", "urlhaus",
    "threatfox", "feodo", "geoloc", "shodan_internetdb", "spamhaus_drop", "greynoise",
]  # fmt: skip
_KEV_COLUMNS = [
    "cve_id", "vendor_project", "product", "short_description", "date_added", "due_date",
    "known_ransomware_campaign_use",
]  # fmt: skip


def kev_row(cve_id: str, due: date, product: str = "Acme Mail", ransomware: str = "Unknown", text: str = "") -> dict:
    vendor, _, name = product.partition(" ")
    return {
        "cve_id": cve_id,
        "vendor_project": vendor,
        "product": name,
        "short_description": text or f"{product} contains a flaw that allows a remote attacker to run code.",
        "date_added": date(2026, 12, 22),
        "due_date": due,
        "known_ransomware_campaign_use": ransomware,
    }


def post(group: str, when: datetime, country: str | None = None, sector: str = "Unknown") -> RansomwarePost:
    return RansomwarePost(group_name=group, activity=sector, country=country, discovered=when)


def sample_context(
    *,
    kev: list[dict] | None = None,
    status: dict[str, str] | None = None,
    critical_description: str = "A flaw in Example Server lets a remote attacker run code.",
    breach_name: str = "ExampleCorp",
    **overrides,
) -> dict:
    if kev is None:
        kev = [
            kev_row("CVE-2026-0001", date(2026, 12, 23)),
            kev_row("CVE-2026-0002", date(2026, 12, 31), "Beta VPN", "Known"),
            kev_row("CVE-2026-0003", date(2027, 1, 1), "Gamma CMS"),
        ]
    day = timedelta(days=1)
    week = [
        post("Alpha", NOW - day, "US", "Healthcare"),
        post("Alpha", NOW - 2 * day, "US", "Healthcare"),
        post("Alpha", NOW - 3 * day, "FR"),
        post("Beta", NOW - 4 * day),
    ]
    c2 = [{"ip": "203.0.113.10", "country": "US", "asn": "AS64500 Example Net", "malware": "QakBot"}]
    arguments = dict(
        run_id="test-run",
        period_start=NOW - 7 * day,
        period_end=NOW,
        generated_at=NOW,
        kpis=ReportKpis(
            cve_critical_count=261,
            cve_critical_trend_pct=None,
            cve_high_count=1037,
            kev_new_count=len(kev),
            kev_urgent_count=0,
            kev_ransomware_count=0,
            mean_time_to_kev_days=None,
            c2_active_count=1,
            malicious_url_count=3,
            top_countries=[],
            top_vendors=[],
            cwe_distribution=[],
            kev_new_trend_pct=None,
            c2_active_trend_pct=None,
            malicious_url_trend_pct=None,
        ),
        cve_df=pl.DataFrame(
            {
                "cve_id": [CVE, "CVE-2026-9002", "CVE-2026-0001"],
                "cvss_v3_score": [10.0, 9.8, 9.8],
                "cvss_v3_severity": ["CRITICAL"] * 3,
                "description": [critical_description, "Second flaw.", "Already exploited."],
                "cwe_ids": [["CWE-78"], ["CWE-787"], ["CWE-287"]],
                "vendor": ["acme", None, "acme"],
            }
        ),
        kev_df=pl.DataFrame(kev) if kev else pl.DataFrame({c: [] for c in _KEV_COLUMNS}),
        epss_by_id={
            CVE: {"epss_score": 0.12},
            "CVE-2026-0001": {"epss_score": 0.82},
            "CVE-2026-0002": {"epss_score": 0.049},
            "CVE-2026-0003": {"epss_score": 0.002},
        },
        ip_frame=pl.DataFrame(
            {"ip_address": ["203.0.113.10"], "status": ["online"], "source": ["feodo"], "malware": ["QakBot"]}
        ),
        c2_items=build_c2_items(c2),
        asn_pool=c2,
        kev_weekly=[3, 1, 4, 2, 2, 5, 1, 0, 2, 3, 4, len(kev)],
        url_frame=pl.DataFrame(
            {
                "url": [PHISHING_URL, "https://a.vercel.app/", "https://bank.example/login"],
                "sources": [["openphish"]] * 3,
                "date_added": [NOW - day] * 3,
                "url_status": ["online"] * 3,
                "tags": [[], [], []],
            }
        ),
        breach_items=[
            {
                "name": breach_name,
                "pwn_count": 57678,
                "breach_date": "2026-12-01",
                "is_verified": True,
                "data_classes": ["Email addresses", "Passwords"],
            },
        ],  # fmt: skip
        breaches_count=1,
        breaches_accounts=57678,
        ransomware_posts_week=week,
        ransomware_posts_history=[*week, post("Alpha", NOW - 8 * day), post("Alpha", NOW - 9 * day)],
        sources_status={**dict.fromkeys(_SOURCES_OK, "ok"), **(status or {})},
    )
    arguments.update(overrides)
    return build_pdf_context(**arguments)

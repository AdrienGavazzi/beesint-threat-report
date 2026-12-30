from datetime import UTC, date, datetime

import polars as pl
import pytest
from report_sample import CVE, NOW, kev_row, post, sample_context

from beesint_threat_report.load.cwe_effects import effect_of
from beesint_threat_report.load.malware_uses import use_of
from beesint_threat_report.load.pdf_context import (
    _c2_cross_confirmed,
    _format_accounts,
    _format_breach_count,
    _format_chance,
    _free_host,
    _host_of,
    _join,
    _plain_action,
    _product_name,
    _trend_of,
    _what_attacker_can_do,
    build_breach_items,
    build_c2_items,
    build_malicious_url_items,
    format_period,
)
from beesint_threat_report.validate.schemas import BreachEntry

# ---- build_c2_items: passthrough des champs d'enrichissement (Shodan/Spamhaus/GreyNoise) ----


def test_build_c2_items_carries_new_enrichment_fields():
    top_ips = [
        {
            "ip": "1.1.1.1",
            "country": "US",
            "asn": "AS13335",
            "malware": "Heodo",
            "first_seen": "2026-07-01",
            "last_seen": "2026-07-08",
            "lat": 1.0,
            "lon": 2.0,
            "open_ports": [22, 443],
            "known_cves": ["CVE-2024-0001"],
            "confirmed_by_spamhaus": True,
            "greynoise_classification": "malicious",
            "shodan_has_data": True,
            "mitre_techniques": ["T1071.001", "T1105", "T1204.002"],
        }
    ]
    items = build_c2_items(top_ips)
    assert items[0]["open_ports"] == [22, 443]
    assert items[0]["known_cves"] == ["CVE-2024-0001"]
    assert items[0]["confirmed_by_spamhaus"] is True
    assert items[0]["greynoise_classification"] == "malicious"
    assert items[0]["shodan_has_data"] is True
    assert items[0]["mitre_techniques"] == ["T1071.001", "T1105", "T1204.002"]


def test_build_c2_items_defaults_when_enrichment_missing():
    items = build_c2_items([{"ip": "2.2.2.2"}])
    assert items[0]["open_ports"] == []
    assert items[0]["known_cves"] == []
    assert items[0]["confirmed_by_spamhaus"] is False
    assert items[0]["greynoise_classification"] is None
    assert items[0]["shodan_has_data"] is False
    assert items[0]["mitre_techniques"] == []


# ---- build_malicious_url_items: champ "sources" (merge PhishTank) --------------------------


def test_build_malicious_url_items_carries_sources():
    df = pl.DataFrame(
        {
            "url": ["http://a.example"],
            "threat": ["phishing"],
            "tags": [["x"]],
            "date_added": [datetime(2026, 7, 1)],
            "sources": [["urlhaus", "phishtank"]],
        }
    )
    items = build_malicious_url_items(df)
    assert items[0]["sources"] == ["urlhaus", "phishtank"]


def test_build_malicious_url_items_defaults_sources_to_urlhaus_when_column_absent():
    df = pl.DataFrame(
        {
            "url": ["http://a.example"],
            "threat": ["phishing"],
            "tags": [["x"]],
            "date_added": [datetime(2026, 7, 1)],
        }
    )
    items = build_malicious_url_items(df)
    assert items[0]["sources"] == ["urlhaus"]


# ---- _c2_cross_confirmed -----------------------------------------------------------------


def test_c2_cross_confirmed_none_when_no_enrichment_source_ran():
    c2_items = [{"confirmed_by_spamhaus": True, "greynoise_classification": "malicious", "shodan_has_data": True}]
    result = _c2_cross_confirmed(
        c2_items,
        sources_status={"shodan_internetdb": "failed", "spamhaus_drop": "failed", "greynoise": "skipped:no_api_key"},
    )
    assert result is None


def test_c2_cross_confirmed_none_when_no_c2_items():
    result = _c2_cross_confirmed([], sources_status={"spamhaus_drop": "ok"})
    assert result is None


def test_c2_cross_confirmed_counts_items_with_two_plus_signals():
    c2_items = [
        {"confirmed_by_spamhaus": True, "greynoise_classification": "malicious", "shodan_has_data": True},  # 3 signaux
        {"confirmed_by_spamhaus": True, "greynoise_classification": None, "shodan_has_data": False},  # 1 signal
        {
            "confirmed_by_spamhaus": False,
            "greynoise_classification": "unknown",
            "shodan_has_data": True,
        },  # 1 signal (unknown ne compte pas)
    ]
    result = _c2_cross_confirmed(
        c2_items, sources_status={"spamhaus_drop": "ok", "greynoise": "ok", "shodan_internetdb": "ok"}
    )
    assert result == {"confirmed": 1, "total": 3}


def test_c2_cross_confirmed_greynoise_unknown_is_not_a_signal():
    c2_items = [{"confirmed_by_spamhaus": True, "greynoise_classification": "unknown", "shodan_has_data": False}]
    result = _c2_cross_confirmed(c2_items, sources_status={"greynoise": "ok"})
    assert result == {"confirmed": 0, "total": 1}


# ---- Breaches This Week (CDC Phase P5) --------------------------------------------------------


def _breach_entry(**overrides) -> BreachEntry:
    base = dict(
        name="ExampleCorp",
        title="ExampleCorp",
        domain="example.com",
        breach_date=datetime(2026, 6, 1, tzinfo=UTC),
        added_date=datetime(2026, 6, 5, tzinfo=UTC),
        pwn_count=1_200_000,
        data_classes=["Email addresses", "Passwords"],
        is_verified=True,
        is_sensitive=False,
        description="Example breach description.",
    )
    base.update(overrides)
    return BreachEntry(**base)


def test_format_breach_count_thresholds():
    assert _format_breach_count(500) == "500"
    assert _format_breach_count(1_500) == "2K"
    assert _format_breach_count(2_500_000) == "2.5M"
    assert _format_breach_count(3_000_000_000) == "3.0B"


def test_build_breach_items_computes_severity_and_formats_pwn_count():
    items = build_breach_items([_breach_entry()], breachdirectory_count=0)
    assert items[0]["severity"] == "CRITICAL"
    assert items[0]["pwn_count_formatted"] == "1.2M"
    assert items[0]["name"] == "ExampleCorp"


def test_build_breach_items_only_spotlight_gets_breachdirectory_count():
    items = build_breach_items(
        [_breach_entry(name="First"), _breach_entry(name="Second", pwn_count=100)], breachdirectory_count=7
    )
    assert items[0]["breachdirectory_count"] == 7
    assert items[1]["breachdirectory_count"] is None


def test_build_breach_items_truncates_long_description():
    long_desc = "x" * 500
    items = build_breach_items([_breach_entry(description=long_desc)], breachdirectory_count=0)
    assert len(items[0]["description"]) == 140
    assert items[0]["description"].endswith("...")


# ---- Phrases ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "text"),
    [(None, "not scored yet"), (0.004, "below 1%"), (0.0, "below 1%"), (0.82, "82%"), (0.996, "above 99%")],
)
def test_format_chance_never_claims_certainty(score, text):
    assert _format_chance(score) == text


def test_format_accounts_rounds_down():
    assert _format_accounts(1_990_000) == "1.9 million"
    assert _format_accounts(999_999) == "999,999"


def test_join_handles_every_length():
    assert [_join([]), _join(["a"]), _join(["a", "b"]), _join(["a", "b", "c"])] == ["", "a", "a and b", "a, b and c"]


def test_format_period_shows_the_year_only_when_needed():
    assert format_period(date(2026, 12, 21), date(2026, 12, 28)) == "21 to 28 December 2026"
    assert format_period(date(2026, 11, 28), date(2026, 12, 5)) == "28 November to 5 December 2026"
    assert format_period(date(2026, 12, 29), date(2027, 1, 4)) == "29 December 2026 to 4 January 2027"


def test_product_name_does_not_repeat_the_vendor():
    assert _product_name("Microsoft", "Microsoft Exchange") == "Microsoft Exchange"
    assert _product_name("Ivanti", "Sentry") == "Ivanti Sentry"
    assert _product_name(None, None) == "Unknown product"


def test_what_attacker_can_do_drops_the_product_name():
    text = "Acme Mail contains a path traversal vulnerability that allows a remote attacker to read any file."
    assert _what_attacker_can_do(text, 170) == "A remote attacker can read any file."
    assert _what_attacker_can_do("Acme Mail contains a buffer overflow vulnerability.", 170) == (
        "Buffer overflow vulnerability."
    )


def test_free_host_only_matches_real_subdomains():
    assert _free_host("https://a.pages.dev/x") == "pages.dev"
    assert _free_host("https://a.bolt.host/") == "bolt.host"
    assert _free_host("https://a.blogspot.co.uk/") == "blogspot.com"
    assert _free_host("https://sites.google.com/view/x") == "sites.google.com"
    assert _free_host("https://docs.google.com/x") is None
    assert _free_host("https://evilpages.dev/") is None
    assert _free_host("https://[bad") is None


# ---- Couverture et échéances --------------------------------------------------------------------


def test_cover_counts_late_and_coming_deadlines():
    context = sample_context()
    # 1 échéance passée (23/12), 1 le jeudi 31/12, 1 le vendredi 01/01, rapport du mardi 29/12.
    assert context["cover"]["title"] == "One patch deadline has already passed. Two more fall by Friday."
    assert [r["state"] for g in context["patch"]["groups"] for r in g["rows"]] == [
        "6 days late",
        "2 days left",
        "3 days left",
    ]
    assert [bool(r["late"]) for r in context["cover"]["timeline"]["rows"]] == [True, False, False]
    assert context["period"] == "22 to 29 December 2026"


def test_cover_deadline_on_report_day_is_not_late():
    context = sample_context(kev=[kev_row("CVE-2026-1", due=date(2026, 12, 29))])
    assert context["cover"]["title"] == "One patch deadline falls today."
    assert context["cover"]["has_late"] is False


def test_cover_without_exploited_flaw():
    context = sample_context(kev=[])
    assert context["cover"]["title"] == "No new exploited flaw this week."
    assert context["cover"]["timeline"] is None
    assert context["patch"] is None


def test_cover_says_when_the_source_failed_instead_of_zero():
    context = sample_context(kev=[], status={"kev": "failed"})
    assert context["cover"]["title"] == "The list of exploited flaws could not be read."


def test_patch_section_names_the_most_likely_target():
    patch = sample_context(previous_kev_count=9)["patch"]
    assert patch["title"] == "Patch Acme Mail first"
    assert "CVE-2026-0001 has an 82% chance" in patch["lead"]
    assert "The next highest is Beta VPN, at 5%." in patch["lead"]
    assert "CISA listed 9 flaws the week before." in patch["lead"]
    assert "ransomware groups use the flaws in Beta VPN." in patch["note"]


# ---- Sections -----------------------------------------------------------------------------------


def test_new_flaws_lead_uses_full_counts_and_skips_exploited_ones():
    new = sample_context()["new_flaws"]
    assert new["lead"].startswith("261 critical and 1,037 high-severity vulnerabilities were published this week.")
    assert "One of them scores 10 out of 10." in new["lead"]
    # CVE-2026-0001 est déjà exploitée : elle n'est pas dans le tableau.
    assert [r["cve_id"] for r in new["rows"]] == [CVE, "CVE-2026-9002"]


def test_ransomware_section_counts_and_hides_unknown_sectors():
    section = sample_context()["ransomware"]
    assert section["title"] == "Ransomware groups claimed 4 victims in 7 days"
    assert section["map_note"].startswith("3 victims in 2 countries. The other one was published without a country.")
    assert [s["label"] for s in section["sectors"]] == ["Healthcare"]
    assert "That is 100% more than the 7 days before." in section["lead"]
    alpha = next(g for chart in section["charts"] for g in chart["groups"] if g["name"] == "Alpha")
    assert (alpha["count"], alpha["before"], alpha["countries"]) == (3, 2, "United States 2, France 1")


def test_ransomware_no_week_comparison_on_a_long_window():
    section = sample_context(period_start=datetime(2026, 12, 1, 23, tzinfo=UTC))["ransomware"]
    # Toujours sept jours face aux sept précédents, quelle que soit la période du rapport.
    assert section["title"].endswith("in 7 days")
    assert section["lead"].startswith("Seven days up to 29 December.")


@pytest.mark.parametrize(
    ("source", "section"),
    [("nvd", "new_flaws"), ("ransomware_live", "ransomware"), ("hibp", "breaches"), ("feodo", "servers")],
)
def test_failed_source_empties_its_section(source, section):
    status = {source: "failed", "threatfox": "skipped:no_auth_key"}
    assert sample_context(status=status)[section] is None


def test_links_section_counts_free_hosts():
    links = sample_context()["links"]
    assert "At least 2 of the 3 phishing links" in links["lead"]
    assert "67%" in links["lead"]
    assert "not available" in sample_context(status={"openphish": "failed"})["links"]["lead"]


def test_servers_section_shows_uses_and_no_address():
    servers = sample_context()["servers"]
    assert servers["lead"].startswith("1 server is listed as controlling infected machines.")
    assert servers["uses"][0]["families"] == "QakBot"
    assert "203" not in str(servers)


def test_sources_section_lists_what_is_missing():
    sources = sample_context(status={"nvd": "failed", "greynoise": "skipped:no_api_key"})["sources"]
    assert sources["title"].endswith("two missing")
    assert sources["lead"].startswith("New vulnerabilities are absent or incomplete")
    assert [r["name"] for r in sources["rows"] if not r["ok"]] == [
        "National Vulnerability Database (NIST)",
        "GreyNoise",
    ]


def test_posts_keep_no_victim_identity():
    assert set(type(post("Alpha", NOW)).model_fields) == {
        "group_name",
        "activity",
        "country",
        "discovered",
        "published",
    }


@pytest.mark.parametrize(
    ("weekly", "trend"),
    [([0, 0, 0, 0, 3], "new"), ([2, 2, 2, 2, 4], "rising"), ([2, 2, 2, 2, 3], "other"), ([9, 0, 0, 0, 0], "other")],
)
def test_trend_of_a_ransomware_group(weekly, trend):
    assert _trend_of(weekly) == trend


def test_plain_action_rewrites_cisa_boilerplate_and_keeps_specific_advice():
    boilerplate = "Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance."
    assert _plain_action(boilerplate) == "Apply the vendor's fix, or stop using it."
    assert _plain_action("Apply updates per vendor instructions.") == "Install the vendor's update."
    assert _plain_action("Disable the web console.") == "Disable the web console."
    assert _plain_action("") == "Install the vendor's update."


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("http://203.0.113.10/x", "bare IP address"),
        ("https://login.example.co.uk/a", "example.co.uk"),
        ("https://a.b.example.com/", "example.com"),
        ("https://fake.netlify.app/", "netlify.app"),
        ("not a url", "unreadable address"),
    ],
)
def test_host_of_groups_links(url, host):
    assert _host_of(url) == host


def test_cwe_effect_takes_the_first_known_weakness():
    assert effect_of(["CWE-99999", "CWE-78"]) == "Run their own commands"
    assert effect_of(["CWE-99999"]) == "Other"
    assert effect_of(["NVD-CWE-noinfo"]) is None
    assert effect_of(None) is None


def test_malware_use_ignores_spelling():
    assert use_of("Cobalt Strike") == "Remote control of a machine"
    assert use_of("win.unheard_of") == "Other or not classified"


def test_tiny_phishing_share_has_no_title_nor_bar():
    """Semaine réelle : 300 liens d'hameçonnage pour 129 868 de logiciels malveillants, soit « 0 % »."""
    day = NOW.replace(hour=0)
    urls = [f"https://login{i}.pages.dev/a" for i in range(2)] + [f"http://203.0.113.{i}/x" for i in range(98)]
    frame = pl.DataFrame(
        {
            "url": urls,
            "sources": [["openphish"]] * 2 + [["urlhaus"]] * 98,
            "date_added": [day] * 100,
            "url_status": ["online"] * 100,
            "tags": [["elf"]] * 100,
        }
    )
    links = sample_context(url_frame=frame)["links"]
    assert links["types"] == [] and links["types_title"] == ""
    assert "of the 2 phishing links" in links["lead"] and "98 new links" in links["lead"]

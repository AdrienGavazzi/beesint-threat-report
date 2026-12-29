from datetime import UTC, datetime

import httpx
import pytest
import respx
from conftest import load_fixture

from beesint_threat_report.extract.nvd import _build_headers, _extract_cvss, fetch_cves

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

PERIOD_START = datetime(2026, 6, 1, tzinfo=UTC)
PERIOD_END = datetime(2026, 6, 8, tzinfo=UTC)


@pytest.mark.asyncio
async def test_fetch_cves_pagination_normale():
    fixture = load_fixture("nvd_response.json")
    with respx.mock(base_url=NVD_URL) as mock:
        mock.get("").mock(return_value=httpx.Response(200, json=fixture))
        async with httpx.AsyncClient() as client:
            result = await fetch_cves(
                client, PERIOD_START, PERIOD_END, api_key=None, max_results=2000, base_url=NVD_URL
            )
    assert len(result) == 2
    assert result[0]["cve_id"] == "CVE-2026-10001"
    assert result[0]["cvss_v3_score"] == 9.8
    assert result[0]["vendor"] == "acme"
    assert result[0]["cwe_ids"] == ["CWE-79"]


@pytest.mark.asyncio
async def test_fetch_cves_max_results_cap_no_exception():
    fixture = load_fixture("nvd_response.json")
    with respx.mock(base_url=NVD_URL) as mock:
        mock.get("").mock(return_value=httpx.Response(200, json=fixture))
        async with httpx.AsyncClient() as client:
            result = await fetch_cves(client, PERIOD_START, PERIOD_END, api_key=None, max_results=1, base_url=NVD_URL)
    assert len(result) == 1


@pytest.mark.asyncio
async def test_fetch_cves_429_then_success_retries():
    fixture = load_fixture("nvd_response.json")
    with respx.mock(base_url=NVD_URL) as mock:
        route = mock.get("")
        route.side_effect = [
            httpx.Response(429),
            httpx.Response(429),
            httpx.Response(200, json=fixture),
        ]
        async with httpx.AsyncClient() as client:
            result = await fetch_cves(
                client, PERIOD_START, PERIOD_END, api_key=None, max_results=2000, base_url=NVD_URL
            )
    assert len(result) == 2
    assert route.call_count == 3


def test_build_headers_with_api_key():
    assert _build_headers("secret") == {"apiKey": "secret"}


def test_build_headers_without_api_key():
    assert _build_headers(None) == {}


def _metric(source: str, score: float, severity: str, kind: str = "Primary") -> dict:
    return {"source": source, "type": kind, "cvssData": {"baseScore": score, "baseSeverity": severity}}


def test_extract_cvss_falls_back_to_the_publisher_score_when_nvd_has_not_scored():
    """Cas réel de la semaine du 21/12/2026 : 230 CVE critiques sur 252 n'avaient que cette note."""
    cve = {"metrics": {"cvssMetricV31": [_metric("security@vendor.example", 9.8, "CRITICAL", "Secondary")]}}
    score, severity, scored_by = _extract_cvss(cve)
    assert (score, severity) == (9.8, "CRITICAL")
    assert scored_by != "NVD"


def test_extract_cvss_prefers_the_nvd_score():
    cve = {
        "metrics": {
            "cvssMetricV31": [
                _metric("security@vendor.example", 9.8, "CRITICAL", "Secondary"),
                _metric("nvd@nist.gov", 7.5, "HIGH"),
            ]
        }
    }
    assert _extract_cvss(cve)[:2] == (7.5, "HIGH")


def test_extract_cvss_reads_v4_when_it_is_the_only_score():
    cve = {"metrics": {"cvssMetricV40": [_metric("security@vendor.example", 9.3, "CRITICAL", "Secondary")]}}
    assert _extract_cvss(cve)[:2] == (9.3, "CRITICAL")


def test_extract_cvss_without_any_score():
    assert _extract_cvss({"metrics": {}})[0] is None


@pytest.mark.asyncio
async def test_fetch_cves_does_not_filter_by_severity_and_drops_rejected():
    fixture = load_fixture("nvd_response.json")
    fixture["vulnerabilities"][1]["cve"]["vulnStatus"] = "Rejected"
    with respx.mock(base_url=NVD_URL) as mock:
        route = mock.get("").mock(return_value=httpx.Response(200, json=fixture))
        async with httpx.AsyncClient() as client:
            result = await fetch_cves(
                client, PERIOD_START, PERIOD_END, api_key=None, max_results=2000, base_url=NVD_URL
            )
    # le filtre de gravité de l'API ignore les CVE notées par leur éditeur seul
    assert "cvssV3Severity" not in route.calls[0].request.url.params
    assert [r["cve_id"] for r in result] == ["CVE-2026-10001"]

import gzip
from contextlib import nullcontext
from datetime import date

import httpx
import pytest
import respx

from beesint_threat_report.transform import geoloc
from beesint_threat_report.transform.geoloc import enrich_ips_geoloc

BASE = "https://download.db-ip.com/free"
TODAY = date(2027, 1, 2)
CITY = {
    "203.0.113.10": {
        "city": {"names": {"en": "New York"}},
        "country": {"names": {"en": "United States"}},
        "location": {"latitude": 40.7, "longitude": -74.0},
    }
}
ASN = {"203.0.113.10": {"autonomous_system_number": 64500, "autonomous_system_organization": "Example Net"}}


def _fake_reader(monkeypatch) -> None:
    """Remplace la lecture MMDB : `maxminddb` sait lire une base, pas en fabriquer une."""
    monkeypatch.setattr(geoloc.maxminddb, "open_database", lambda path: nullcontext(CITY if "city" in path else ASN))


def _ok() -> httpx.Response:
    return httpx.Response(200, content=gzip.compress(b"mmdb"))


async def _enrich(ips: list[str]) -> dict[str, dict]:
    async with httpx.AsyncClient() as client:
        return await enrich_ips_geoloc(client, ips, BASE, TODAY)


@pytest.mark.asyncio
async def test_lookup_keeps_the_fields_used_by_the_report(monkeypatch):
    _fake_reader(monkeypatch)
    with respx.mock() as mock:
        mock.get(f"{BASE}/dbip-city-lite-2027-01.mmdb.gz").mock(return_value=_ok())
        mock.get(f"{BASE}/dbip-asn-lite-2027-01.mmdb.gz").mock(return_value=_ok())
        result = await _enrich(["203.0.113.10", "10.0.0.1"])

    assert result == {
        "203.0.113.10": {
            "lat": 40.7,
            "lon": -74.0,
            "country": "United States",
            "city": "New York",
            "asn": "AS64500 Example Net",
        }
    }


@pytest.mark.asyncio
async def test_previous_month_is_used_when_the_new_file_is_not_published(monkeypatch):
    _fake_reader(monkeypatch)
    with respx.mock() as mock:
        for kind in ("city", "asn"):
            mock.get(f"{BASE}/dbip-{kind}-lite-2027-01.mmdb.gz").mock(return_value=httpx.Response(404))
            mock.get(f"{BASE}/dbip-{kind}-lite-2026-12.mmdb.gz").mock(return_value=_ok())
        result = await _enrich(["203.0.113.10"])

    assert result["203.0.113.10"]["country"] == "United States"


@pytest.mark.asyncio
async def test_download_failure_is_raised(monkeypatch):
    _fake_reader(monkeypatch)
    with respx.mock() as mock:
        mock.get(f"{BASE}/dbip-city-lite-2027-01.mmdb.gz").mock(return_value=httpx.Response(403))
        with pytest.raises(httpx.HTTPStatusError):
            await _enrich(["203.0.113.10"])

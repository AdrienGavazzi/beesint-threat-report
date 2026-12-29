import httpx
import pytest
import respx
from conftest import FIXTURES_DIR

from beesint_threat_report.extract.urlhaus import UrlhausError, fetch_urlhaus_online
from beesint_threat_report.validate.schemas import UrlhausEntry

FEED_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/online.csv"
KEYED_URL = FEED_URL.format(auth_key="k3y")
CSV = (FIXTURES_DIR / "urlhaus_online.csv").read_text()


@pytest.mark.asyncio
async def test_fetch_urlhaus_online_parses_csv_export():
    with respx.mock() as mock:
        mock.get(KEYED_URL).mock(return_value=httpx.Response(200, text=CSV))
        async with httpx.AsyncClient() as client:
            result = await fetch_urlhaus_online(client, FEED_URL, "k3y")

    assert [r["url"] for r in result] == ["http://evil.example/mal.exe", "http://bad.example/b"]
    assert result[0]["host"] == "evil.example"
    assert result[0]["tags"] == ["elf", "Mozi"]
    assert result[1]["tags"] == []
    entry = UrlhausEntry.model_validate(result[0])
    assert entry.date_added.isoformat() == "2026-06-01T10:00:00+00:00"


@pytest.mark.asyncio
async def test_urlhaus_error_never_contains_the_key():
    """L'adresse d'export contient la clé, et les logs GitHub Actions de ce dépôt sont publics."""
    with respx.mock() as mock:
        mock.get(KEYED_URL).mock(return_value=httpx.Response(401, json={"query_status": "unauthorized"}))
        async with httpx.AsyncClient() as client:
            with pytest.raises(UrlhausError) as info:
                await fetch_urlhaus_online(client, FEED_URL, "k3y")
    assert str(info.value) == "HTTP 401"
    assert info.value.__cause__ is None and info.value.__context__ is None


@pytest.mark.asyncio
async def test_urlhaus_unknown_csv_format_is_an_error_not_an_empty_week():
    with respx.mock() as mock:
        mock.get(KEYED_URL).mock(return_value=httpx.Response(200, text="<html>maintenance</html>"))
        async with httpx.AsyncClient() as client:
            with pytest.raises(UrlhausError):
                await fetch_urlhaus_online(client, FEED_URL, "k3y")

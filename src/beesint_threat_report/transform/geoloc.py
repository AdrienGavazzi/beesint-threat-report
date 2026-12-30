"""Localisation des serveurs de botnet avec DB-IP Lite (CC BY 4.0, sans clé).

Les bases MMDB du mois sont téléchargées pendant le run puis lues sur place : aucune adresse IP
ne sort de la machine. Remplace ip-api.com, injoignable depuis GitHub Actions.
"""

from __future__ import annotations

import asyncio
import gzip
import logging
import shutil
import tempfile
from datetime import date, timedelta
from pathlib import Path

import httpx
import maxminddb
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)


def _months(today: date) -> list[str]:
    """Mois en cours puis précédent : le fichier du mois n'est pas publié dès le 1er."""
    previous = today.replace(day=1) - timedelta(days=1)
    return [f"{today:%Y-%m}", f"{previous:%Y-%m}"]


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, httpx.TransportError):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return status == 429 or status >= 500
    return False


@retry(
    reraise=True,
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=1, min=1, max=10),
    retry=retry_if_exception(_is_retryable),
)
async def _download(client: httpx.AsyncClient, url: str, target: Path) -> None:
    async with client.stream("GET", url) as response:
        response.raise_for_status()
        with target.open("wb") as fh:
            async for chunk in response.aiter_bytes():
                fh.write(chunk)


def _gunzip(source: Path, target: Path) -> None:
    with gzip.open(source, "rb") as src, target.open("wb") as dst:
        shutil.copyfileobj(src, dst)


async def _fetch_database(client: httpx.AsyncClient, base_url: str, kind: str, folder: Path, today: date) -> Path:
    current, previous = _months(today)
    archive = folder / f"{kind}.mmdb.gz"
    try:
        await _download(client, f"{base_url}/dbip-{kind}-lite-{current}.mmdb.gz", archive)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 404:
            raise
        logger.info("geoloc: base %s de %s pas encore publiée, reprise de %s", kind, current, previous)
        await _download(client, f"{base_url}/dbip-{kind}-lite-{previous}.mmdb.gz", archive)
    database = folder / f"{kind}.mmdb"
    await asyncio.to_thread(_gunzip, archive, database)
    archive.unlink()
    return database


def _lookup(ips: list[str], city_path: Path, asn_path: Path) -> dict[str, dict]:
    results: dict[str, dict] = {}
    with maxminddb.open_database(str(city_path)) as cities, maxminddb.open_database(str(asn_path)) as networks:
        for ip in ips:
            try:
                place = cities.get(ip) or {}
                network = networks.get(ip) or {}
            except ValueError:  # adresse mal formée
                continue
            if not place and not network:
                continue
            location = place.get("location", {})
            number = network.get("autonomous_system_number")
            organisation = network.get("autonomous_system_organization", "")
            results[ip] = {
                "lat": location.get("latitude"),
                "lon": location.get("longitude"),
                "country": place.get("country", {}).get("names", {}).get("en"),
                "city": place.get("city", {}).get("names", {}).get("en"),
                # Même forme que l'ancienne source (« AS15169 Google LLC ») : le JSON public la publie.
                "asn": f"AS{number} {organisation}".strip() if number else None,
            }
    return results


async def enrich_ips_geoloc(client: httpx.AsyncClient, ips: list[str], base_url: str, today: date) -> dict[str, dict]:
    with tempfile.TemporaryDirectory(prefix="dbip-") as tmp:
        folder = Path(tmp)
        city_path = await _fetch_database(client, base_url, "city", folder, today)
        asn_path = await _fetch_database(client, base_url, "asn", folder, today)
        return _lookup(ips, city_path, asn_path)

from __future__ import annotations

import csv
from urllib.parse import urlparse

import httpx
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, httpx.TransportError):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return status == 429 or status >= 500
    return False


_urlhaus_retry = retry(
    reraise=True,
    stop=stop_after_attempt(5),
    wait=wait_exponential(multiplier=1, min=1, max=30),
    retry=retry_if_exception(_is_retryable),
)


class UrlhausError(RuntimeError):
    """Erreur sans URL : l'adresse d'export contient la clé, elle ne doit finir ni dans les logs
    publics de GitHub Actions ni dans Sentry."""


def _map_urlhaus_item(item: dict) -> dict:
    # abuse.ch renvoie "YYYY-MM-DD HH:MM:SS UTC" — suffixe non-ISO8601 que Pydantic
    # rejette tel quel ; on le retire, _force_utc (validate/schemas.py) rattache le tz.
    date_added = item["dateadded"]
    if isinstance(date_added, str) and date_added.endswith(" UTC"):
        date_added = date_added[: -len(" UTC")]
    # l'API réelle ne renvoie pas de champ "host" — dérivé du netloc de l'URL elle-même
    # (vérifié empiriquement contre json_online, cf. CDC §5 recherche empirique).
    host = item.get("host") or urlparse(item["url"]).netloc
    return {
        "url": item["url"],
        "url_status": item["url_status"],
        "date_added": date_added,
        "threat": item["threat"],
        # abuse.ch renvoie explicitement "tags": null (pas juste une clé absente) pour les URL
        # sans tag — `.get("tags", [])` ne défaultait que sur clé absente, jamais sur None,
        # donc UrlhausEntry.tags (list[str]) rejetait ces lignes. Vérifié empiriquement contre
        # le flux réel json_online (2026-07-19) : 440/16047 lignes en quarantaine, 100% pour
        # cette exacte raison (root cause de la spam quarantine ~4000 occurrences/semaine).
        "tags": item.get("tags") or [],
        "host": host,
        "reporter": item.get("reporter"),
    }


def _parse_csv(text: str) -> list[dict]:
    """Export CSV abuse.ch : lignes de commentaire en `#`, dont la dernière est l'en-tête
    (`# id,dateadded,url,...`)."""
    header: list[str] | None = None
    lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("#"):
            candidate = [c.strip().strip('"') for c in line.lstrip("# ").split(",")]
            if "url" in candidate and "dateadded" in candidate:
                header = candidate
        elif line.strip():
            lines.append(line)
    if header is None:
        # en-tête non commenté
        first = [c.strip().strip('"') for c in lines[0].split(",")] if lines else []
        if "url" not in first or "dateadded" not in first:
            raise UrlhausError("en-tête CSV introuvable, format amont changé ?")
        header, lines = first, lines[1:]
    rows = []
    for row in csv.DictReader(lines, fieldnames=header, skipinitialspace=True):
        tags = (row.get("tags") or "").strip()
        row["tags"] = [t.strip() for t in tags.split(",") if t.strip() and t.strip() != "None"]
        rows.append(row)
    return rows


@_urlhaus_retry
async def _get_export(client: httpx.AsyncClient, url: str) -> str:
    response = await client.get(url)
    response.raise_for_status()
    return response.text


async def fetch_urlhaus_online(client: httpx.AsyncClient, feed_url: str, auth_key: str) -> list[dict]:
    """Export "online" : adresses malveillantes encore actives. `feed_url` contient `{auth_key}`."""
    failure = ""
    text = ""
    try:
        text = await _get_export(client, feed_url.format(auth_key=auth_key))
    except httpx.HTTPStatusError as exc:
        failure = f"HTTP {exc.response.status_code}"
    except httpx.HTTPError as exc:
        failure = type(exc).__name__
    if failure:  # levée hors du except : aucune trace de l'exception d'origine, donc de l'URL
        raise UrlhausError(failure)
    return [_map_urlhaus_item(row) for row in _parse_csv(text)]

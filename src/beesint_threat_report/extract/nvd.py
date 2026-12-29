from __future__ import annotations

import logging
from datetime import datetime

import httpx
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

logger = logging.getLogger(__name__)

_NVD_RESULTS_PER_PAGE = 2000
_NVD_SOURCE = "nvd@nist.gov"
_CISA_ADP_SOURCE = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
_CVSS_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")
_KNOWN_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, httpx.TransportError):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        return status == 429 or status >= 500
    return False


_nvd_retry = retry(
    reraise=True,
    stop=stop_after_attempt(5),
    wait=wait_exponential(multiplier=1, min=1, max=30),
    retry=retry_if_exception(_is_retryable),
)


def _format_nvd_datetime(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _paginate_params(start_index: int, results_per_page: int) -> dict[str, str | int]:
    return {"startIndex": start_index, "resultsPerPage": results_per_page}


def _build_headers(api_key: str | None) -> dict[str, str]:
    return {"apiKey": api_key} if api_key else {}


def _extract_vendor(cve: dict) -> str | None:
    for config in cve.get("configurations", []) or []:
        for node in config.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                criteria = match.get("criteria")
                if not criteria:
                    continue
                parts = criteria.split(":")
                if len(parts) > 3 and parts[3]:
                    return parts[3]
    return None


def _extract_description(cve: dict) -> str:
    for desc in cve.get("descriptions", []) or []:
        if desc.get("lang") == "en":
            return desc.get("value", "")
    return ""


def _extract_cwe_ids(cve: dict) -> list[str]:
    cwe_ids: list[str] = []
    for weakness in cve.get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            value = desc.get("value")
            # NVD et l'éditeur citent souvent la même faiblesse : la compter une seule fois.
            if desc.get("lang") == "en" and value and value not in cwe_ids:
                cwe_ids.append(value)
    return cwe_ids


def _score_source_label(source: str | None) -> str:
    """Nom lisible de l'organisme qui a noté la faille (champ `source` d'une métrique NVD)."""
    if not source:
        return "vendor"
    if source == _NVD_SOURCE:
        return "NVD"
    if source == _CISA_ADP_SOURCE:
        return "CISA"
    return source.rsplit("@", 1)[-1] if "@" in source else "vendor"


def _extract_cvss(cve: dict) -> tuple[float | None, str | None, str | None]:
    """(score, sévérité, organisme). Note de NVD d'abord, sinon celle de l'éditeur ou de la CISA ;
    à organisme égal, CVSS 3.1 puis 3.0 puis 4.0. NVD ne note plus qu'une minorité des failles :
    s'en tenir à ses notes ferait disparaître la plupart des critiques."""
    metrics = cve.get("metrics", {}) or {}
    candidates = [entry for key in _CVSS_METRIC_KEYS for entry in metrics.get(key) or []]
    candidates = [entry for entry in candidates if (entry.get("cvssData") or {}).get("baseScore") is not None]
    if not candidates:
        return None, None, None
    # min() est stable : l'ordre des versions est conservé entre deux organismes de même rang.
    chosen = min(candidates, key=lambda entry: entry.get("source") != _NVD_SOURCE)
    data = chosen["cvssData"]
    severity = data.get("baseSeverity")
    if severity not in _KNOWN_SEVERITIES:  # "NONE" (score 0.0) n'est pas une gravité exploitable
        severity = None
    return data["baseScore"], severity, _score_source_label(chosen.get("source"))


def _is_rejected(item: dict) -> bool:
    return (item["cve"].get("vulnStatus") or "").lower() == "rejected"


def _map_cve_item(item: dict) -> dict:
    cve = item["cve"]
    score, severity, scored_by = _extract_cvss(cve)
    return {
        "cve_id": cve["id"],
        "published_date": cve["published"],
        "last_modified_date": cve["lastModified"],
        "cvss_v3_score": score,
        "cvss_v3_severity": severity,
        "cvss_source": scored_by,
        "description": _extract_description(cve),
        "cwe_ids": _extract_cwe_ids(cve),
        "vendor": _extract_vendor(cve),
        "references": [ref.get("url") for ref in cve.get("references", []) if ref.get("url")],
    }


@_nvd_retry
async def _fetch_page(client: httpx.AsyncClient, base_url: str, params: dict, headers: dict) -> dict:
    response = await client.get(base_url, params=params, headers=headers)
    response.raise_for_status()
    return response.json()


async def fetch_cves(
    client: httpx.AsyncClient,
    period_start: datetime,
    period_end: datetime,
    api_key: str | None,
    max_results: int,
    base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
) -> list[dict]:
    """Toutes les CVE publiées sur [period_start, period_end], failles rejetées exclues.

    Pas de filtre `cvssV3Severity` : côté NVD il ne porte que sur les notes de NVD, donc ignore
    les failles notées seulement par leur éditeur (22 critiques vues au lieu de 252 la semaine du
    21/12/2026). Le tri par gravité se fait après, sur nos propres champs.
    Dicts au format canonique (NvdCveRecord), validés ensuite par orchestrate.py."""
    headers = _build_headers(api_key)
    base_params = {
        "pubStartDate": _format_nvd_datetime(period_start),
        "pubEndDate": _format_nvd_datetime(period_end),
    }

    collected: list[dict] = []
    start_index = 0
    total_results = 0
    while start_index < max_results:
        results_per_page = min(_NVD_RESULTS_PER_PAGE, max_results - start_index)
        params = {**base_params, **_paginate_params(start_index, results_per_page)}
        payload = await _fetch_page(client, base_url, params, headers)
        collected.extend(_map_cve_item(v) for v in payload.get("vulnerabilities", []) if not _is_rejected(v))
        total_results = payload.get("totalResults", 0)
        start_index += results_per_page
        if start_index >= total_results:
            break

    if start_index < total_results:
        logger.warning(
            "NVD: cap MAX_RESULTS=%s atteint, résultats tronqués (totalResults=%s)", max_results, total_results
        )
    return collected[:max_results]

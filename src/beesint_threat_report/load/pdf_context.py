"""Contexte du gabarit unique (PDF et page web) : chiffres et phrases du rapport, sans IA.

Règles : aucun appel réseau ; une source en panne donne « not available », jamais zéro ; les noms de
victimes et les liens de fuite n'arrivent jamais ici (cf. RansomwarePost)."""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import UTC, date, datetime, timedelta
from urllib.parse import urlsplit

import polars as pl

from beesint_threat_report.extract.ransomware_live import normalize_group_name
from beesint_threat_report.load import cwe_effects, malware_uses
from beesint_threat_report.load.world_map import CLASSES, build_world_map_svg, map_country_name
from beesint_threat_report.transform.breaches import severity_bucket
from beesint_threat_report.transform.kpis import ReportKpis
from beesint_threat_report.transform.ransomware import (
    build_country_counts,
    build_sector_breakdown,
    build_weekly_victims,
)

_TOP_N_COUNTRIES = 10

_URL_TRUNCATE_LEN = 80

_BREACH_DESC_TRUNCATE_LEN = 140


_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(text: str) -> str:
    """HIBP's `Description` field routinely embeds raw `<a href=...>` markup (links to the
    source article/forum). Autoescape alone would just show the escaped tag soup as literal
    text — this strips it entirely so the description reads as clean prose. Must run BEFORE
    any char-count truncation: truncating raw HTML by character count can cut a tag in half,
    leaving an unclosed element that swallows the rest of the document (confirmed root cause
    of the "everything after Breaches This Week turns into an underlined reddit link" bug)."""
    return re.sub(r"\s+", " ", _HTML_TAG_RE.sub("", text)).strip()


def _truncate_at_word(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    truncated = text[: max_len - 3].rsplit(" ", 1)[0]
    return truncated + "..."


def _chip_breakdown(items: list[dict], key: str, out_key: str, n: int) -> list[dict]:
    """Group-by + count + pct_of_total sur une liste de dicts (pas un DataFrame polars — c2_items/
    malicious_url_items sont déjà des listes Python à ce stade), même forme que _geo_top_countries/
    _cwe_top_items. 1-2 entrées à count=1 chacune ne portent aucun signal de distribution réel
    (même discipline que _HISTOGRAM_MIN_ITEMS) -> [] plutôt qu'un chip-list vide de sens."""
    counted: dict[str, int] = {}
    for item in items:
        value = item.get(key)
        if value:
            counted[value] = counted.get(value, 0) + 1
    if not counted:
        return []
    if len(counted) <= 2 and all(count == 1 for count in counted.values()):
        return []
    total = sum(counted.values())
    rows = sorted(counted.items(), key=lambda kv: kv[1], reverse=True)[:n]
    return [{out_key: name, "count": count, "pct_of_total": round(count / total * 100, 1)} for name, count in rows]


def _c2_cross_confirmed(c2_items: list[dict], sources_status: dict[str, str]) -> dict | None:
    """ "Cross-confirmé" = au moins 2 signaux indépendants parmi les 3 nouvelles sources IP
    (Spamhaus DROP/EDROP match, GreyNoise classification == "malicious", Shodan InternetDB ayant
    des données pour cette IP) — FeodoTracker/ThreatFox eux-mêmes ne comptent pas comme un 4e
    signal, ils sont déjà la source de base de toute la section C2.
    GreyNoise "unknown" ne compte PAS comme confirmation (ça veut dire "non classé", zéro
    information dans un sens ou l'autre) — seul "malicious" est un signal positif. La spec
    initiale envisageait "GreyNoise non-scanner", mais GreyNoise n'a pas de valeur "scanner" en
    classification (vérifié docs.greynoise.io) : "benign" y désigne une IP RIOT (infra de
    confiance connue), pas un scanner — donc "malicious" est le signal le plus proche et le plus
    défendable, cf. extract/greynoise.py.
    Retourne None si aucune des 3 sources n'a répondu "ok" ce run (rien à confirmer réellement -
    évite d'afficher un "0/N" qui laisserait croire à une vérification qui n'a pas eu lieu)."""
    if not any(sources_status.get(name) == "ok" for name in ("shodan_internetdb", "spamhaus_drop", "greynoise")):
        return None
    total = len(c2_items)
    if not total:
        return None
    confirmed = 0
    for item in c2_items:
        signals = sum(
            (
                bool(item.get("confirmed_by_spamhaus")),
                item.get("greynoise_classification") == "malicious",
                bool(item.get("shodan_has_data")),
            )
        )
        if signals >= 2:
            confirmed += 1
    return {"confirmed": confirmed, "total": total}


def build_c2_items(top_ips: list[dict]) -> list[dict]:
    # open_ports/known_cves/confirmed_by_spamhaus/greynoise_classification/shodan_has_data sont
    # déjà posés sur top_ips par orchestrate.py::_build_top_ips (merge post rank_top_n_ips, cf.
    # CDC "Data source integration rule") — cette fonction ne fait que les faire passer dans le
    # dict template-ready, même rôle que pour country/asn/malware ci-dessous.
    return [
        {
            "ip_address": item["ip"],
            "country": item.get("country"),
            "asn": item.get("asn"),
            "malware_family": item.get("malware"),
            "first_seen": item.get("first_seen"),
            "last_online": item.get("last_seen"),
            "lat": item.get("lat"),
            "lon": item.get("lon"),
            "open_ports": item.get("open_ports") or [],
            "known_cves": item.get("known_cves") or [],
            "confirmed_by_spamhaus": bool(item.get("confirmed_by_spamhaus")),
            "greynoise_classification": item.get("greynoise_classification"),
            "shodan_has_data": bool(item.get("shodan_has_data")),
            "mitre_techniques": item.get("mitre_techniques") or [],
        }
        for item in top_ips
    ]


def defang_url(url: str) -> str:
    """`https://site.com/a` devient `hxxps://site[.]com/a`."""
    scheme, sep, rest = url.partition("://")
    if not sep:
        scheme, rest = "", url
    host, slash, path = rest.partition("/")
    return scheme.replace("http", "hxxp") + sep + host.replace(".", "[.]") + slash + path


def build_malicious_url_items(ranked_urlhaus_df: pl.DataFrame) -> list[dict]:
    if ranked_urlhaus_df.height == 0:
        return []
    items = []
    for row in ranked_urlhaus_df.to_dicts():
        # Adresses neutralisées partout (PDF, page web, JSON public) : jamais un lien qui s'ouvre.
        url_full = defang_url(row["url"])
        url = url_full
        if len(url) > _URL_TRUNCATE_LEN:
            # "..." ASCII plutôt que le glyphe unicode "…" : absent des webfonts embarqués
            # (Syne/PJS/JetBrains Mono, subsets Latin), provoquerait un fallback système
            # (police interdite, cf. lot 5 "aucune police système de fallback").
            url = url[: _URL_TRUNCATE_LEN - 3] + "..."
        sources = row.get("sources") or ["urlhaus"]
        # OpenPhish ne publie aucune date : celle du merge est l'heure du run, pas une information.
        date_added = row.get("date_added") if "urlhaus" in sources else None
        items.append(
            {
                "url": url,
                "url_full": url_full,
                "threat_type": row.get("threat"),
                "tags": row.get("tags") or [],
                "date_added": date_added.isoformat() if hasattr(date_added, "isoformat") else date_added,
                # ["urlhaus"] par défaut : lignes construites avant le merge PhishTank (ou runs où
                # PhishTank est skip/failed) n'ont jamais de colonne "sources" du tout.
                "sources": sources,
            }
        )
    return items


def _format_breach_count(n: int) -> str:
    """K/M/B — porté de beesint-jobs/jobs/format_c.py::_format_count(). Les comptes de comptes
    exposés HIBP vont couramment dans les dizaines/centaines de millions ; un entier brut sur une
    .kpi-card ne serait pas lisible."""
    if n >= 1_000_000_000:
        return f"{n / 1_000_000_000:.1f}B"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.0f}K"
    return str(n)


def build_breach_items(ranked_breaches: list, breachdirectory_count: int) -> list[dict]:
    """`ranked_breaches` : list[BreachEntry] déjà classé par pwn_count décroissant (cf.
    ranking.rank_top_n_breaches) — pas un DataFrame, même style list-based que ThreatFoxIoc.
    `breachdirectory_count` : cross-check RapidAPI, appliqué uniquement à l'item le plus
    impactant (rang 0, "spotlight") — le cross-check ne porte que sur LA breach la plus
    impactante du run, pas sur toutes (cf. CDC Phase P5)."""
    items = []
    for rank, entry in enumerate(ranked_breaches):
        # strip AVANT troncature : une coupe par nombre de caractères sur du HTML brut peut
        # couper une balise en deux (cf. _strip_html), donc on nettoie d'abord.
        description = _truncate_at_word(_strip_html(entry.description or ""), _BREACH_DESC_TRUNCATE_LEN)
        items.append(
            {
                "name": entry.title or entry.name,
                "hibp_name": entry.name,
                "domain": entry.domain,
                "breach_date": entry.breach_date.isoformat(),
                "added_date": entry.added_date.isoformat(),
                "pwn_count": entry.pwn_count,
                "pwn_count_formatted": _format_breach_count(entry.pwn_count),
                "data_classes": entry.data_classes,
                "severity": severity_bucket(entry.data_classes),
                "is_verified": entry.is_verified,
                "is_sensitive": entry.is_sensitive,
                "description": description,
                "breachdirectory_count": breachdirectory_count if rank == 0 else None,
            }
        )
    return items


# --- Phrases -------------------------------------------------------------------------------------

_NUMBER_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
_LONG_WINDOW_DAYS = 8
_COVER_MAX_FLAWS = 9
_KEV_TABLE_MAX = 40
_NEW_FLAWS_MAX = 8
_VENDORS_MIN_COVERAGE = 0.5
_ATTACK_CHANCE_HIGHLIGHT = 0.5
_TOP_N_GROUPS = 6
_TOP_N_SECTORS = 6
_TOP_N_HOSTS = 6
_TOP_N_MAP_COUNTRIES = 8
_GROUP_WEEKS = 8
# Page « à corriger » du PDF : la liste s'arrête quand les lignes de texte sont pleines, pas à un nombre
# fixe de failles, sinon une semaine aux textes longs déborde sur la page suivante.
_PATCH_PRINT_LINES = 27
_PATCH_PRINT_TEXT_LEN = 90
_PATCH_CHARS_PER_LINE = {"product": 22, "action": 55, "what": 62}
_ATTACK_CHANCE_FUNNEL = 0.05
_MIN_PHISHING_SHARE = 0.05  # en dessous, « 0 % » et une barre d'une seule couleur n'apprennent rien
_ACTION_LEN = 90
_HISTORY_WEEKS = 12
_FREE_HOSTING_HIGHLIGHT_PCT = 25
_FLAW_TEXT_LEN = 170
_NEW_FLAW_TEXT_LEN = 150

# Hébergeurs qui offrent une adresse gratuite à n'importe qui : bloquer tout le domaine bloquerait
# aussi des sites honnêtes. Liste fixe, donc le compte du rapport est un minimum (« at least »).
_FREE_HOSTS = (
    "000webhostapp.com",
    "azurewebsites.net",
    "blogspot.com",
    "bolt.host",
    "carrd.co",
    "duckdns.org",
    "edgeone.app",
    "firebaseapp.com",
    "framer.app",
    "framer.website",
    "github.io",
    "gitbook.io",
    "glitch.me",
    "godaddysites.com",
    "google.com",
    "herokuapp.com",
    "infinityfreeapp.com",
    "lovable.app",
    "mystrikingly.com",
    "netlify.app",
    "notion.site",
    "onrender.com",
    "pages.dev",
    "r2.dev",
    "replit.app",
    "square.site",
    "surge.sh",
    "typedream.app",
    "vercel.app",
    "wasmer.app",
    "web.app",
    "webflow.io",
    "weebly.com",
    "weeblysite.com",
    "wixsite.com",
    "wixstudio.com",
    "wordpress.com",
    "workers.dev",
)

# (clé de sources_status, nom affiché, adresse, utilité). Ordre d'affichage.
_SOURCES = [
    ("nvd", "National Vulnerability Database (NIST)", "https://nvd.nist.gov", "New vulnerabilities"),
    (
        "kev",
        "CISA Known Exploited Vulnerabilities",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "Exploited flaws, deadlines",
    ),
    ("epss", "FIRST EPSS", "https://www.first.org/epss/", "Chance of attack"),
    ("ransomware_live", "ransomware.live", "https://www.ransomware.live", "Ransomware victims"),
    ("hibp", "Have I Been Pwned", "https://haveibeenpwned.com", "Data breaches (CC BY 4.0)"),
    ("breachdirectory", "BreachDirectory", "https://breachdirectory.org", "Breach cross-check, data file only"),
    ("openphish", "OpenPhish", "https://openphish.com", "Phishing links"),
    ("urlhaus", "abuse.ch URLhaus", "https://urlhaus.abuse.ch", "Malware links"),
    ("threatfox", "abuse.ch ThreatFox", "https://threatfox.abuse.ch", "Malware families"),
    ("feodo", "abuse.ch Feodo Tracker", "https://feodotracker.abuse.ch", "Botnet servers"),
    ("geoloc", "IP Geolocation by DB-IP", "https://db-ip.com", "Location of botnet servers (CC BY 4.0)"),
    ("shodan_internetdb", "Shodan InternetDB", "https://internetdb.shodan.io", "Open ports, data file only"),
    (
        "spamhaus_drop",
        "Spamhaus DROP",
        "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        "Hijacked networks",
    ),
    ("greynoise", "GreyNoise", "https://www.greynoise.io", "Internet scanners"),
]
# Ce qui manque au lecteur quand la source n'a pas été lue.
_MISSING_CONTENT = {
    "nvd": "new vulnerabilities",
    "kev": "exploited flaws",
    "epss": "chances of attack",
    "ransomware_live": "ransomware victims",
    "hibp": "data breaches",
    "openphish": "phishing links",
    "urlhaus": "malware links",
    "threatfox": "malware families",
    "feodo": "botnet servers",
}


def number_word(n: int) -> str:
    """Lettres jusqu'à dix, chiffres au-delà."""
    return _NUMBER_WORDS[n] if 0 <= n <= 10 else f"{n:,}"


def _cap(text: str) -> str:
    return text[:1].upper() + text[1:]


def _plural(n: int, singular: str, plural: str | None = None) -> str:
    return singular if n == 1 else (plural or singular + "s")


def _join(items: list[str]) -> str:
    return "".join(items) if len(items) < 2 else f"{', '.join(items[:-1])} and {items[-1]}"


def _day(value: object) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return datetime.fromisoformat(str(value)).date()


def _short_day(d: date) -> str:
    return f"{d:%a} {d.day} {d:%b}"


def _long_day(d: date) -> str:
    return f"{d.day} {d:%B}"


def format_period(start: date, end: date) -> str:
    """21 to 28 December 2026 ; 29 December 2026 to 4 January 2027."""
    if start.year != end.year:
        return f"{_long_day(start)} {start.year} to {_long_day(end)} {end.year}"
    if start.month != end.month:
        return f"{_long_day(start)} to {_long_day(end)} {end.year}"
    return f"{start.day} to {_long_day(end)} {end.year}"


def _format_chance(score: float | None) -> str:
    if score is None:
        return "not scored yet"
    pct = score * 100
    if pct < 1:
        return "below 1%"
    # 99,6 % ne doit pas s'afficher comme une certitude.
    return "above 99%" if pct >= 99.5 else f"{pct:.0f}%"


def _format_accounts(n: int) -> str:
    if n >= 1_000_000:
        # Arrondi vers le bas : 999 999 ne devient pas « 1 million », 1,99 pas « 2 ».
        return f"{math.floor(n / 100_000) / 10:g} million"
    return f"{n:,}"


def _bars(rows: list[tuple[str, int]]) -> list[dict]:
    top = max((count for _, count in rows), default=0)
    return [{"label": label, "count": count, "width": round(count / top * 100, 1)} for label, count in rows if top]


_ALLOWS_RE = re.compile(
    r"\b(?:allows?|can allow|could allow|may allow)\s+(?P<who>an?\s[^.;]*?\b(?:attacker|user)\b[^.;]*?)"
    r"\s+to\s+(?!the\b|an?\b|its\b)(?P<what>.+)"
)
_WHO_CAN_RE = re.compile(r"^An?\s[^.;]*?\b(?:attacker|user)\b[^.;]*?\bcan\s")
_CONTAINS_RE = re.compile(r"^.{2,120}?\s+contains?\s+(?:an?\s+)?")


def _what_attacker_can_do(text: str, max_len: int) -> str:
    """« X contains a Y vulnerability that allows a remote attacker to Z » devient « A remote attacker
    can Z » : le produit est déjà dans la colonne voisine. Texte d'origine gardé si rien ne correspond."""
    text = _strip_html(text)
    sentences = re.split(r"(?<=[A-Za-z0-9)\]]\.)\s+(?=[A-Z])", text)
    if match := _ALLOWS_RE.search(sentences[0]):
        return _truncate_at_word(_cap(f"{match['who']} can {match['what']}"), max_len)
    if found := next((s for s in sentences if _WHO_CAN_RE.match(s)), None):
        return _truncate_at_word(found, max_len)
    return _truncate_at_word(_cap(_CONTAINS_RE.sub("", sentences[0], count=1)), max_len)


# --- Failles exploitées (CISA KEV) ---------------------------------------------------------------


def _product_name(vendor: str | None, product: str | None) -> str:
    vendor, product = (vendor or "").strip(), (product or "").strip()
    if not vendor or product.lower().startswith(vendor.lower()):
        return product or "Unknown product"
    return f"{vendor} {product}".strip()


def _kev_items(kev_df: pl.DataFrame, epss_by_id: dict[str, dict] | None, today: date) -> list[dict]:
    """Triées par échéance, la plus ancienne d'abord."""
    epss_by_id = epss_by_id or {}
    items = []
    for row in kev_df.to_dicts() if kev_df.height else []:
        due = _day(row["due_date"])
        days_left = (due - today).days
        score = (epss_by_id.get(row["cve_id"]) or {}).get("epss_score")
        items.append(
            {
                "cve_id": row["cve_id"],
                "product": _product_name(row.get("vendor_project"), row.get("product")),
                "what": _what_attacker_can_do(row.get("short_description") or "", _FLAW_TEXT_LEN),
                "added": _day(row["date_added"]),
                "due": due,
                "due_label": _short_day(due),
                "days_left": days_left,
                "state": _deadline_label(days_left),
                "epss": score,
                "chance": _format_chance(score),
                "ransomware": row.get("known_ransomware_campaign_use") == "Known",
                "action": _strip_html(row.get("required_action") or ""),
                "strong": False,
            }
        )
    return sorted(items, key=lambda i: (i["due"], -(i["epss"] or 0), i["cve_id"]))


def _deadline_label(days_left: int) -> str:
    if days_left == 0:
        return "due today"
    count = abs(days_left)
    return f"{count} {_plural(count, 'day')} {'left' if days_left > 0 else 'late'}"


def _risk(epss: float | None) -> float:
    """Largeur (en %) d'une barre de chance d'attaque."""
    return round((epss or 0) * 100, 1)


def _columns(values: list[int], infos: list[str], height: int, top: int | None = None) -> list[dict]:
    """Colonnes HTML : une hauteur en pixels par valeur, la dernière est la semaine du rapport."""
    top = top or max(values, default=0) or 1
    return [
        {"value": f"{v:,}", "h": max(round(v / top * height), 1) if v else 0, "now": i == len(values) - 1, "info": info}
        for i, (v, info) in enumerate(zip(values, infos, strict=True))
    ]


def _week_columns(weekly: list[int], end: date, height: int, word: str) -> list[dict]:
    infos = [
        f"7 days to {_short_day(end - timedelta(weeks=len(weekly) - 1 - i))}: {v:,} {_plural(v, word)}"
        for i, v in enumerate(weekly)
    ]
    return _columns(weekly, infos, height)


def _cover_items(kev: list[dict]) -> list[dict]:
    """Les échéances les plus proches, sans jamais écarter une faille très probablement attaquée."""
    likely = [i for i in kev if (i["epss"] or 0) > _ATTACK_CHANCE_HIGHLIGHT]
    likely = sorted(likely, key=lambda i: -i["epss"])[:_COVER_MAX_FLAWS]
    ids = {i["cve_id"] for i in likely}
    others = [i for i in kev if i["cve_id"] not in ids][: _COVER_MAX_FLAWS - len(likely)]
    return sorted(likely + others, key=lambda i: i["due"])


def _timeline(items: list[dict], today: date) -> dict | None:
    if not items:
        return None
    start = min(i["added"] for i in items)
    last = max(max(i["due"] for i in items), today)
    # Au moins un quart de la largeur après le jour du rapport : place pour « 3 days late ».
    days = max((last - start).days + 1, math.ceil(((today - start).days + 1) / 0.75), 7)
    step = max(1, math.ceil(days / 10))
    cells = math.ceil(days / step)
    days = cells * step

    def center(d: date) -> float:
        return ((d - start).days + 0.5) / days * 100

    now = center(today)
    rows = []
    for item in items:
        begin, due = center(item["added"]), center(item["due"])
        end = max(due, now) if item["days_left"] < 0 else due
        if end <= 78:
            label_style = f"left:{end + 2:.1f}%"
        elif begin >= 22:
            label_style = f"right:{100 - begin + 2:.1f}%"
        else:  # barre sur toute la largeur : le texte se lit dans la partie blanche
            label_style = f"left:{begin + 2:.1f}%"
        rows.append(
            {
                "product": item["product"],
                "cve_id": item["cve_id"],
                "given": f"left:{begin:.1f}%;width:{max(due - begin, 1):.1f}%",
                "late": f"left:{due:.1f}%;width:{now - due:.1f}%" if item["days_left"] < 0 else None,
                "label": item["state"],
                "label_style": label_style,
                # Point à l'échéance : sa taille suit la chance d'attaque.
                "dot": round(6 + 16 * (item["epss"] or 0)),
                "dot_left": f"{due:.1f}",
                "chance": item["chance"],
                "aria": f"added {_long_day(item['added'])}, due {_long_day(item['due'])}, {item['state']}",
            }
        )
    ticks = [start + timedelta(days=i * step) for i in range(cells)]
    return {
        # Le numéro seul suffit : le mois est dans la légende et dans la période.
        "ticks": [
            f"{d.day} {d:%b}" if step > 1 and (i == 0 or d.month != ticks[i - 1].month) else str(d.day)
            for i, d in enumerate(ticks)
        ],
        "tick_width": round(100 / cells, 2),
        # Une case de plusieurs jours commence au jour affiché : le numéro s'aligne à gauche.
        "tick_align": "center" if step == 1 else "left",
        "today": f"{now:.1f}",
        "rows": rows,
    }


def _by_when(items: list[dict], today: date) -> str:
    """« on Thursday », « by Friday », « by 12 January » pour des échéances à venir."""
    dues = sorted({i["due"] for i in items})
    if dues == [today]:
        return "today"
    label = f"{dues[-1]:%A}" if (dues[-1] - today).days <= 6 else _long_day(dues[-1])
    return f"{'on' if len(dues) == 1 else 'by'} {label}"


def _cover_text(items: list[dict], available: bool, today: date, span: str) -> tuple[str, str]:
    if not available:
        return (
            "The list of exploited flaws could not be read.",
            "The source of patch deadlines did not answer. This does not mean there were none.",
        )
    if not items:
        return (
            f"No new exploited flaw {span}.",
            "CISA, the US cyber agency, added no flaw to its list of those attackers already use.",
        )
    passed = [i for i in items if i["days_left"] < 0]
    ahead = [i for i in items if i["days_left"] >= 0]
    if passed:
        n = len(passed)
        title = f"{_cap(number_word(n))} patch {_plural(n, 'deadline has', 'deadlines have')} already passed."
        if ahead:
            n = len(ahead)
            title += f" {_cap(number_word(n))} more {_plural(n, 'falls', 'fall')} {_by_when(ahead, today)}."
    else:
        n = len(ahead)
        title = (
            f"{_cap(number_word(n))} patch {_plural(n, 'deadline falls', 'deadlines fall')} {_by_when(ahead, today)}."
        )
    n = len(items)
    flaws = "this flaw" if n == 1 else f"these {number_word(n)} flaws"
    deadline = "The deadline is the one" if n == 1 else "The deadlines are the ones"
    target = "It is a good target" if n == 1 else "They are a good target"
    return title, (
        f"Attackers are already using {flaws}. {deadline} CISA, the US cyber agency, sets for federal agencies. "
        f"{target} for everyone else."
    )


def _patch_section(items: list[dict], previous_kev_count: int | None, weekly: list[int], today: date) -> dict:
    n = len(items)
    scored = sorted((i for i in items if i["epss"] is not None), key=lambda i: -i["epss"])
    sentences = []
    if scored and scored[0]["epss"] > _ATTACK_CHANCE_HIGHLIGHT:
        top = scored[0]
        top["strong"] = True
        title = f"Patch {top['product']} first"
        sentences.append(
            f"Its flaw {top['cve_id']} has {_article(top['chance'])} {top['chance']} chance of being attacked "
            "in the next 30 days."
        )
        if len(scored) > 1:
            second = scored[1]
            sentences.append(
                f"The next highest is {second['product']}, {'' if second['epss'] < 0.01 else 'at '}{second['chance']}."
            )
    else:
        title = f"{_cap(number_word(n))} exploited {_plural(n, 'flaw')} to patch first"
        if scored:
            sentences.append(
                f"The highest chance of attack in the next 30 days is {scored[0]['chance']}, for {scored[0]['product']}."
            )
    if previous_kev_count is not None:
        sentences.append(f"CISA listed {previous_kev_count} {_plural(previous_kev_count, 'flaw')} the week before.")
    ransomware = list(dict.fromkeys(i["product"] for i in items if i["ransomware"]))
    note = (
        "The chance of attack is the EPSS score published by FIRST. "
        "It covers the whole internet, not your own network. "
    )
    note += (
        f"CISA knows that ransomware groups use the flaws in {_join(ransomware)}."
        if ransomware
        else f"CISA does not know of any ransomware group using {'this flaw' if n == 1 else 'these flaws'}."
    )
    order = sorted(items, key=lambda i: -(i["epss"] or 0))
    groups, shown = [], 0
    for name, test in (
        ("Overdue", lambda d: d < 0),
        ("Due within 7 days", lambda d: 0 <= d <= 7),
        ("Later", lambda d: d > 7),
    ):
        rows = [i for i in order if test(i["days_left"])]
        if not rows:
            continue
        cut = []
        for item in rows:
            if shown < _KEV_TABLE_MAX:
                row = item | {
                    "risk": _risk(item["epss"]),
                    "action": _plain_action(item.get("action") or ""),
                    "what_print": _truncate_at_word(item["what"], _PATCH_PRINT_TEXT_LEN),
                }
                cut.append(row)
            shown += 1
        groups.append({"name": name, "count": len(rows), "rows": cut})
    printed = _choose_printed(groups)
    return {
        "title": title,
        "lead": " ".join(sentences),
        "groups": groups,
        "scatter": _scatter(items, today),
        "weeks": _week_columns(weekly, today, 84, "flaw") if weekly and max(weekly) else [],
        "weeks_title": _weeks_title(weekly, "flaws added to the exploited list"),
        "hidden": max(0, n - _KEV_TABLE_MAX),
        "print_hidden": min(n, _KEV_TABLE_MAX) - printed,
        "note": note,
    }


def _choose_printed(groups: list[dict]) -> int:
    """Marque les lignes imprimées : les plus probables d'abord, tous groupes confondus.

    Remplir groupe par groupe laisserait les retards prendre toute la place, et les lignes
    renvoyées au web ne seraient plus « les moins probables ».
    """
    candidates = [(row, group) for group in groups for row in group["rows"]]
    for row, group in candidates:
        row["print"] = group["print"] = False
    printed, lines = 0, 0
    for row, group in sorted(candidates, key=lambda c: -(c[0]["epss"] or 0)):
        # Un titre de groupe prend lui aussi de la place, environ deux lignes.
        lines += _print_lines(row) + (0 if group["print"] else 2)
        if lines > _PATCH_PRINT_LINES:
            break
        row["print"] = group["print"] = True
        printed += 1
    return printed


def _print_lines(row: dict) -> int:
    """Hauteur estimée d'une ligne du tableau imprimé, en lignes de texte."""
    size = _PATCH_CHARS_PER_LINE
    left = math.ceil(len(row["product"]) / size["product"]) + 1  # nom puis identifiant CVE
    right = math.ceil(len(row["action"]) / size["action"]) + math.ceil(len(row["what_print"]) / size["what"])
    return max(left, right)


def _plain_action(text: str) -> str:
    """Les deux consignes types de CISA en mots simples ; une consigne propre à la faille est gardée."""
    if text.startswith("Apply mitigations per vendor instructions"):
        return "Apply the vendor's fix, or stop using it."
    if text.startswith("Apply updates per vendor instructions"):
        return "Install the vendor's update."
    return _truncate_at_word(text, _ACTION_LEN) or "Install the vendor's update."


def _weeks_title(weekly: list[int], what: str) -> str:
    """Le titre du graphique donne la réponse : la dernière semaine face aux onze autres."""
    if not weekly or not max(weekly):
        return ""
    last, usual = weekly[-1], sorted(weekly[:-1])
    median = usual[len(usual) // 2] if usual else 0
    if last == max(weekly):
        verdict = "the most"
    elif last > median:
        verdict = "more than usual"
    elif last < median:
        verdict = "fewer than usual"
    else:
        verdict = "a usual number"
    return f"{last:,} {what} in the last 7 days: {verdict} for {len(weekly)} weeks"


def _scatter(items: list[dict], today: date) -> dict | None:
    """Échéance en largeur, chance d'attaque en hauteur ; seuls les extrêmes sont nommés."""
    scored = [i for i in items if i["epss"] is not None]
    if len(scored) < 4:
        return None
    start = min(min(i["due"] for i in scored), today)
    end = max(max(i["due"] for i in scored), today)
    span = max((end - start).days, 1)
    top = min(math.ceil(max(i["epss"] for i in scored) * 10) / 10 or 0.1, 1.0)

    def left(d: date) -> float:
        return round(4 + (d - start).days / span * 92, 1)

    def covers_a_dot(item: dict) -> bool:
        """Le nom s'écrit au-dessus de son point, vers l'intérieur : il ne doit cacher aucun point."""
        x, height = left(item["due"]), item["epss"] / top
        width = len(item["product"]) * 2  # en % de la largeur du nuage
        low, high = (x - width, x) if x > 60 else (x, x + width)
        return any(low <= left(o["due"]) <= high and 0.03 < o["epss"] / top - height <= 0.16 for o in scored)

    named: list[dict] = []
    for item in [
        *sorted(scored, key=lambda i: -i["epss"])[:2],
        min(scored, key=lambda i: i["due"]),
        max(scored, key=lambda i: i["due"]),
    ]:
        height = item["epss"] / top
        # Deux noms au même endroit seraient illisibles.
        if not covers_a_dot(item) and all(
            abs(left(item["due"]) - left(o["due"])) > 22 or abs(height - o["epss"] / top) > 0.14 for o in named
        ):
            named.append(item)
    names = {i["cve_id"] for i in named}
    return {
        "points": [
            {
                "left": left(i["due"]),
                "bottom": round(5 + i["epss"] / top * 81, 1),
                "name": i["product"] if i["cve_id"] in names else "",
                "flip": left(i["due"]) > 60,
                "late": i["days_left"] < 0,
                "info": f"{i['product']}: {i['chance']} chance of attack, due {_long_day(i['due'])}",
            }
            for i in scored
        ],
        "today": left(today),
        "top": f"{top * 100:.0f}%",
        "from": _short_day(start),
        "to": _short_day(end),
    }


def _article(chance: str) -> str:
    return "an" if re.match(r"(8\d?%|11%|18%|above)", chance) else "a"


# --- Nouvelles vulnérabilités (NVD) --------------------------------------------------------------


def _new_flaws_section(
    cve_df: pl.DataFrame, kev_ids: set[str], epss_by_id: dict[str, dict], kpis: ReportKpis, span: str
) -> dict:
    critical, high = kpis.cve_critical_count, kpis.cve_high_count
    tens = cve_df.filter(pl.col("cvss_v3_score") >= 10).height if cve_df.height else 0
    lead = (
        f"{critical:,} critical and {high:,} high-severity {_plural(critical + high, 'vulnerability', 'vulnerabilities')} "
        f"{'was' if critical + high == 1 else 'were'} published {span}."
    )
    if tens:
        lead += f" {_cap(number_word(tens))} of them {_plural(tens, 'scores', 'score')} 10 out of 10."
    if (trend := kpis.cve_critical_trend_pct) is not None and abs(trend) >= 1:
        lead += f" Critical ones are {'up' if trend > 0 else 'down'} {abs(trend):.0f}% on the previous report."

    def chance(cve_id: str) -> float | None:
        return (epss_by_id.get(cve_id) or {}).get("epss_score")

    # Sur toutes les critiques de la période, jamais sur le top 10 (que les KEV remplissent).
    criticals = (
        cve_df.filter(pl.col("cvss_v3_severity") == "CRITICAL").to_dicts()
        if "cvss_v3_severity" in cve_df.columns
        else []
    )
    likely = [r for r in criticals if (chance(r["cve_id"]) or 0) > _ATTACK_CHANCE_FUNNEL]
    exploited = sum(1 for r in likely if r["cve_id"] in kev_ids)
    funnel = _bars(
        [
            ("Flaws published", cve_df.height),
            ("Rated critical", len(criticals)),
            (f"Critical, with over {_ATTACK_CHANCE_FUNNEL:.0%} chance of attack", len(likely)),
            ("of which already exploited", exploited),
        ]
    )
    effects = Counter(cwe_effects.effect_of(r.get("cwe_ids")) for r in criticals)
    unknown = effects.pop(None, 0)
    # « Other » toujours en dernier.
    ordered = sorted(effects.items(), key=lambda kv: (kv[0] == cwe_effects.OTHER, -kv[1], kv[0]))
    ranked = sorted(
        (r for r in criticals if r["cve_id"] not in kev_ids),
        key=lambda r: (-(chance(r["cve_id"]) or 0), -(r.get("cvss_v3_score") or 0), r["cve_id"]),
    )[:_NEW_FLAWS_MAX]
    vendors = Counter()
    if cve_df.height and "vendor" in cve_df.columns:
        vendors.update(v.replace("_", " ") for v in cve_df["vendor"].drop_nulls().to_list() if v)
    covered = sum(vendors.values()) >= _VENDORS_MIN_COVERAGE * max(cve_df.height, 1)
    return {
        "lead": lead,
        "funnel": funnel if criticals else [],
        "funnel_title": f"Of {cve_df.height:,} flaws, {len(likely):,} are both critical and likely to be attacked",
        "effects": _bars(ordered) if len(ordered) >= 3 else [],
        "effects_title": f"Most often, a critical flaw lets attackers: {ordered[0][0].lower()}"
        if ordered and ordered[0][0] != cwe_effects.OTHER
        else "What the critical flaws let attackers do",
        "effects_note": f"One effect per flaw. {unknown:,} critical {_plural(unknown, 'flaw has', 'flaws have')} no "
        "published weakness type and are not drawn."
        if unknown
        else "One effect per flaw.",
        "rows": [
            {
                "cve_id": r["cve_id"],
                "what": _truncate_at_word(_strip_html(r.get("description") or ""), _NEW_FLAW_TEXT_LEN),
                "score": f"{r['cvss_v3_score']:g}" if r.get("cvss_v3_score") is not None else "none",
                "chance": _format_chance(chance(r["cve_id"])),
                "risk": _risk(chance(r["cve_id"])),
            }
            for r in ranked
        ],
        # La marque manque souvent sur une faille récente : montré seulement si c'est fiable.
        "vendors": _bars(vendors.most_common(6)) if covered and len(vendors) >= 3 else [],
    }


# --- Ransomware ----------------------------------------------------------------------------------


def _trend_of(weekly: list[int]) -> str:
    """Nouveau = rien avant ; en hausse = plus de 1,5 fois la moyenne des 4 semaines précédentes."""
    *before, last = weekly
    if not any(before):
        return "new"
    previous = before[-4:]
    return "rising" if last > 1.5 * sum(previous) / len(previous) else "other"


def _group_charts(posts_week: list, history: list, period_end: datetime) -> list[dict]:
    """Un petit graphique par gros groupe, tous à la même échelle, rangés par tendance."""
    counts: Counter = Counter()
    names: dict[str, str] = {}
    countries: dict[str, Counter] = {}
    for post in posts_week:
        key = normalize_group_name(post.group_name)
        counts[key] += 1
        names.setdefault(key, post.group_name)
        if post.country:
            countries.setdefault(key, Counter())[post.country.upper()] += 1
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:_TOP_N_GROUPS]
    weekly = {}
    for key, count in top:
        series = build_weekly_victims(
            [p for p in history if normalize_group_name(p.group_name) == key], period_end, _GROUP_WEEKS
        )
        series[-1] = count
        weekly[key] = series
    scale = max((max(s) for s in weekly.values()), default=1)
    rows = {"new": [], "rising": [], "other": []}
    for key, count in top:
        best = sorted(countries.get(key, Counter()).items(), key=lambda kv: (-kv[1], kv[0]))[:2]
        series = weekly[key]
        rows[_trend_of(series)].append(
            {
                "name": names[key],
                "count": count,
                "before": series[-2],
                "countries": ", ".join(f"{map_country_name(iso)} {n}" for iso, n in best) or "not published",
                "columns": _columns(
                    series,
                    [f"{names[key]}, week {i + 1} of {len(series)}: {v:,}" for i, v in enumerate(series)],
                    44,
                    scale,
                ),
            }
        )
    labels = (("new", "New"), ("rising", "Rising"), ("other", "Falling or up and down"))
    return [{"key": key, "label": label, "groups": rows[key]} for key, label in labels if rows[key]]


def _last_week(posts: list, period_end: datetime) -> list:
    """Une seule fenêtre pour toute la partie rançongiciels : les 7 jours avant le rapport."""
    return [p for p in posts if 0 <= (period_end - p.discovered).days < 7]


def _ransomware_section(posts: list, history: list, period_end: datetime) -> dict | None:
    posts_week = _last_week(posts, period_end)
    if not posts_week:
        return None
    total = len(posts_week)
    counts = build_country_counts(posts_week)
    located = sum(counts.values())
    title = f"Ransomware groups claimed {total:,} {_plural(total, 'victim')} in 7 days"
    weekly = build_weekly_victims(history, period_end, _HISTORY_WEEKS) if history else []
    if weekly:
        weekly[-1] = total
    sentences = [f"Seven days up to {_long_day(period_end.date())}."]
    if len(weekly) >= 2 and weekly[-2]:
        change = round((total - weekly[-2]) / weekly[-2] * 100)
        sentences.append(
            "That is as many as the 7 days before."
            if change == 0
            else f"That is {abs(change)}% {'more' if change > 0 else 'fewer'} than the 7 days before."
        )
        if total == max(weekly):
            sentences.append(f"It is the busiest of the last {len(weekly)} weeks.")
        elif weekly[-2] == max(weekly):
            sentences.append(f"That earlier week was the busiest of the last {len(weekly)}.")

    n_groups = len({normalize_group_name(p.group_name) for p in posts_week})
    top5 = sum(n for _, n in Counter(normalize_group_name(p.group_name) for p in posts_week).most_common(5))
    share = round(top5 / total * 100)

    # « Unknown » et « Other » ne sont pas des secteurs : dites en note, jamais en barre.
    sectors = [
        (s["sector"], s["count"])
        for s in build_sector_breakdown(posts_week, total)
        if (s["sector"] or "").strip().lower() not in {"", "unknown", "other", "not found"}
    ]
    unclassified = total - sum(n for _, n in sectors)

    country_title, people = "Where the victims are", None
    if counts:
        first, first_count = next(iter(counts.items()))
        name = map_country_name(first)
        name = f"the {name}" if name.startswith("United ") or name == "Netherlands" else name
        people = min(max(round(first_count / located * 10), 1), 10)
        country_title = f"About {people} in 10 victims with a known country {'is' if people == 1 else 'are'} in {name}"
    map_note = (
        f"{located:,} {_plural(located, 'victim')} in {len(counts)} {_plural(len(counts), 'country', 'countries')}."
    )
    if missing := total - located:
        map_note += f" The other {'one was' if missing == 1 else f'{missing:,} were'} published without a country."
    return {
        "title": title,
        "lead": " ".join(sentences),
        "weeks": _week_columns(weekly, period_end.date(), 150, "victim") if weekly else [],
        "weeks_title": _weeks_title(weekly, "victims"),
        "charts": _group_charts(posts_week, history, period_end),
        "charts_title": f"Who claims them: the {number_word(min(n_groups, _TOP_N_GROUPS))} most active groups"
        if n_groups > 1
        else "Who claims them",
        "concentration": {"share": share, "text": f"5 groups = {share}% of claims, out of {n_groups} active groups"}
        if n_groups > 5
        else None,
        "sectors": _bars(sectors[:_TOP_N_SECTORS]),
        "sectors_title": f"{sectors[0][0]} is the trade hit most" if sectors else "",
        "sectors_note": f"{unclassified:,} {_plural(unclassified, 'victim')} with no clear trade, not drawn."
        if unclassified
        else "",
        "map_svg": build_world_map_svg(counts, "World map of ransomware victims by country"),
        "map_note": f"{map_note} Circles mark very small places. A dark country is not always a riskier one: "
        "large economies have more companies to attack.",
        "legend": [{"css": f"k{i}", "label": label} for i, (_, _, label) in enumerate(CLASSES)],
        "country_title": country_title,
        "people": people,
        "top_countries": _bars([(map_country_name(i), n) for i, n in list(counts.items())[:_TOP_N_MAP_COUNTRIES]]),
        "countries": [{"name": map_country_name(iso), "count": n} for iso, n in counts.items()],
        "n_countries": len(counts),
    }


# --- Fuites, liens malveillants, serveurs --------------------------------------------------------


_LEAK_COLUMNS = (
    ("Email", "email addresses"),
    ("Password", "passwords"),
    ("Phone", "phone numbers"),
    ("Address", "physical addresses"),
    ("Birth date", "dates of birth"),
)


def _breaches_section(breach_items: list[dict], count: int, accounts: int, span: str) -> dict:
    if not count:
        title = f"No new data breach {span}"
    else:
        title = f"{_format_accounts(accounts)} accounts leaked in {number_word(count)} {_plural(count, 'breach', 'breaches')}"
    rows = []
    biggest = max((i["pwn_count"] for i in breach_items), default=0) or 1
    for item in breach_items:
        classes = {c.lower() for c in item["data_classes"]}
        breached = _day(item["breach_date"])
        rows.append(
            {
                "name": item["name"],
                "accounts": f"{item['pwn_count']:,}",
                "date": f"{breached:%B} {breached.year}",
                "bar": round(item["pwn_count"] / biggest * 100, 1),
                "dots": [needle in classes for _, needle in _LEAK_COLUMNS],
                "others": len(classes - {needle for _, needle in _LEAK_COLUMNS}),
                "verified": item["is_verified"],
            }
        )
    return {
        "title": title,
        "columns": [label for label, _ in _LEAK_COLUMNS],
        "rows": rows,
        "hidden": max(0, count - len(rows)),
    }


def _free_host(url: str) -> str | None:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return None
    if host.endswith(".google.com") or host == "google.com":
        return "sites.google.com" if host == "sites.google.com" else None
    # blogspot existe sous plusieurs extensions nationales.
    if re.search(r"\.blogspot\.[a-z.]{2,6}$", host):
        return "blogspot.com"
    return next((h for h in _FREE_HOSTS if host.endswith("." + h)), None)


def _host_of(url: str) -> str:
    """Domaine sous lequel ranger un lien : hébergement gratuit, adresse nue ou nom de domaine."""
    if free := _free_host(url):
        return free
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return "unreadable address"
    if not host or re.fullmatch(r"[\d.]+|[0-9a-f:]+", host):
        return "bare IP address" if host else "unreadable address"
    parts = host.split(".")
    keep = 3 if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else 2
    return ".".join(parts[-keep:])


def _links_section(url_frame: pl.DataFrame, sources_status: dict[str, str], period_start: datetime, span: str) -> dict:
    """Seulement les liens de la période ; le stock encore en ligne est cité à part."""
    rows = url_frame.to_dicts() if url_frame.height else []
    phishing, malware, tags, stock = [], [], Counter(), 0
    for row in rows:
        sources = row.get("sources") or ["urlhaus"]
        if "urlhaus" in sources and row.get("url_status") == "online":
            stock += 1
        if "openphish" in sources:
            phishing.append(row["url"])
        elif row.get("date_added") and row["date_added"] >= period_start:
            malware.append(row["url"])
            tags.update({t.lower() for t in row.get("tags") or []})
    free = sum(1 for u in phishing if _free_host(u))
    pct = round(free / len(phishing) * 100) if phishing else 0
    sentences = []
    if sources_status.get("openphish") != "ok":
        sentences.append("Phishing links are not available: their source could not be read.")
    elif not phishing:
        sentences.append(f"No phishing link was seen {span}.")
    elif free:
        sentences.append(
            f"At least {free:,} of the {len(phishing):,} phishing links in the feed on the day of this report, "
            f"{pct}%, sit on free website hosts. "
            "Blocking a whole host would block honest sites too, so filter by full address."
        )
    else:
        sentences.append(f"{len(phishing):,} phishing links were in the feed on the day of this report.")
    if sources_status.get("urlhaus") == "ok":
        sentences.append(f"{len(malware):,} new {_plural(len(malware), 'link')} spreading malware appeared {span}.")
        if stock:
            sentences.append(f"URLhaus still lists {stock:,} online, old ones included.")
    types = [(label, n) for label, n in (("Phishing", len(phishing)), ("Malware", len(malware))) if n]
    total = sum(n for _, n in types)
    if total and len(phishing) / total < _MIN_PHISHING_SHARE:
        types = []  # les deux nombres restent dans le texte d'introduction
    hosts = Counter(_host_of(u) for u in [*phishing, *malware]).most_common(_TOP_N_HOSTS)
    top_tags = tags.most_common(_TOP_N_HOSTS)
    return {
        "title": "Phishing hides on free hosting"
        if pct >= _FREE_HOSTING_HIGHLIGHT_PCT
        else "Malicious links and botnet servers",
        "lead": " ".join(sentences),
        "types": [{"label": label, "count": f"{n:,}", "width": round(n / total * 100, 1)} for label, n in types],
        "types_title": f"{types[0][1] / total:.0%} of the links are phishing" if len(types) == 2 else "",
        "hosts": _bars(hosts) if len(hosts) >= 3 else [],
        "hosts_title": f"Where they are hosted: {hosts[0][0]} comes first" if hosts else "",
        # Des barres de 1 ne disent rien.
        "tags": _bars(top_tags) if len(top_tags) >= 3 and top_tags[0][1] >= 2 else [],
    }


def _network(asn: str | None) -> str:
    # « AS14618 Amazon.com, Inc. » -> « Amazon.com, Inc. »
    return re.sub(r"^AS\d+\s*", "", asn or "").strip()


def _servers_section(
    ip_frame: pl.DataFrame, c2_items: list[dict], asn_pool: list[dict], sources_status: dict[str, str]
) -> dict | None:
    """None quand aucune des deux sources n'a été lue."""
    if all(sources_status.get(name) != "ok" for name in ("feodo", "threatfox")):
        return None
    total = ip_frame.height
    if not total:
        return {"lead": "No active server is listed this time.", "identified": None, "uses": [], "networks": []}
    rows = ip_frame.to_dicts()
    lead = f"{total:,} {_plural(total, 'server is', 'servers are')} listed as controlling infected machines."
    # Seul Feodo teste que le serveur répond ; ThreatFox ne fait que le signaler.
    tested = [r for r in rows if "feodo" in (r.get("source") or "feodo")]
    if tested and sources_status.get("feodo") == "ok":
        online = sum(1 for r in tested if r.get("status") == "online")
        lead += f" Of the {len(tested):,} that Feodo Tracker tests, {online:,} still {_plural(online, 'answers', 'answer')}."
    confirmed = _c2_cross_confirmed(c2_items, sources_status)
    if confirmed and confirmed["confirmed"]:
        n = confirmed["confirmed"]
        lead += f" Other sources confirm {number_word(n)} of the {number_word(confirmed['total'])} we checked."
    families = Counter(
        r["malware"] for r in rows if r.get("malware") and not r["malware"].lower().startswith("unknown")
    )
    known = sum(families.values())
    uses: dict[str, Counter] = {}
    for family, n in families.items():
        uses.setdefault(malware_uses.use_of(family), Counter())[family] += n
    ordered = sorted(uses.items(), key=lambda kv: (kv[0] == malware_uses.OTHER_USE, -sum(kv[1].values())))
    top = max((sum(c.values()) for _, c in ordered), default=1)
    networks = Counter(n for item in asn_pool if (n := _network(item.get("asn"))))
    looked_up = sum(networks.values())
    return {
        "lead": lead,
        "identified": {
            "share": round(known / total * 100, 1),
            "title": f"Only {known / total:.0%} are identified"
            if known < total / 2
            else f"{known / total:.0%} are identified",
            "text": f"{known:,} of {total:,} servers have a known malware family.",
        },
        "uses": [
            {
                "label": use,
                "count": f"{sum(c.values()):,}",
                "width": round(sum(c.values()) / top * 100, 1),
                "families": ", ".join(name for name, _ in c.most_common(3)),
            }
            for use, c in ordered
        ],
        "networks": _bars(networks.most_common(_TOP_N_HOSTS)) if looked_up >= 5 else [],
        "networks_note": f"Network of {looked_up:,} of the listed addresses, the only ones looked up.",
    }


def _sources_section(sources_status: dict[str, str]) -> dict:
    rows, missing = [], []
    read = 0
    for key, name, url, purpose in _SOURCES:
        status = sources_status.get(key)
        if status is None:
            continue
        ok = status == "ok"
        read += ok
        if ok:
            text = "Read"
        elif status.startswith("skipped"):
            text = "Not read: no access key or quota used up"
        else:
            text = "Failed"
        if not ok and key in _MISSING_CONTENT:
            missing.append(_MISSING_CONTENT[key])
        rows.append({"name": name, "url": url, "purpose": purpose, "ok": ok, "status": text})
    absent = len(rows) - read
    title = f"{_cap(number_word(read))} {_plural(read, 'source')} read"
    if absent:
        title += f", {number_word(absent)} missing"
    lead = "Every source answered."
    if missing:
        lead = (
            f"{_cap(_join(missing))} are absent or incomplete in this issue because their "
            f"{_plural(len(missing), 'source')} could not be read. Their absence does not mean there were none."
        )
    elif absent:
        lead = "The missing sources only add details: every section of this issue is complete."
    return {"title": title, "lead": lead, "rows": rows}


# --- Assemblage ----------------------------------------------------------------------------------


def _delta(current: int, previous: int | None, what: str) -> str:
    if previous is None:
        return ""
    if current == previous:
        return f"as many as {what}"
    return f"{'▲' if current > previous else '▼'} {abs(current - previous):,} {'more' if current > previous else 'fewer'} than {what}"


def _tiles(
    *,
    kev: list[dict] | None,
    kev_weekly: list[int],
    previous_kev_count: int | None,
    ransomware: dict | None,
    criticals: int | None,
    critical_trend: float | None,
    breaches: tuple[int, int] | None,
    today: date,
    span: str,
) -> list[dict]:
    """Les quatre chiffres de la couverture. Une source en panne n'a pas de tuile, jamais un zéro."""
    tiles = []
    if kev is not None:
        tiles.append(
            {
                "value": f"{len(kev):,}",
                "label": f"exploited flaws added {span}",
                "delta": _delta(len(kev), previous_kev_count, "last report"),
                "spark": _week_columns(kev_weekly, today, 28, "flaw") if kev_weekly and max(kev_weekly) else [],
            }
        )
    if ransomware and ransomware["weeks"]:
        weeks = ransomware["weeks"]
        values = [int(w["value"].replace(",", "")) for w in weeks]
        tiles.append(
            {
                "value": f"{values[-1]:,}",
                "label": "ransomware victims in 7 days",
                "delta": _delta(values[-1], values[-2], "7 days before") if len(values) > 1 else "",
                "spark": _columns(values, [w["info"] for w in weeks], 28),
            }
        )
    if criticals is not None:
        trend = critical_trend if critical_trend is not None and abs(critical_trend) >= 1 else None
        tiles.append(
            {
                "value": f"{criticals:,}",
                "label": f"critical flaws published {span}",
                "delta": f"{'▲' if trend > 0 else '▼'} {abs(trend):.0f}% on the last report" if trend else "",
                "spark": [],
            }
        )
    if breaches is not None:
        count, accounts = breaches
        tiles.append(
            {
                "value": _format_accounts(accounts) if accounts else "0",
                "label": f"accounts exposed in {count:,} new {_plural(count, 'breach', 'breaches')}",
                "delta": "",
                "spark": [],
            }
        )
    return tiles


def build_pdf_context(
    *,
    run_id: str,
    period_start: datetime,
    period_end: datetime,
    generated_at: datetime,
    kpis: ReportKpis,
    cve_df: pl.DataFrame,
    kev_df: pl.DataFrame,
    epss_by_id: dict[str, dict] | None,
    ip_frame: pl.DataFrame,
    c2_items: list[dict],
    url_frame: pl.DataFrame,
    asn_pool: list[dict],
    breach_items: list[dict],
    breaches_count: int,
    breaches_accounts: int,
    ransomware_posts_week: list,
    ransomware_posts_history: list,
    sources_status: dict[str, str],
    previous_kev_count: int | None = None,
    kev_weekly: list[int] | None = None,
) -> dict:
    """Tout ce dont `report.html.j2` a besoin. Une section vaut None quand sa source est en panne."""
    today = period_end.astimezone(UTC).date() if period_end.tzinfo else period_end.date()
    long_window = (period_end - period_start).total_seconds() > _LONG_WINDOW_DAYS * 86400
    span = "in this period" if long_window else "this week"

    def read(name: str) -> bool:
        return sources_status.get(name) == "ok"

    kev = _kev_items(kev_df, epss_by_id, today) if read("kev") else []
    kev_weekly = (kev_weekly or []) if read("kev") else []
    previous_kev_count = None if long_window else previous_kev_count
    cover_title, cover_intro = _cover_text(kev, read("kev"), today, span)
    cover = _cover_items(kev)
    ransomware = (
        _ransomware_section(ransomware_posts_week, ransomware_posts_history, period_end)
        if read("ransomware_live")
        else None
    )
    kev_ids = set(kev_df["cve_id"].to_list()) if kev_df.height else set()
    return {
        "run_id": run_id,
        "period": format_period(period_start.date(), today),
        "today_label": f"{today:%A} {_long_day(today)}",
        "generated_at": f"{_long_day(generated_at.date())} {generated_at.year}, {generated_at:%H:%M} UTC",
        "span": span,
        "cover": {
            "title": cover_title,
            "intro": cover_intro,
            "tiles": _tiles(
                kev=kev if read("kev") else None,
                kev_weekly=kev_weekly,
                previous_kev_count=previous_kev_count,
                ransomware=ransomware,
                criticals=kpis.cve_critical_count if read("nvd") else None,
                critical_trend=kpis.cve_critical_trend_pct,
                breaches=(breaches_count, breaches_accounts) if read("hibp") else None,
                today=today,
                span=span,
            ),
            "timeline": _timeline(cover, today),
            "hidden": max(0, len(kev) - len(cover)),
            "has_late": any(i["days_left"] < 0 for i in cover),
        },
        "patch": _patch_section(kev, previous_kev_count, kev_weekly, today) if kev else None,
        "new_flaws": _new_flaws_section(cve_df, kev_ids, epss_by_id or {}, kpis, span) if read("nvd") else None,
        "ransomware": ransomware,
        "ransomware_read": read("ransomware_live"),
        "breaches": _breaches_section(breach_items, breaches_count, breaches_accounts, span) if read("hibp") else None,
        "links": _links_section(url_frame, sources_status, period_start, span),
        "servers": _servers_section(ip_frame, c2_items, asn_pool, sources_status),
        "sources": _sources_section(sources_status),
    }

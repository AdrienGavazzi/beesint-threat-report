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
from beesint_threat_report.load.countries import country_name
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
_TOP_N_GROUPS = 10
_TOP_N_SECTORS = 8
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
    ("geoloc", "ip-api.com", "https://ip-api.com", "Location of botnet servers"),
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
                "strong": False,
            }
        )
    return sorted(items, key=lambda i: (i["due"], -(i["epss"] or 0), i["cve_id"]))


def _deadline_label(days_left: int) -> str:
    if days_left == 0:
        return "due today"
    count = abs(days_left)
    return f"{count} {_plural(count, 'day')} {'left' if days_left > 0 else 'late'}"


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


def _patch_section(items: list[dict], previous_kev_count: int | None) -> dict:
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
            others, highest = len(scored) - 1, scored[1]["epss"] * 100
            sentences.append(
                f"The other one is {'' if scored[1]['epss'] < 0.01 else 'at '}{scored[1]['chance']}."
                if others == 1
                else f"None of the other {number_word(others)}{' with a score' if len(scored) < n else ''} is above {math.ceil(highest)}%."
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
    return {
        "title": title,
        "lead": " ".join(sentences),
        "rows": items[:_KEV_TABLE_MAX],
        "hidden": max(0, n - _KEV_TABLE_MAX),
        "note": note,
    }


def _article(chance: str) -> str:
    return "an" if re.match(r"(8\d?%|11%|18%|above)", chance) else "a"


# --- Nouvelles vulnérabilités (NVD) --------------------------------------------------------------


def _new_flaws_section(cve_df: pl.DataFrame, critical_items: list[dict], kpis: ReportKpis, span: str) -> dict:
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
    vendors = Counter()
    if cve_df.height and "vendor" in cve_df.columns:
        vendors.update(v.replace("_", " ") for v in cve_df["vendor"].drop_nulls().to_list() if v)
    covered = sum(vendors.values()) >= _VENDORS_MIN_COVERAGE * max(cve_df.height, 1)
    return {
        "lead": lead,
        "rows": [
            {
                "cve_id": item["cve_id"],
                "what": _truncate_at_word(_strip_html(item.get("description") or ""), _NEW_FLAW_TEXT_LEN),
                "score": f"{item['cvss_score']:g}" if item.get("cvss_score") is not None else "none",
                "scored_by": "NIST" if item.get("cvss_source") == "NVD" else (item.get("cvss_source") or "vendor"),
                "chance": _format_chance(item.get("epss_score")),
            }
            # Les failles déjà exploitées sont dans le tableau des échéances, inutile de les répéter.
            for item in [i for i in critical_items if not i.get("is_kev")][:_NEW_FLAWS_MAX]
        ],
        # La marque manque souvent sur une faille récente : tableau montré seulement s'il est fiable.
        "vendors": _bars(vendors.most_common(8)) if covered and len(vendors) >= 3 else [],
    }


# --- Ransomware ----------------------------------------------------------------------------------


def _group_rows(posts_week: list, history: list, period_end: datetime, limit: int) -> list[dict]:
    week_ago, two_weeks_ago = period_end - timedelta(days=7), period_end - timedelta(days=14)
    counts: Counter = Counter()
    names: dict[str, str] = {}
    countries: dict[str, Counter] = {}
    for post in posts_week:
        key = normalize_group_name(post.group_name)
        counts[key] += 1
        names.setdefault(key, post.group_name)
        if post.country:
            countries.setdefault(key, Counter())[post.country.upper()] += 1
    before = Counter(normalize_group_name(p.group_name) for p in history if two_weeks_ago <= p.discovered < week_ago)
    rows = []
    for key, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]:
        top = sorted(countries.get(key, Counter()).items(), key=lambda kv: (-kv[1], kv[0]))[:2]
        rows.append(
            {
                "name": names[key],
                "count": count,
                "before": before[key],
                "countries": ", ".join(f"{map_country_name(iso)} {n}" for iso, n in top) or "not published",
            }
        )
    return rows


def _week_bars(weekly: list[int]) -> list[dict]:
    """Géométrie des barres (viewBox 512 x 210, base à y=180)."""
    top = max(weekly, default=0)
    if not top:
        return []
    last = len(weekly) - 1
    bars = []
    for i, value in enumerate(weekly):
        x, height = i * 43, round(value / top * 155, 1)
        radius = min(4, height)
        bars.append(
            {
                "path": f"M{x} 180V{180 - height + radius:g}q0-{radius:g} {radius:g}-{radius:g}h{36 - 2 * radius:g}"
                f"q{radius:g} 0 {radius:g} {radius:g}V180z",
                "color": "#000" if i == last else "#A9AFB6",
                "info": f"Week {i + 1} of {len(weekly)}: {value:,} {_plural(value, 'victim')}",
                "x": x + 18,
                "y": round(180 - height - 7, 1),
                "value": f"{value:,}" if i in (0, last) or value == top else None,
            }
        )
    return bars


def _ransomware_section(posts_week: list, history: list, period_end: datetime, long_window: bool) -> dict:
    total = len(posts_week)
    counts = build_country_counts(posts_week)
    located = sum(counts.values())
    title = f"Ransomware groups claimed {total:,} {_plural(total, 'victim')}"
    if counts:
        first, first_count = next(iter(counts.items()))
        name = map_country_name(first)
        name = f"the {name}" if name.startswith("United ") or name == "Netherlands" else name
        title += f", {first_count:,} of them in {name}"
    weekly = build_weekly_victims(history, period_end, _HISTORY_WEEKS) if history else []
    sentences = []
    # La comparaison ne vaut que si le rapport couvre exactement la dernière semaine du graphique.
    if not long_window and len(weekly) >= 2 and weekly[-1] == total and weekly[-2]:
        change = round((weekly[-1] - weekly[-2]) / weekly[-2] * 100)
        sentences.append(
            "That is as many as the week before."
            if change == 0
            else f"That is {abs(change)}% {'more' if change > 0 else 'fewer'} than the week before."
        )
        if weekly[-1] == max(weekly):
            sentences.append(f"It is the busiest of the last {len(weekly)} weeks.")
        elif weekly[-2] == max(weekly):
            sentences.append(f"That earlier week was the busiest of the last {len(weekly)}.")
    sentences.append(
        "The map counts victims published by the groups themselves. A dark country is not always a riskier one: "
        "large economies have more companies to attack."
    )
    n_groups = len({normalize_group_name(p.group_name) for p in posts_week})
    groups = _group_rows(posts_week, history, period_end, _TOP_N_GROUPS)
    top3 = sum(g["count"] for g in groups[:3])
    # Beaucoup de pays n'ont qu'une victime : une phrase suffit au lieu d'une demi-page de « 1 ».
    singles = sorted((iso for iso, n in counts.items() if n == 1), key=map_country_name)
    singles = singles if len(singles) > 4 else []
    listed = [(iso, n) for iso, n in counts.items() if iso not in singles]
    map_note = (
        f"{located:,} {_plural(located, 'victim')} in {len(counts)} {_plural(len(counts), 'country', 'countries')}."
    )
    if missing := total - located:
        map_note += f" The other {'one was' if missing == 1 else f'{missing:,} were'} published without a country."
    return {
        "title": title,
        "lead": " ".join(sentences),
        "map_svg": build_world_map_svg(counts, "World map of ransomware victims by country"),
        "map_note": f"{map_note} Circles mark very small places.",
        "legend": [{"css": f"k{i}", "label": label} for i, (_, _, label) in enumerate(CLASSES)],
        "countries": [{"name": map_country_name(iso), "count": n} for iso, n in listed],
        "single_countries": _join([map_country_name(iso) for iso in singles]),
        "n_countries": len(counts),
        "weeks": _week_bars(weekly),
        # « Unknown » et « Other » ne sont pas des secteurs.
        "sectors": _bars(
            [
                (s["sector"], s["count"])
                for s in build_sector_breakdown(posts_week, 12)
                if (s["sector"] or "").strip().lower() not in {"", "unknown", "other", "not found"}
            ][:_TOP_N_SECTORS]
        ),
        "groups": groups,
        "groups_title": f"The {number_word(len(groups))} most active groups, out of {n_groups}"
        if n_groups > len(groups)
        else "Active groups",
        "groups_lead": f"The first three account for {top3:,} victims, {top3 / total * 100:.0f}% of the total."
        if len(groups) > 3
        else "",
        # Les deux colonnes ne se comparent que sur une vraie semaine.
        "show_before": not long_window and bool(history),
    }


# --- Fuites, liens malveillants, serveurs --------------------------------------------------------


def _breaches_section(breach_items: list[dict], count: int, accounts: int, span: str) -> dict:
    if not count:
        title = f"No new data breach {span}"
    else:
        title = f"{_format_accounts(accounts)} accounts leaked in {number_word(count)} {_plural(count, 'breach', 'breaches')}"
    rows = []
    for item in breach_items:
        breached = _day(item["breach_date"])
        rows.append(
            {
                "name": item["name"],
                "accounts": f"{item['pwn_count']:,}",
                "date": f"{breached:%B} {breached.year}",
                "leaked": _cap(", ".join(c.lower() if not c.isupper() else c for c in item["data_classes"][:5]))
                + (f" and {len(item['data_classes']) - 5} more" if len(item["data_classes"]) > 5 else ""),
                "verified": item["is_verified"],
            }
        )
    return {"title": title, "rows": rows, "hidden": max(0, count - len(rows))}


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


def _links_section(url_frame: pl.DataFrame, sources_status: dict[str, str], span: str) -> dict:
    rows = url_frame.to_dicts() if url_frame.height else []
    phishing = [r["url"] for r in rows if "openphish" in (r.get("sources") or [])]
    malware = [r["url"] for r in rows if "urlhaus" in (r.get("sources") or ["urlhaus"])]
    hosts = Counter(h for u in phishing if (h := _free_host(u)))
    hosted = sum(hosts.values())
    pct = round(hosted / len(phishing) * 100) if phishing else 0
    sentences = []
    if sources_status.get("openphish") != "ok":
        sentences.append("Phishing links are not available: their source could not be read.")
    elif not phishing:
        sentences.append(f"No phishing link was seen {span}.")
    elif hosted:
        sentences.append(
            f"At least {hosted:,} of the {len(phishing):,} phishing links in the feed on the day of this report, "
            f"{pct}%, sit on free website hosts. "
            "Blocking a whole host would block honest sites too, so filter by full address."
        )
    else:
        sentences.append(f"{len(phishing):,} phishing links were in the feed on the day of this report.")
    if sources_status.get("urlhaus") == "ok":
        sentences.append(f"{len(malware):,} links spreading malware were also reported {span}.")
    return {
        "title": "Phishing hides on free hosting"
        if pct >= _FREE_HOSTING_HIGHLIGHT_PCT
        else "Malicious links and botnet servers",
        "lead": " ".join(sentences),
        "hosts": _bars(hosts.most_common(7)),
    }


def _hosted_by(item: dict) -> str:
    # « AS14618 Amazon.com, Inc. » -> « Amazon.com, Inc. »
    network = re.sub(r"^AS\d+\s+", "", item.get("asn") or "").strip()
    country = country_name(item["country"]) if item.get("country") else ""
    return ", ".join(part for part in (network, country) if part) or "unknown"


def _servers_section(ip_frame: pl.DataFrame, c2_items: list[dict], sources_status: dict[str, str]) -> dict | None:
    """None quand aucune des deux sources n'a été lue."""
    if all(sources_status.get(name) != "ok" for name in ("feodo", "threatfox")):
        return None
    total = ip_frame.height
    if not total:
        return {"lead": "No active server is listed this time.", "rows": []}
    states = dict(zip(ip_frame["ip_address"].to_list(), ip_frame["status"].to_list(), strict=True))
    online = sum(1 for s in states.values() if s == "online")
    lead = f"{_cap(number_word(total))} {_plural(total, 'is', 'are')} listed"
    if online == total:
        lead += " and still " + _plural(total, "answers", "answer") + "."
    elif online:
        lead += f" and {'only one still answers' if online == 1 else f'{number_word(online)} still answer'}."
    else:
        lead += ", none known to be answering now."
    confirmed = _c2_cross_confirmed(c2_items, sources_status)
    if confirmed and not confirmed["confirmed"]:
        lead += " No second source confirms any of them, so check your logs before you block."
    elif confirmed:
        n = confirmed["confirmed"]
        lead += f" Other sources confirm {number_word(n)} of the {number_word(confirmed['total'])} below."
    return {
        "lead": lead,
        "rows": [
            {
                "address": item["ip_address"].replace(".", "[.]"),
                "botnet": item.get("malware_family") or "unknown",
                "host": _hosted_by(item),
                "state": {"online": "Online", "offline": "Offline"}.get(states.get(item["ip_address"]), "Unknown"),
            }
            for item in c2_items
        ],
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


def build_pdf_context(
    *,
    run_id: str,
    period_start: datetime,
    period_end: datetime,
    generated_at: datetime,
    kpis: ReportKpis,
    cve_df: pl.DataFrame,
    critical_items: list[dict],
    kev_df: pl.DataFrame,
    epss_by_id: dict[str, dict] | None,
    ip_frame: pl.DataFrame,
    c2_items: list[dict],
    url_frame: pl.DataFrame,
    malware_family_pool: list[dict],
    breach_items: list[dict],
    breaches_count: int,
    breaches_accounts: int,
    ransomware_posts_week: list,
    ransomware_posts_history: list,
    sources_status: dict[str, str],
    previous_kev_count: int | None = None,
) -> dict:
    """Tout ce dont `report.html.j2` a besoin. Une section vaut None quand sa source est en panne."""
    today = period_end.astimezone(UTC).date() if period_end.tzinfo else period_end.date()
    long_window = (period_end - period_start).total_seconds() > _LONG_WINDOW_DAYS * 86400
    span = "in this period" if long_window else "this week"

    def read(name: str) -> bool:
        return sources_status.get(name) == "ok"

    kev = _kev_items(kev_df, epss_by_id, today) if read("kev") else []
    cover_title, cover_intro = _cover_text(kev, read("kev"), today, span)
    period = format_period(period_start.date(), today)
    families = Counter(i["malware_family"] for i in malware_family_pool if i.get("malware_family"))
    return {
        "run_id": run_id,
        "period": period,
        "today_label": f"{today:%A} {_long_day(today)}",
        "generated_at": f"{_long_day(generated_at.date())} {generated_at.year}, {generated_at:%H:%M} UTC",
        "span": span,
        "cover": {
            "title": cover_title,
            "intro": cover_intro,
            "timeline": _timeline(kev[:_COVER_MAX_FLAWS], today),
            "hidden": max(0, len(kev) - _COVER_MAX_FLAWS),
            "has_late": any(i["days_left"] < 0 for i in kev[:_COVER_MAX_FLAWS]),
        },
        "patch": _patch_section(kev, None if long_window else previous_kev_count) if kev else None,
        "new_flaws": _new_flaws_section(cve_df, critical_items, kpis, span) if read("nvd") else None,
        "ransomware": _ransomware_section(ransomware_posts_week, ransomware_posts_history, period_end, long_window)
        if read("ransomware_live") and ransomware_posts_week
        else None,
        "ransomware_read": read("ransomware_live"),
        "breaches": _breaches_section(breach_items, breaches_count, breaches_accounts, span) if read("hibp") else None,
        "links": _links_section(url_frame, sources_status, span),
        "families": _bars(families.most_common(8)) if read("threatfox") and len(families) >= 3 else [],
        "servers": _servers_section(ip_frame, c2_items, sources_status),
        "sources": _sources_section(sources_status),
    }

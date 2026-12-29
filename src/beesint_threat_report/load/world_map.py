"""Carte du monde des victimes par pays (choroplèthe : un pays est d'autant plus foncé qu'il compte
de victimes). Tracés embarqués dans world.json, aucun appel réseau pendant le rendu.

world.json vient de Natural Earth 1:110m/1:50m (domaine public), Crimée rattachée à l'Ukraine,
projection Equal Earth ; préparé par docs/nuit-2026-12-28/maquettes/outils/carte.py."""

from __future__ import annotations

import json
from functools import lru_cache
from html import escape
from pathlib import Path

from beesint_threat_report.load.countries import country_name

_DATA = Path(__file__).with_name("world.json")

# (minimum, maximum, libellé de légende) ; la couleur est la classe CSS p0 à p4.
CLASSES = [(1, 1, "1"), (2, 4, "2\u20134"), (5, 9, "5\u20139"), (10, 49, "10\u201349"), (50, None, "50 or more")]
_TINY_AREA = 25
_POINT_LABEL_AREA = 1500  # assez grand pour porter son nom à l'intérieur de ses frontières
_LABEL_MIN_COUNT = 5
_MAX_LABELS = 9

# Le style vit DANS le SVG : WeasyPrint n'applique pas la feuille de la page aux tracés.
_STYLE = (
    ".carte .p-{fill:#E4E7EA;stroke:#fff;stroke-width:.6}.carte .p0{fill:#D9AE4E}.carte .p1{fill:#B98522}"
    ".carte .p2{fill:#8F620F}.carte .p3{fill:#5F3D04}.carte .p4{fill:#2E1B00}"
    ".carte path[data-c],.carte circle{stroke:#fff;stroke-width:.8}"
    ".carte text{font-family:Overpass,sans-serif;font-size:13px;font-weight:600;fill:#000}"
    ".carte text.in{fill:#fff;text-anchor:middle}.carte text.fin{text-anchor:end}"
    ".carte line{stroke:#000;stroke-width:1}"
)

# Pays trop petits pour leur nom : texte posé en mer, relié au besoin par un trait.
# iso: (x, y, classe du texte, trait éventuel x1 y1 x2 y2)
_LABELS: dict[str, tuple[float, float, str, tuple[float, float, float, float] | None]] = {
    "CA": (238, 62, "in", None),
    "US": (229, 98, "in", None),
    "MX": (182, 172, "fin", None),
    "GB": (452, 94, "fin", (446, 82, 467, 63)),
    "DE": (430, 24, "", (472, 28, 497, 66)),
    "FR": (444, 111, "fin", (446, 104, 476, 84)),
    "ES": (444, 128, "fin", (446, 121, 462, 104)),
    "IN": (664, 200, "fin", None),
    "KR": (822, 152, "", (820, 148, 797, 116)),
    "JP": (842, 118, "", None),
}


@lru_cache(maxsize=1)
def _world() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def map_country_name(iso: str) -> str:
    name = country_name(iso)
    return name if name != iso else _world()["pays"].get(iso, {}).get("n", iso)


def color_class(count: int) -> int | None:
    for index, (low, high, _) in enumerate(CLASSES):
        if count >= low and (high is None or count <= high):
            return index
    return None


def _labels(counts: dict[str, int]) -> str:
    countries = _world()["pays"]
    parts = []
    placed = 0
    for iso, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        if count < _LABEL_MIN_COUNT or placed == _MAX_LABELS:
            break
        country = countries.get(iso)
        if country is None:
            continue
        name = escape(map_country_name(iso))
        if iso in _LABELS:
            x, y, css, line = _LABELS[iso]
            if line:
                parts.append('<line x1="{}" y1="{}" x2="{}" y2="{}"/>'.format(*line))
        elif country["a"] >= _POINT_LABEL_AREA:
            (x, y), css = country["xy"], "in"
        else:
            continue
        if iso == "US":  # assez haut pour deux lignes
            parts.append(f'<text x="{x}" y="{y}" class="{css}">{name}</text>')
            parts.append(f'<text x="{x}" y="{y + 15}" class="{css}">{count}</text>')
        else:
            parts.append(f'<text x="{x}" y="{y}" class="{css}">{name} {count}</text>')
        placed += 1
    return "".join(parts)


def build_world_map_svg(counts: dict[str, int], title: str) -> str | None:
    """None si aucun pays : une carte vide n'apprend rien."""
    if not counts:
        return None
    world = _world()
    background, shapes, dots = [], [], []
    for iso, country in world["pays"].items():
        count = counts.get(iso, 0)
        css = color_class(count)
        if css is None:
            background.append(country["d"])
            continue
        info = f"{escape(map_country_name(iso))}: {count} victim{'s' if count > 1 else ''}"
        attrs = f'class="p{css}" data-c="{iso}" data-i="{info}"'
        if country["d"]:
            shapes.append(f'<path {attrs} d="{country["d"]}"/>')
        if country["a"] < _TINY_AREA:
            x, y = country["xy"]
            dots.append(f'<circle {attrs} cx="{x}" cy="{y}" r="4.5"/>')
    return (
        f'<svg class="carte" viewBox="0 0 {world["w"]} {world["h"]}" role="img" aria-label="{escape(title)}">'
        f'<style>{_STYLE}</style><path class="p-" d="{"".join(background)}"/>'
        f"{''.join(shapes)}{''.join(dots)}{_labels(counts)}</svg>"
    )

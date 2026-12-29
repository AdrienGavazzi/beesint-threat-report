#!/usr/bin/env python3
"""Prototype : vraie carte du monde pour le rapport BeeSINT (aucune bibliothèque).

1) Préparer les contours, une seule fois, hors du rapport :
     python3 carte.py preparer ne_50m_admin_0_countries.geojson monde.json
   Source : Natural Earth 1:50m, « Admin 0 - Countries », domaine public.
   https://www.naturalearthdata.com/downloads/50m-cultural-vectors/
2) Dessiner, à chaque rapport, sans réseau :
     carte_svg(json.load(open("monde.json")), {"US": 171, "FR": 7})

Projection : Equal Earth (Šavrič, Patterson, Jenny, 2018). Les surfaces sont
respectées : un pays coloré ne paraît pas plus grand qu'il ne l'est.
"""

import json
import math
import sys
from html import escape

LARGEUR = 1000.0
A1, A2, A3, A4 = 1.340264, -0.081106, 0.000893, 0.003796
R3 = math.sqrt(3)
LON0 = 11.0  # méridien central : évite de couper la Tchoukotka (est de la Russie)
LAT_MIN = -56.0  # l'Antarctique n'a pas de données : il n'est pas dessiné
PAS = 0.5  # arrondi en unités du dessin ; identique pour deux pays voisins => pas de fente
AIRE_MIN = 1.5  # îlots plus petits que ça : invisibles à cette taille

# Natural Earth suit le contrôle de fait. On suit ici les codes pays ISO / l'ONU.
RATTACHER = {"Somaliland": "SO", "Northern Cyprus": "CY"}
IGNORER = {"Antarctica", "Siachen Glacier"}
CRIMEE = (34.2, 45.2)
# Codes ISO que Natural Earth fond dans le pays de rattachement : un point suffit.
POINTS = {
    "RE": ("Réunion", 55.5, -21.1),
    "GP": ("Guadeloupe", -61.5, 16.2),
    "MQ": ("Martinique", -61.0, 14.6),
    "YT": ("Mayotte", 45.2, -12.8),
    "GF": ("French Guiana", -53.1, 3.9),
}

# Seuils FIXES, pour que deux semaines se comparent d'un coup d'œil.
CLASSES = [(1, 1, "1"), (2, 4, "2–4"), (5, 9, "5–9"), (10, 49, "10–49"), (50, None, "50 or more")]


def projeter(lon, lat):
    lam = math.radians(lon)
    t = math.asin(R3 / 2 * math.sin(math.radians(lat)))
    t2 = t * t
    t6 = t2**3
    x = 2 * R3 * lam * math.cos(t) / (3 * (9 * A4 * t6 * t2 + 7 * A3 * t6 + 3 * A2 * t2 + A1))
    return x, t * (A4 * t6 * t2 + A3 * t6 + A2 * t2 + A1)


XMAX = projeter(180, 0)[0]
ECH = LARGEUR / (2 * XMAX)
YHAUT = projeter(0, 83.7)[1] + 0.02


def ecran(lon, lat):
    lon = (lon - LON0 + 180) % 360 - 180
    x, y = projeter(lon, lat)
    return (x + XMAX) * ECH, (YHAUT - y) * ECH


HAUTEUR = round(ecran(LON0, LAT_MIN)[1])


def _dedans(pt, anneau):
    x, y = pt
    dedans, j = False, len(anneau) - 1
    for i in range(len(anneau)):
        (xi, yi), (xj, yj) = anneau[i][:2], anneau[j][:2]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            dedans = not dedans
        j = i
    return dedans


def _couper(anneau, bord):
    """Coupe un anneau (Sutherland-Hodgman) de part et d'autre du méridien de bord."""
    morceaux = []
    for cote in (-1, 1):
        sortie = []
        for i, b in enumerate(anneau):
            a = anneau[i - 1]
            ia, ib = (a[0] - bord) * cote >= 0, (b[0] - bord) * cote >= 0
            if ia != ib:
                k = (bord - a[0]) / (b[0] - a[0])
                sortie.append((bord + cote * 1e-6, a[1] + k * (b[1] - a[1])))
            if ib:
                sortie.append((b[0], b[1]))
        if len(sortie) > 3:
            morceaux.append(sortie)
    return morceaux


def _court(v):
    """0.5 -> .5 (gagne ~10 % de poids), sans toucher à 10.5."""
    t = f"{v:g}"
    return t.replace("0.", ".", 1) if t.startswith(("0.", "-0.")) else t


def _trace(anneau, aire_min):
    pts = []
    for lon, lat in anneau:
        x, y = ecran(lon, lat)
        p = (round(x / PAS) * PAS, round(y / PAS) * PAS)
        if pts and p == pts[-1]:
            continue
        # retire un point aligné sur ses deux voisins
        if len(pts) > 1:
            (x0, y0), (x1, y1) = pts[-2], pts[-1]
            if (x1 - x0) * (p[1] - y1) == (y1 - y0) * (p[0] - x1):
                pts.pop()
        pts.append(p)
    if len(pts) < 4:
        return "", 0.0
    aire = abs(sum(pts[i - 1][0] * p[1] - p[0] * pts[i - 1][1] for i, p in enumerate(pts))) / 2
    if aire < aire_min:
        return "", aire
    d, (x0, y0) = f"M{pts[0][0]:g} {pts[0][1]:g}l", pts[0]
    morceaux = []
    for x, y in pts[1:]:
        dx, dy = _court(x - x0), _court(y - y0)
        morceaux.append(dx + ("" if dy.startswith("-") else " ") + dy)
        x0, y0 = x, y
    return d + " ".join(morceaux).replace(" -", "-") + "z", aire


def preparer(source, cible):
    pays = {}
    crimee = []
    with open(source, encoding="utf-8") as f:
        entites = json.load(f)["features"]
    for e in entites:
        p, g = e["properties"], e["geometry"]
        if p["ADMIN"] in IGNORER:
            continue
        iso = RATTACHER.get(p["ADMIN"], p["ISO_A2_EH"])
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
        nom = p["NAME_EN"] if p["ISO_A2_EH"] == iso and p["TYPE"] != "Dependency" else None
        fiche = pays.setdefault(iso, {"nom": nom or p["ADMIN"], "anneaux": [], "xy": None})
        if nom and fiche["xy"] is None:
            fiche["nom"] = nom
            fiche["xy"] = [round(v, 1) for v in ecran(p["LABEL_X"], p["LABEL_Y"])]
        for poly in polys:
            if p["ADMIN"] == "Russia" and _dedans(CRIMEE, poly[0]):
                crimee += poly
            else:
                fiche["anneaux"] += poly
    pays["UA"]["anneaux"] += crimee
    assert crimee, "Crimée introuvable : vérifier la version de Natural Earth"
    bord = LON0 - 180
    sortie = {}
    for iso, f in pays.items():
        d, total = "", 0.0
        for anneau in f["anneaux"]:
            for m in _couper(anneau, bord):
                t, aire = _trace(m, AIRE_MIN)
                d += t
                total += aire
        if f["xy"] is None:
            lon, lat = f["anneaux"][0][0][:2]
            f["xy"] = [round(v, 1) for v in ecran(lon, lat)]
        sortie[iso] = {"n": f["nom"], "d": d, "a": round(total, 1), "xy": f["xy"]}
    for iso, (nom, lon, lat) in POINTS.items():
        sortie.setdefault(iso, {"n": nom, "d": "", "a": 0, "xy": [round(v, 1) for v in ecran(lon, lat)]})
    with open(cible, "w", encoding="utf-8") as f:
        json.dump({"w": int(LARGEUR), "h": HAUTEUR, "pays": sortie}, f, ensure_ascii=False, separators=(",", ":"))
    print(f"{len(sortie)} pays, viewBox {LARGEUR:g}x{HAUTEUR}, {len(open(cible).read()) // 1024} Ko")


def classe(n):
    for i, (bas, haut, _) in enumerate(CLASSES):
        if n >= bas and (haut is None or n <= haut):
            return i
    return None


def carte_svg(monde, comptes, etiquettes=(), titre="World map", unite="victims"):
    """Couleurs par classes CSS (.p0 à .p4, .p- sans victime) : la charte reste dans la CSS."""
    fond, touches, points = [], [], []
    for iso, p in monde["pays"].items():
        n = comptes.get(iso, 0)
        c = classe(n)
        if c is None:
            fond.append(p["d"])
            continue
        info = f"{escape(p['n'])}: {n} {unite if n > 1 else unite.rstrip('s')}"
        attrs = f'class="p{c}" data-c="{iso}" data-i="{info}"'
        if p["d"]:
            touches.append(f'<path {attrs} d="{p["d"]}"><title>{info}</title></path>')
        if p["a"] < 25:  # territoire trop petit pour être vu : on ajoute un point
            x, y = p["xy"]
            points.append(f'<circle {attrs} cx="{x}" cy="{y}" r="4.5"><title>{info}</title></circle>')
    textes = "".join(f'<text x="{x}" y="{y}" class="{k}">{escape(t)}</text>' for x, y, t, k in etiquettes)
    return (
        f'<svg class="carte" viewBox="0 0 {monde["w"]} {monde["h"]}" role="img" aria-label="{escape(titre)}">'
        f'<path class="p-" d="{"".join(fond)}"/>{"".join(touches)}{"".join(points)}{textes}</svg>'
    )


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "preparer":
        preparer(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)

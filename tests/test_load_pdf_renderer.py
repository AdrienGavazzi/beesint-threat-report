import re
from datetime import date
from pathlib import Path

import jinja2
import pytest
from report_sample import PHISHING_URL, kev_row, sample_context

from beesint_threat_report.load.pdf_renderer import render_html, render_pdf

try:
    import weasyprint
except OSError:  # Pango/GTK absent (Windows nu) : les tests du HTML restent utiles.
    weasyprint = None

needs_weasyprint = pytest.mark.skipif(weasyprint is None, reason="Pango/GTK absent sur cette machine")
_ROOT = Path(__file__).resolve().parents[1]
# Noms de produits relevés dans un vrai rapport : ils prennent plusieurs lignes dans la colonne.
_LONG_PRODUCTS = [
    "GLPI Project / Teclib GLPI",
    "Six Apart Movable Type",
    "ServiceNow AI Platform",
    "Apple iOS and iPadOS",
    "Validator Nu.Validator",
]


def _markup(html: str) -> str:
    return html.split("</style>", 1)[1]


def _pdf_pages(path: Path) -> int:
    document = weasyprint.HTML(string=path.read_text(encoding="utf-8")).render()
    return len(document.pages)


# ---- Page web -----------------------------------------------------------------------------------


def test_html_shows_every_section():
    html = render_html(sample_context())
    for anchor in ("patch", "new", "ransomware", "breaches", "infra", "sources"):
        assert f'id="{anchor}"' in html
        assert f'href="#{anchor}"' in html
    assert "One patch deadline has already passed." in html
    assert "CC BY 4.0" in html  # attribution demandée par Have I Been Pwned
    assert 'data-c="US"' in html


def test_html_is_standalone():
    html = render_html(sample_context())
    # Rien à charger : ni fichier local, ni site tiers.
    assert all(u.startswith("data:") for u in re.findall(r"url\(([^)]+)\)", html))
    assert all(u.startswith("data:") for u in re.findall(r'src="([^"]+)"', html))
    assert "<link" not in html and "@import" not in html


def test_html_never_shows_a_malicious_link():
    assert PHISHING_URL not in render_html(sample_context())
    assert "203.0.113.10" not in render_html(sample_context())


def test_html_escapes_external_text():
    html = render_html(
        sample_context(
            critical_description="Flaw <script>alert(1)</script> <a href='x'>here", breach_name="<b>Corp</b>"
        )
    )
    assert "<script>alert(1)" not in html
    assert "<b>Corp</b>" not in html and "&lt;b&gt;Corp&lt;/b&gt;" in html


def test_html_survives_every_source_failing():
    names = [
        "nvd", "kev", "epss", "ransomware_live", "hibp", "openphish", "urlhaus", "threatfox", "feodo",
    ]  # fmt: skip
    html = _markup(render_html(sample_context(kev=[], status=dict.fromkeys(names, "failed"))))
    assert "The list of exploited flaws could not be read." in html
    assert "New vulnerabilities are not available" in html
    assert "None" not in html


def test_html_missing_value_raises():
    context = sample_context()
    del context["cover"]
    with pytest.raises(jinja2.exceptions.UndefinedError):
        render_html(context)


def test_fonts_ship_with_their_licence():
    fonts = _ROOT / "templates" / "fonts" / "Overpass"
    assert "SIL Open Font License" in (fonts / "OFL.txt").read_text(encoding="utf-8")
    assert len(list(fonts.glob("*.woff2"))) == 3


# ---- PDF ----------------------------------------------------------------------------------------


@needs_weasyprint
def test_render_pdf_creates_a_short_file(tmp_path):
    html = render_html(sample_context())
    output = tmp_path / "nested" / "dir" / "report.pdf"
    assert render_pdf(html, output) == output
    assert output.read_bytes().startswith(b"%PDF")
    page = tmp_path / "report.html"
    page.write_text(html, encoding="utf-8")
    assert _pdf_pages(page) <= 7


@needs_weasyprint
def test_heavy_week_still_fits_seven_pages(tmp_path):
    text = "An unauthenticated remote attacker can " + "execute arbitrary operating system commands " * 6
    kev = [
        kev_row(f"CVE-2026-{100000 + i}", date(2026, 12, day), product, text=text)
        for i, (day, product) in enumerate([(d, p) for d in (23, 31) for p in _LONG_PRODUCTS] + [(31, "Acme Mail")] * 3)
    ]
    epss = {
        row["cve_id"]: {"epss_score": 0.8 - (i * 5 % 13) * 0.04, "epss_percentile": 0.9} for i, row in enumerate(kev)
    }
    context = sample_context(kev=kev, epss_by_id=epss)
    printed = [r for g in context["patch"]["groups"] for r in g["rows"] if r["print"]]
    assert 4 <= len(printed) < len(kev)
    # Ce qui part sur le web est bien moins probable que tout ce qui est imprimé, quel que soit le groupe.
    hidden = [r for g in context["patch"]["groups"] for r in g["rows"] if not r["print"]]
    assert min(r["epss"] for r in printed) >= max(r["epss"] for r in hidden)
    assert all(any(r["print"] for r in g["rows"]) for g in context["patch"]["groups"])
    page = tmp_path / "report.html"
    page.write_text(render_html(context), encoding="utf-8")
    assert _pdf_pages(page) <= 7

"""Un seul HTML autonome (styles, polices et logo inclus) : publié tel quel, puis imprimé en PDF."""

from __future__ import annotations

import base64
import re
from functools import lru_cache
from pathlib import Path

import jinja2

_ROOT = Path(__file__).resolve().parents[3]
_TEMPLATE_DIR = _ROOT / "templates"
_CSS_PATH = _ROOT / "styles" / "report.css"


def _data_uri(path: Path, mime: str) -> str:
    return f"data:{mime};base64,{base64.b64encode(path.read_bytes()).decode('ascii')}"


@lru_cache(maxsize=1)
def _inlined_css() -> str:
    """Polices incluses dans la feuille : la page web ne charge aucun fichier externe."""
    return re.sub(
        r"url\((fonts/[\w./-]+\.woff2)\)",
        lambda m: f"url({_data_uri(_TEMPLATE_DIR / m.group(1), 'font/woff2')})",
        _CSS_PATH.read_text(encoding="utf-8"),
    )


def render_html(context: dict) -> str:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(_TEMPLATE_DIR)),
        undefined=jinja2.StrictUndefined,
        # Les textes viennent d'APIs externes : un HTML mal formé y est échappé, jamais rendu.
        autoescape=jinja2.select_autoescape(["html.j2"]),
        trim_blocks=True,
    )
    return env.get_template("report.html.j2").render(
        **context, css=_inlined_css(), logo=_data_uri(_TEMPLATE_DIR / "assets" / "bee.png", "image/png")
    )


def render_pdf(html: str, output_path: Path) -> Path:
    # Import différé : weasyprint charge Pango/GTK au niveau module (absent nativement sur Windows).
    # Un import en tête ferait échouer orchestrate.py et les tests même sans rendu PDF.
    import weasyprint

    output_path.parent.mkdir(parents=True, exist_ok=True)
    weasyprint.HTML(string=html, base_url=str(_TEMPLATE_DIR)).write_pdf(str(output_path))
    return output_path

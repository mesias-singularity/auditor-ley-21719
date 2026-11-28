"""Compilador del dossier técnico PDF (WeasyPrint) con sellado SHA-256.

Single-tenant: el motor forense es invariante y el dossier se renderiza
con la identidad institucional fija del proyecto open-source. El sello
SHA-256 de la proyección canónica se imprime dentro del PDF y el sidecar
`.evidence.tsr` (RFC 3161) se emite junto al documento cuando la TSA
responde; si no responde, el dossier sale igual con estado PENDIENTE y
el hash sigue acreditando integridad.
"""
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment

from scanner.engine import LOG_PATH, _append_log, _now, _pdf_path, read_result, read_state
from scanner.normativa import verificar_bloqueo_v1
from scanner.tsa import sellar_hex

TEMPLATE = Path(__file__).resolve().parent / "template.html"


def _identificador(task_id: str, target: str) -> str:
    year = datetime.now(timezone.utc).year
    # HASH12 (48 bits) sobre task_id+target: probabilidad de colisión despreciable
    # para el volumen single-tenant de una instancia local.
    hash12 = hashlib.sha256((task_id + target).encode()).hexdigest()[:12].upper()
    return f"AUD-{year}-{hash12}"


def build_pdf(task_id: str) -> Path:
    st = read_state(task_id)
    res = read_result(task_id)
    if not st or not res:
        raise FileNotFoundError("Tarea no encontrada.")
    ident = _identificador(task_id, res.get("target") or "")
    summary = res.get("summary") or {}
    template_text = TEMPLATE.read_text()
    # Compuerta v1.0: rechaza templates "final" sin reglamento APDP + checklist firmado.
    norm = verificar_bloqueo_v1(template_text)
    # Sello TSA RFC 3161 sobre la huella canónica (antes de renderizar,
    # para que el serial quede impreso en el dossier + sidecar .tsr).
    evidence_sha = res.get("evidence_sha256") or ""
    tsa = sellar_hex(evidence_sha, out_tsr_path=str(_pdf_path(task_id).with_suffix(".evidence.tsr")))
    html = Environment(autoescape=False).from_string(template_text).render(
        ident=ident,
        st=st,
        res=res,
        summary=summary,
        findings=res.get("findings") or [],
        now=_now(),
        tsa=tsa,
        norm=norm,
        log_ruta=str(LOG_PATH) if LOG_PATH else None,
    )
    from weasyprint import HTML

    out = _pdf_path(task_id)
    HTML(string=html, base_url=str(TEMPLATE.parent)).write_pdf(str(out))
    sha = hashlib.sha256(out.read_bytes()).hexdigest()
    _append_log({
        "ts": _now(), "event": "report_pdf_generated", "task_id": task_id,
        "ident": ident, "pdf_sha256": sha, "evidence_sha256": evidence_sha,
        "tsa_estado": tsa.get("estado"), "tsa_serial": tsa.get("serial"),
        "tsa_url": tsa.get("tsa_url"),
    })
    return out

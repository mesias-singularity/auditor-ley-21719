"""API FastAPI single-tenant del motor de auditoría Ley N° 21.719.

Superficie (espejo del despliegue de producción, sin multi-tenancy ni
pasarelas comerciales):

  POST /api/v1/audit               → encola un escaneo puntual
  GET  /api/v1/status/{task_id}    → estado, resumen y hallazgos
  GET  /api/v1/report/{task_id}/pdf→ dossier técnico PDF sellado (SHA-256)
  GET  /health                     → liveness

Si AUDIT_API_KEY está definida, los endpoints exigen la cabecera
`X-Audit-Token` con ese valor (comparación en tiempo constante). Sin
ella, la API opera en modo local abierto (apto para uso personal o
redes de confianza).
"""
import asyncio
import hmac
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from reporter.pdf_builder import build_pdf
from scanner.engine import new_task, read_result, read_state, run_task

APP_VERSION = "0.9.0"

VALID_API_KEY = (os.environ.get("AUDIT_API_KEY") or "").strip()

_TASK_ID_RE = re.compile(r"^[A-Z0-9-]{4,64}$")
_ALLOWED_SCHEMES = ("http", "https")


class AuditRequest(BaseModel):
    url: str
    razon_social: str = ""
    email_contacto: str = ""


app = FastAPI(
    title="auditor-ley-21719",
    version=APP_VERSION,
    description=(
        "Motor open-source single-tenant de auditoría técnica web para la "
        "Ley N° 21.719 de Protección de Datos Personales (Chile): 57 controles "
        "en 12 bloques normativos (A–L) con dossier PDF sellado SHA-256."
    ),
)


def _require_api_key(x_audit_token: str | None) -> None:
    if not VALID_API_KEY:
        return  # modo local abierto (documentado)
    if not x_audit_token or not hmac.compare_digest(x_audit_token, VALID_API_KEY):
        raise HTTPException(status_code=401, detail="Cabecera X-Audit-Token ausente o inválida.")


def sanitize_and_validate_target(raw: str) -> str:
    """Acepta solo URLs http/https sin credenciales embebidas y con dominio."""
    t = (raw or "").strip()
    if not t:
        raise HTTPException(status_code=422, detail="Debe indicar una URL de destino.")
    if len(t) > 2048:
        raise HTTPException(status_code=422, detail="URL demasiado larga (máx. 2048 caracteres).")
    p = urlparse(t)
    if p.scheme.lower() not in _ALLOWED_SCHEMES:
        raise HTTPException(status_code=422, detail="Solo se admiten URLs http/https.")
    if p.username or p.password:
        raise HTTPException(status_code=422, detail="URLs con credenciales embebidas no admitidas.")
    if not p.hostname:
        raise HTTPException(status_code=422, detail="URL sin dominio válido.")
    return t


def _task_id_or_404(task_id: str) -> str:
    if not _TASK_ID_RE.fullmatch(task_id):
        raise HTTPException(status_code=404, detail="Tarea no encontrada.")
    return task_id


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "motor": "auditor-ley-21719",
        "version": APP_VERSION,
        "modo": "local-abierto" if not VALID_API_KEY else "api-key",
        "time_utc": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/v1/audit")
async def audit(payload: AuditRequest, x_audit_token: str | None = Header(default=None)):
    """Encola una auditoría puntual del dominio indicado."""
    _require_api_key(x_audit_token)
    target = sanitize_and_validate_target(payload.url)
    task_id = new_task(
        target,
        razon_social=(payload.razon_social or "").strip()[:200],
        email_contacto=(payload.email_contacto or "").strip()[:200],
    )
    asyncio.create_task(run_task(task_id, target))
    return {"task_id": task_id, "status": "queued", "target": target}


@app.get("/api/v1/status/{task_id}")
async def task_status(task_id: str, x_audit_token: str | None = Header(default=None)):
    """Estado del expediente: progreso y, si terminó, resumen + hallazgos."""
    _require_api_key(x_audit_token)
    task_id = _task_id_or_404(task_id)
    st = read_state(task_id)
    if not st:
        raise HTTPException(status_code=404, detail="Tarea no encontrada.")
    res = read_result(task_id)
    return {
        "task_id": task_id,
        "status": st.get("status"),
        "progress": st.get("progress", 0),
        "current_block": st.get("current_block"),
        "target": st.get("target"),
        "created_at": st.get("created_at"),
        "completed_at": st.get("completed_at"),
        "error": st.get("error"),
        "summary": res.get("summary") if res else None,
        "findings": res.get("findings") if res else None,
        "evidence_sha256": res.get("evidence_sha256") if res else None,
    }


@app.get("/api/v1/report/{task_id}/pdf")
async def report_pdf(task_id: str, x_audit_token: str | None = Header(default=None)):
    """Descarga del dossier PDF sellado (nombre canónico Dossier_Ley21719_<dominio>.pdf)."""
    _require_api_key(x_audit_token)
    task_id = _task_id_or_404(task_id)
    st = read_state(task_id)
    if not st:
        raise HTTPException(status_code=404, detail="Tarea no encontrada.")
    if st.get("status") != "completed":
        raise HTTPException(
            status_code=409, detail=f"Informe no disponible (estado: {st.get('status')})."
        )
    host = (urlparse(str(st.get("target") or "")).hostname or "sitio")
    host = host[4:] if host.lower().startswith("www.") else host
    path = build_pdf(task_id)
    return FileResponse(
        path=str(path),
        media_type="application/pdf",
        filename=f"Dossier_Ley21719_{host}.pdf",
    )

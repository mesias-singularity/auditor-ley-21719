"""Suite determinista del motor: matriz normativa + escaneo completo + dossier + API.

Todo corre offline contra demo_apps/sample_site (servidor HTTP local efímero):
no se escanean sitios de terceros y la TSA queda desactivada (conftest.py).
"""
import asyncio
import hashlib
import http.server
import re
import socketserver
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from reporter.pdf_builder import build_pdf
from scanner.engine import new_task, read_result, run_task
from scanner.rules.rules_registry import RULES

ROOT = Path(__file__).resolve().parent.parent
SAMPLE_SITE = ROOT / "demo_apps" / "sample_site"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@pytest.fixture(scope="module")
def sample_server():
    """Sirve demo_apps/sample_site en un puerto efímero de 127.0.0.1."""

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(SAMPLE_SITE), **kwargs)

        def log_message(self, *args):
            pass

    with socketserver.TCPServer(("127.0.0.1", 0), Handler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            httpd.shutdown()


@pytest.fixture(scope="module")
def audit_result(sample_server):
    """Escaneo completo del sitio de ejemplo (una sola ejecución para toda la suite)."""
    task_id = new_task(sample_server, razon_social="Sitio de ejemplo (test)")
    asyncio.run(run_task(task_id, sample_server))
    result = read_result(task_id)
    assert result is not None, "El motor no produjo resultado."
    return task_id, result


def test_registro_normativo_57():
    """La matriz debe tener exactamente 57 controles, códigos únicos, bloques A–L."""
    assert len(RULES) == 57
    codes = [r.code for r in RULES]
    assert len(set(codes)) == len(codes) == 57
    assert {r.bloque for r in RULES} == set("ABCDEFGHIJKL")


def test_escaneo_completo_determinista(audit_result):
    """El escaneo contra el sitio de ejemplo produce la matriz determinista esperada."""
    _, res = audit_result
    summary = res["summary"]
    assert summary["total"] == 57
    assert sum(summary["estados"].values()) == 57
    assert SHA256_RE.fullmatch(res["evidence_sha256"]), "Huella SHA-256 inválida."

    fmap = {f["code"]: f for f in res["findings"]}
    # Spot-checks estructurales independientes del texto de la demo:
    assert fmap["D1"]["estado"] == "CUMPLE"     # política enlazada y legible
    assert fmap["C1"]["estado"] == "CUMPLE"     # banner CMP detectable
    assert fmap["C6"]["estado"] == "CUMPLE"     # persistencia multi-página verificada
    assert fmap["G1"]["estado"] == "INCUMPLE"   # demo servida por HTTP local
    assert fmap["G7"]["estado"] == "N_A"        # sin negociación TLS en HTTP
    assert fmap["F1"]["estado"] == "N_A"        # sin contenido de menores

    # Matriz completa esperada para el sitio de ejemplo (45 CUMPLE / 6 INCUMPLE / 6 N_A).
    assert summary["estados"] == {
        "CUMPLE": 45, "PARCIAL": 0, "TRANSITORIO": 0, "INCUMPLE": 6, "N_A": 6,
    }
    assert summary["score"] == 88
    assert summary["banda"] == "gravisima"      # G1 (HTTPS) es gravísima
    assert summary["exposicion_utm"] == 12000


def test_dossier_pdf_sellado(audit_result):
    """El dossier se genera, es un PDF válido y su SHA-256 es computable."""
    task_id, res = audit_result
    pdf = build_pdf(task_id)
    assert pdf.exists()
    assert pdf.read_bytes()[:5] == b"%PDF-"
    pdf_sha = hashlib.sha256(pdf.read_bytes()).hexdigest()
    assert SHA256_RE.fullmatch(pdf_sha)
    # El sidecar TSA no se crea con la TSA desactivada (estado DESHABILITADO).
    assert SHA256_RE.fullmatch(res["evidence_sha256"])


def test_api_smoke(sample_server):
    """Flujo completo por HTTP: audit → status → dossier + validaciones 4xx."""
    from app import app

    with TestClient(app) as client:
        r = client.post("/api/v1/audit", json={"url": sample_server})
        assert r.status_code == 200
        task_id = r.json()["task_id"]
        assert r.json()["status"] == "queued"

        status = {}
        for _ in range(240):
            status = client.get(f"/api/v1/status/{task_id}").json()
            if status.get("status") in ("completed", "failed"):
                break
            time.sleep(1)
        assert status.get("status") == "completed"
        assert status["summary"]["total"] == 57

        r = client.get(f"/api/v1/report/{task_id}/pdf")
        assert r.status_code == 200
        assert r.headers["content-type"] == "application/pdf"
        assert r.content[:5] == b"%PDF-"

        # Validaciones de entrada:
        assert client.post("/api/v1/audit", json={"url": "ftp://x.cl"}).status_code == 422
        assert client.post("/api/v1/audit", json={"url": ""}).status_code == 422
        assert client.get("/api/v1/status/NO-EXISTE-1234").status_code == 404
        assert client.get("/api/v1/report/NO-EXISTE-1234/pdf").status_code == 404

"""Configuración de pytest: src/ en sys.path y entorno determinista (offline)."""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

# Entorno determinista ANTES de importar scanner/app (se leen en tiempo de import).
os.environ["AUDIT_OUT_DIR"] = os.environ.get(
    "TEST_AUDIT_OUT_DIR", tempfile.mkdtemp(prefix="auditor21719_out_")
)
os.environ["AUDIT_TSA_DISABLED"] = "1"      # suite 100% offline
os.environ.pop("AUDIT_LOG_PATH", None)      # sin log de trazabilidad en tests
os.environ.pop("AUDIT_API_KEY", None)       # API en modo local abierto

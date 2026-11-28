"""Compuerta de versión normativa: impide marcar v1.0-final sin reglamento APDP.

La versión v1.0 solo puede declararse cuando:
  1. se publique el reglamento de la Ley 21.719 y el portal oficial APDP,
  2. una revisión letrada complete REVISION_LETRADA_V1_CHECKLIST.md,
  3. NORMATIVA_VERSION.json pase a permite_v1_final=true + plantillas=v1.0-final.

Hasta entonces build_pdf() rechaza cualquier template que declare v1.0-final.
"""
import json
from pathlib import Path

VERSION_FILE = Path(__file__).resolve().parent / "NORMATIVA_VERSION.json"


def cargar() -> dict:
    try:
        return json.loads(VERSION_FILE.read_text())
    except Exception:
        return {"plantillas": "v0.9-transitoria", "permite_v1_final": False}


def verificar_bloqueo_v1(template_text: str) -> dict:
    norm = cargar()
    txt = (template_text or "").lower()
    declara_final = ("v1.0 final" in txt or "v1.0-final" in txt) and "transitoria" not in txt[:2000]
    if declara_final and not norm.get("permite_v1_final"):
        raise RuntimeError(
            "Bloqueo v1.0: el template declara versión final pero NORMATIVA_VERSION.json "
            "mantiene permite_v1_final=false (reglamento APDP pendiente). "
            "Complete REVISION_LETRADA_V1_CHECKLIST.md con firma letrada antes de publicar v1.0."
        )
    return norm

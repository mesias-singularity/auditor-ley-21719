"""Bloque D — Transparencia activa D1–D12 (Art. 14 ter)."""
import re

from scanner.rules.base_rule import BaseRule, has_policy


def _check(code, nombre, keywords, extra=None, any_kw=True):
    class _Rule(BaseRule):
        norma = "Art. 14 ter"; severity = "grave"

        def evaluate(self, ev):
            if not ev.get("policy_links"):
                return self.finding("INCUMPLE", "No existe política de privacidad enlazada.")
            t = (ev.get("policy_text") or "").lower()
            if not t:
                return self.finding("INCUMPLE", "La política enlazada no se pudo leer.")
            if any_kw:
                hit = any(k in t for k in keywords)
            else:
                hit = all(k in t for k in keywords)
            if extra and callable(extra):
                hit = hit and extra(t)
            if hit:
                return self.finding("CUMPLE", f"{nombre} documentado en la política.")
            return self.finding("INCUMPLE", f"{nombre} no documentado en la política.")

    _Rule.code = code
    _Rule.bloque = "D"
    _Rule.nombre = nombre
    return _Rule()


D1 = _check("D1", "Existencia de política (D1)", ("privacidad", "datos personales"))
D2 = _check("D2", "Identidad del responsable (D2)", ("responsable", "razón social"))
D3 = _check("D3", "Finalidades del tratamiento (D3)", ("finalidad", "propósito"))
D4 = _check("D4", "Base de licitud (D4)", ("base legal", "licitud", "interés legítimo", "consentimiento"))
D5 = _check("D5", "Destinatarios y cesiones (D5)", ("destinatario", "receptor", "cesión", "comunicación de datos"))
D6 = _check("D6", "Plazos de conservación (D6)", ("plazo", "conserva", "retención"))
D7 = _check("D7", "Derechos ARSOPB (D7)", ("derechos", "acceso", "rectific", "supresi", "oposici", "portabil"), extra=lambda t: "derecho" in t)
D8 = _check("D8", "Canal de reclamo ante la autoridad (D8)", ("reclam", "apdp", "agencia", "denuncia", "sancion"))
D9 = _check("D9", "Datos de contacto (D9)", ("contacto", "correo", "mail"))
D10 = _check("D10", "Medidas de seguridad (D10)", ("medidas de seguridad", "cifrado", "encripta"))
D11 = _check("D11", "Sección de cookies (D11)", ("cookie",))
D12 = _check("D12", "Versión y fecha de la política (D12)", ("actualiz", "versión", "fecha"), extra=lambda t: bool(re.search(r"(20|19)\d{2}", t)))

RULES = [D1, D2, D3, D4, D5, D6, D7, D8, D9, D10, D11, D12]

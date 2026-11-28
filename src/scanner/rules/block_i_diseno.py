"""Bloque I — Privacidad por diseño y por defecto (Art. 14 quáter)."""
import re

from scanner.rules.base_rule import BaseRule

SENSITIVE_RE = re.compile(
    r"(rut|run|c[eé]dula|salud|isapre|biom[eé]tric|huella|tarjeta|cvv|cuenta bancaria|religi[oó]n)", re.I
)


def _has_sensitive_fields(ev):
    for f in ev.get("forms", []):
        for i in f.get("inputs", []):
            blob = f'{i.get("name", "")} {i.get("placeholder", "")}'.lower()
            if SENSITIVE_RE.search(blob):
                return True
    return False


class I1_MinimizacionDiseno(BaseRule):
    code = "I1"; bloque = "I"; nombre = "Diseño mínimo de datos"; norma = "Art. 14 quáter"; severity = "leve"

    def evaluate(self, ev):
        if not ev.get("forms"):
            return self.finding("N_A", "Sin formularios.")
        if _has_sensitive_fields(ev):
            return self.finding("INCUMPLE", "Formularios recaban datos sensibles sin justificación visible.")
        return self.finding("CUMPLE", "Formularios sin campos sensibles innecesarios.")


class I2_DefaultsPrivados(BaseRule):
    code = "I2"; bloque = "I"; nombre = "Privacidad por defecto"; norma = "Art. 14 quáter"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("forms"):
            return self.finding("N_A", "Sin formularios.")
        prechecked = [i for f in ev.get("forms", []) for i in f.get("inputs", []) if i.get("checked")]
        if prechecked:
            return self.finding("INCUMPLE", "Opciones pre-marcadas (no privadas por defecto).", {"n": len(prechecked)})
        return self.finding("CUMPLE", "Sin opciones pre-marcadas.")


class I3_EnlacesPrivacidad(BaseRule):
    code = "I3"; bloque = "I"; nombre = "Visibilidad de enlaces de privacidad"; norma = "Art. 14 quáter"; severity = "leve"

    def evaluate(self, ev):
        if ev.get("policy_links"):
            return self.finding("CUMPLE", f"{len(ev['policy_links'])} enlace(s) de privacidad visibles.")
        return self.finding("INCUMPLE", "Sin enlaces de privacidad en el sitio.")


RULES = [I1_MinimizacionDiseno(), I2_DefaultsPrivados(), I3_EnlacesPrivacidad()]

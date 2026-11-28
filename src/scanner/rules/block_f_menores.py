"""Bloque F — Tratamiento de datos de menores (Art. 16 quáter)."""
import re

from scanner.rules.base_rule import BaseRule, has_any, has_home, has_policy

MENOR_RE = re.compile(r"(menor|ni[nñ]o|ni[nñ]a|infantil|colegio|escolar|apoderado)", re.I)


def _menores_presentes(ev):
    return bool(MENOR_RE.search((ev.get("text") or "").lower()))


class F1_ContenidoMenores(BaseRule):
    code = "F1"; bloque = "F"; nombre = "Tratamiento de datos de menores"; norma = "Art. 16 quáter"; severity = "gravisima"

    def evaluate(self, ev):
        if not _menores_presentes(ev):
            return self.finding("N_A", "Sin evidencia de contenido orientado a menores.")
        if has_policy(ev, "menor", "consentimiento"):
            return self.finding("PARCIAL", "Contenido de menores detectado; salvaguardas solo genéricas.")
        return self.finding("INCUMPLE", "Contenido orientado a menores sin salvaguardas visibles.")


class F2_VerificacionEdad(BaseRule):
    code = "F2"; bloque = "F"; nombre = "Mecanismo de verificación de edad"; norma = "Art. 16 quáter"; severity = "grave"

    def evaluate(self, ev):
        if has_any(ev, "verificaci") and has_any(ev, "edad", "años"):
            return self.finding("CUMPLE", "Mecanismo de verificación de edad mencionado.")
        if _menores_presentes(ev):
            return self.finding("INCUMPLE", "Sin mecanismo de verificación de edad detectado.")
        return self.finding("N_A", "Sin contenido de menores que requiera verificación.")


class F3_ConsentimientoParental(BaseRule):
    code = "F3"; bloque = "F"; nombre = "Consentimiento parental/tutor"; norma = "Art. 16 quáter"; severity = "grave"

    def evaluate(self, ev):
        if has_any(ev, "padre", "madre", "apoderado", "tutor") and has_any(ev, "consentimiento"):
            return self.finding("CUMPLE", "Consentimiento de padres/tutores referido.")
        if _menores_presentes(ev):
            return self.finding("INCUMPLE", "Sin referencia a consentimiento parental.")
        return self.finding("N_A", "Sin contenido de menores.")


RULES = [F1_ContenidoMenores(), F2_VerificacionEdad(), F3_ConsentimientoParental()]

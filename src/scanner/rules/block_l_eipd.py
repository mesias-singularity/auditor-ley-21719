"""Bloque L — Disparadores de EIPD (Art. 15 ter)."""
import re

from scanner.rules.base_rule import BaseRule, has_policy

SENSITIVE_RE = re.compile(
    r"(rut|run|c[eé]dula|salud|isapre|biom[eé]tric|huella|tarjeta|cvv|cuenta bancaria)", re.I
)


def _trigger(ev):
    for f in ev.get("forms", []):
        for i in f.get("inputs", []):
            blob = f'{i.get("name", "")} {i.get("placeholder", "")}'.lower()
            if SENSITIVE_RE.search(blob):
                return True
    total = sum(len(f["inputs"]) for f in ev.get("forms", []))
    return total > 8


class L1_DisparadoresEIPD(BaseRule):
    code = "L1"; bloque = "L"; nombre = "Presencia de disparadores de EIPD"; norma = "Art. 15 ter"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("forms"):
            return self.finding("N_A", "Sin formularios que evaluar.")
        if _trigger(ev):
            return self.finding("INCUMPLE", "Tratamiento con potencial riesgo alto sin evidencia de EIPD.")
        return self.finding("CUMPLE", "Sin disparadores evidentes de EIPD.")


class L2_MencionEIPD(BaseRule):
    code = "L2"; bloque = "L"; nombre = "Evaluación de impacto documentada"; norma = "Art. 15 ter"; severity = "grave"

    def evaluate(self, ev):
        if has_policy(ev, "evaluación de impacto", "evaluaci", "eipd", "impacto"):
            return self.finding("CUMPLE", "EIPD referida en la política.")
        if _trigger(ev):
            return self.finding("INCUMPLE", "Disparadores presentes sin EIPD referida.")
        return self.finding("N_A", "Sin disparadores de EIPD.")


RULES = [L1_DisparadoresEIPD(), L2_MencionEIPD()]

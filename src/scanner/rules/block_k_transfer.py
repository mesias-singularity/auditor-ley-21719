"""Bloque K — Transferencias internacionales (Arts. 27°–29°)."""
from scanner.rules.base_rule import BaseRule, has_policy


def _menciona_transferencia(ev):
    return has_policy(ev, "transferencia", "internacional", "extranjero", "transfronteriz")


class K1_Transferencias(BaseRule):
    code = "K1"; bloque = "K"; nombre = "Declaración de transferencias internacionales"; norma = "Arts. 27°-29°"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("policy_links"):
            return self.finding("N_A", "Sin política de privacidad.")
        if _menciona_transferencia(ev):
            return self.finding("CUMPLE", "Transferencias internacionales declaradas.")
        return self.finding("INCUMPLE", "Sin declaración sobre transferencias internacionales.")


class K2_Adecuacion(BaseRule):
    code = "K2"; bloque = "K"; nombre = "Países con nivel de adecuación"; norma = "Arts. 27°-29°"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("policy_links"):
            return self.finding("N_A", "Sin política de privacidad.")
        if has_policy(ev, "adecuaci", "nivel adecuado", "país adecuado"):
            return self.finding("CUMPLE", "Referencia a países con nivel de adecuación.")
        if _menciona_transferencia(ev):
            return self.finding("PARCIAL", "Transferencias declaradas sin referencia a adecuación.")
        return self.finding("N_A", "Sin transferencias declaradas.")


class K3_Garantias(BaseRule):
    code = "K3"; bloque = "K"; nombre = "Garantías para transferencias"; norma = "Arts. 27°-29°"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("policy_links"):
            return self.finding("N_A", "Sin política de privacidad.")
        if has_policy(ev, "cláusulas contractuales", "garantías", "consentimiento explícito", "salvaguardas"):
            return self.finding("CUMPLE", "Garantías para transferencias documentadas.")
        if _menciona_transferencia(ev):
            return self.finding("PARCIAL", "Transferencias sin garantías documentadas.")
        return self.finding("N_A", "Sin transferencias declaradas.")


RULES = [K1_Transferencias(), K2_Adecuacion(), K3_Garantias()]

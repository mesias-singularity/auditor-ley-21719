"""Bloque H — Protocolo de notificación de brechas (Art. 14 sexies)."""
from scanner.rules.base_rule import BaseRule, has_policy


class H1_Protocolo(BaseRule):
    code = "H1"; bloque = "H"; nombre = "Protocolo ante brechas de seguridad"; norma = "Art. 14 sexies"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("policy_links"):
            return self.finding("N_A", "Sin política de privacidad.")
        if has_policy(ev, "brecha", "incidente de seguridad", "vulneraci"):
            return self.finding("CUMPLE", "Protocolo ante brechas mencionado.")
        return self.finding("INCUMPLE", "Sin mención de protocolo ante brechas.")


class H2_Plazos(BaseRule):
    code = "H2"; bloque = "H"; nombre = "Plazos de notificación"; norma = "Art. 14 sexies"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("policy_links"):
            return self.finding("N_A", "Sin política de privacidad.")
        if has_policy(ev, "72 horas", "plazo", "dentro de"):
            return self.finding("CUMPLE", "Plazos de notificación indicados.")
        return self.finding("PARCIAL", "Protocolo sin plazos definidos.")


class H3_Canal(BaseRule):
    code = "H3"; bloque = "H"; nombre = "Canal de notificación a titulares"; norma = "Art. 14 sexies"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("policy_links"):
            return self.finding("N_A", "Sin política de privacidad.")
        if has_policy(ev, "notific", "comunicar", "avisar", "informar"):
            return self.finding("CUMPLE", "Canal de notificación a titulares definido.")
        return self.finding("INCUMPLE", "Sin canal de notificación definido.")


RULES = [H1_Protocolo(), H2_Plazos(), H3_Canal()]

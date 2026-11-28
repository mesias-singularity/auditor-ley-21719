"""Bloque A — Principios del tratamiento (Art. 3°)."""
from scanner.rules.base_rule import BaseRule, has_home, has_policy


class A1_LicitudFinalidad(BaseRule):
    code = "A1"; bloque = "A"; nombre = "Licitud y finalidad"; norma = "Art. 3°"; severity = "grave"

    def evaluate(self, ev):
        if ev.get("policy_links"):
            return self.finding("CUMPLE", "Política de privacidad enlazada desde el sitio.", {"links": len(ev["policy_links"])})
        if has_home(ev, "privacidad", "datos personales"):
            return self.finding("PARCIAL", "Se menciona privacidad pero sin política enlazada.")
        return self.finding("INCUMPLE", "Sin evidencia de licitud/finalidad publicada.")


class A2_Minimizacion(BaseRule):
    code = "A2"; bloque = "A"; nombre = "Proporcionalidad y minimización"; norma = "Art. 3°"; severity = "leve"

    def evaluate(self, ev):
        total = sum(len(f["inputs"]) for f in ev.get("forms", []))
        if total == 0:
            return self.finding("N_A", "El sitio no expone formularios.")
        if total <= 5:
            return self.finding("CUMPLE", f"Solo {total} campos capturados.")
        if total <= 10:
            return self.finding("PARCIAL", f"{total} campos; revisar necesidad de cada uno.")
        return self.finding("INCUMPLE", f"{total} campos capturados sin evidencia de minimización.")


class A3_Calidad(BaseRule):
    code = "A3"; bloque = "A"; nombre = "Calidad y canal de contacto"; norma = "Art. 3°"; severity = "leve"

    def evaluate(self, ev):
        contact = [l for l in ev.get("links", [])
                   if (l.get("href") or "").startswith(("mailto:", "tel:", "https://wa.me", "https://api.whatsapp.com"))]
        if contact:
            return self.finding("CUMPLE", f"Canal de contacto directo ({len(contact)} enlace(s)).", {"canales": len(contact)})
        if has_home(ev, "contacto", "correo"):
            return self.finding("PARCIAL", "Se menciona contacto sin enlace directo.")
        return self.finding("INCUMPLE", "Sin canal de contacto visible.")


class A4_Transparencia(BaseRule):
    code = "A4"; bloque = "A"; nombre = "Transparencia activa (política accesible)"; norma = "Art. 3°"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("policy_links"):
            return self.finding("INCUMPLE", "Sin enlace a política de privacidad.")
        if len(ev.get("policy_text") or "") > 100:
            return self.finding("CUMPLE", "Política enlazada y accesible.")
        return self.finding("PARCIAL", "Enlace presente pero la política no se pudo verificar.")


RULES = [A1_LicitudFinalidad(), A2_Minimizacion(), A3_Calidad(), A4_Transparencia()]

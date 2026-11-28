"""Bloque C — Consentimiento, cookies y dark patterns (Arts. 12°–13°)."""
from urllib.parse import urlparse

from scanner.rules.base_rule import BaseRule, has_home


class C1_Banner(BaseRule):
    code = "C1"; bloque = "C"; nombre = "Banner de consentimiento"; norma = "Arts. 12°-13°"; severity = "grave"

    def evaluate(self, ev):
        if ev.get("has_cookie_banner"):
            return self.finding("CUMPLE", "Banner de cookies con controles detectado.")
        if has_home(ev, "cookie"):
            return self.finding("PARCIAL", "Se mencionan cookies sin banner de consentimiento.")
        return self.finding("INCUMPLE", "Sin banner de consentimiento detectable.")


class C2_CookiesPreOptin(BaseRule):
    code = "C2"; bloque = "C"; nombre = "Bloqueo de cookies pre-optin"; norma = "Arts. 12°-13°"; severity = "gravisima"

    def _target_hosts(self, ev):
        hosts = set()
        for u in (ev.get("target") or "", ev.get("final_url") or ""):
            h = urlparse(u).hostname
            if h:
                hosts.add(h)
                hosts.add("www." + h if not h.startswith("www.") else h[4:])
        return hosts

    def evaluate(self, ev):
        hosts = self._target_hosts(ev)
        third = []
        for sc in ev.get("set_cookie", []):
            h = urlparse(sc.get("url", "")).hostname or ""
            if h and h not in hosts:
                third.append(h)
        if third:
            return self.finding("INCUMPLE", f"Cookies de terceros establecidas antes del opt-in: {sorted(set(third))[:5]}.", {"terceros": sorted(set(third))})
        if not ev.get("cookies") and not ev.get("set_cookie"):
            return self.finding("N_A", "No se registraron cookies durante la navegación.")
        return self.finding("CUMPLE", "Sin cookies de terceros pre-optin registradas.")


class C3_Granularidad(BaseRule):
    code = "C3"; bloque = "C"; nombre = "Granularidad del consentimiento"; norma = "Arts. 12°-13°"; severity = "leve"

    def evaluate(self, ev):
        if not ev.get("has_cookie_banner"):
            return self.finding("N_A", "Sin banner de consentimiento.")
        if has_home(ev, "configurar", "personalizar", "ajustes", "opciones", "preferencias"):
            return self.finding("CUMPLE", "Controles de configuración granular detectados.")
        return self.finding("INCUMPLE", "Banner sin opciones de configuración granular.")


class C4_Rechazo(BaseRule):
    code = "C4"; bloque = "C"; nombre = "Opción de rechazo equivalente"; norma = "Arts. 12°-13°"; severity = "grave"

    def evaluate(self, ev):
        if not ev.get("has_cookie_banner"):
            return self.finding("N_A", "Sin banner de consentimiento.")
        if has_home(ev, "rechazar", "rechazo", "denegar", "solo necesarias", "solo esenciales"):
            return self.finding("CUMPLE", "Opción de rechazo visible en el banner.")
        return self.finding("INCUMPLE", "Sin opción de rechazo equivalente a aceptar.")


class C5_DarkPatterns(BaseRule):
    code = "C5"; bloque = "C"; nombre = "Ausencia de dark patterns"; norma = "Arts. 12°-13°"; severity = "grave"

    def evaluate(self, ev):
        forms = ev.get("forms", [])
        if not forms:
            return self.finding("N_A", "Sin formularios donde evaluar casillas pre-marcadas.")
        prechecked = [i for f in forms for i in f.get("inputs", []) if i.get("checked")]
        if prechecked:
            return self.finding("INCUMPLE", "Casillas pre-marcadas detectadas (consentimiento preseleccionado).", {"n": len(prechecked)})
        return self.finding("CUMPLE", "Sin casillas pre-marcadas detectadas.")


class C6_Persistencia(BaseRule):
    code = "C6"; bloque = "C"; nombre = "Persistencia del consentimiento entre páginas (multi-página)"; norma = "Arts. 12°-13° · RULE-CMP-PERSISTENCE-01"; severity = "grave"

    def evaluate(self, ev):
        probe = ev.get("cmp_persistence") or {}
        if probe.get("error"):
            return self.finding(
                "N_A", f"Prueba de persistencia no ejecutable: {probe['error'][:160]}.", probe)
        if not probe.get("banner_home"):
            return self.finding(
                "N_A", "Sin banner CMP activo en la página principal (no requiere consentimiento).", probe)
        partes = []
        if probe.get("visible_pag2"):
            partes.append("página secundaria")
        if probe.get("visible_retorno"):
            partes.append("retorno a la página principal")
        if partes:
            return self.finding(
                "INCUMPLE",
                "VULNERABILIDAD UX: el banner de cookies reapareció tras el consentimiento en: "
                + ", ".join(partes)
                + ". Falla de consistencia de estado multi-página (MPA).",
                probe)
        return self.finding(
            "CUMPLE",
            "Consentimiento persistente: el banner no reaparece al navegar entre páginas "
            "(idempotencia transaccional, RULE-CMP-PERSISTENCE-01).",
            probe)


RULES = [C1_Banner(), C2_CookiesPreOptin(), C3_Granularidad(), C4_Rechazo(), C5_DarkPatterns(), C6_Persistencia()]

"""Bloque G — Cabeceras HTTP y cifrado (Art. 14 quinquies)."""
from scanner.rules.base_rule import BaseRule


def _sec(ev, key):
    return (ev.get("security") or {}).get(key)


def _online(ev):
    return (ev.get("http_status") or 0) > 0


class G1_HTTPS(BaseRule):
    code = "G1"; bloque = "G"; nombre = "Cifrado HTTPS"; norma = "Art. 14 quinquies"; severity = "gravisima"

    def evaluate(self, ev):
        if not _online(ev):
            return self.finding("N_A", "Sitio no accesible durante la inspección.")
        if (ev.get("final_url") or "").startswith("https://"):
            return self.finding("CUMPLE", "Sitio servido sobre HTTPS.")
        return self.finding("INCUMPLE", "Sitio servido sin HTTPS.")


class G2_HSTS(BaseRule):
    code = "G2"; bloque = "G"; nombre = "HSTS (Strict-Transport-Security)"; norma = "Art. 14 quinquies"; severity = "grave"

    def evaluate(self, ev):
        if not _online(ev):
            return self.finding("N_A", "Sitio no accesible.")
        if _sec(ev, "hsts"):
            return self.finding("CUMPLE", "Cabecera HSTS presente.")
        return self.finding("INCUMPLE", "Cabecera HSTS ausente.")


class G3_CSP(BaseRule):
    code = "G3"; bloque = "G"; nombre = "Content-Security-Policy"; norma = "Art. 14 quinquies"; severity = "leve"

    def evaluate(self, ev):
        if not _online(ev):
            return self.finding("N_A", "Sitio no accesible.")
        if _sec(ev, "csp"):
            return self.finding("CUMPLE", "CSP presente.")
        return self.finding("INCUMPLE", "CSP ausente.")


class G4_Frame(BaseRule):
    code = "G4"; bloque = "G"; nombre = "Protección anti-framing (X-Frame-Options)"; norma = "Art. 14 quinquies"; severity = "leve"

    def evaluate(self, ev):
        if not _online(ev):
            return self.finding("N_A", "Sitio no accesible.")
        if _sec(ev, "frame_options"):
            return self.finding("CUMPLE", "Protección anti-framing presente.")
        return self.finding("INCUMPLE", "Sin protección anti-framing.")


class G5_ContentType(BaseRule):
    code = "G5"; bloque = "G"; nombre = "X-Content-Type-Options"; norma = "Art. 14 quinquies"; severity = "leve"

    def evaluate(self, ev):
        if not _online(ev):
            return self.finding("N_A", "Sitio no accesible.")
        if _sec(ev, "content_type_options"):
            return self.finding("CUMPLE", "X-Content-Type-Options: nosniff presente.")
        return self.finding("INCUMPLE", "Cabecera ausente.")


class G6_Referrer(BaseRule):
    code = "G6"; bloque = "G"; nombre = "Referrer-Policy"; norma = "Art. 14 quinquies"; severity = "leve"

    def evaluate(self, ev):
        if not _online(ev):
            return self.finding("N_A", "Sitio no accesible.")
        if _sec(ev, "referrer_policy"):
            return self.finding("CUMPLE", "Referrer-Policy presente.")
        return self.finding("INCUMPLE", "Referrer-Policy ausente.")


class G7_TLS(BaseRule):
    code = "G7"; bloque = "G"; nombre = "Versión de TLS"; norma = "Art. 14 quinquies"; severity = "grave"

    def evaluate(self, ev):
        proto = _sec(ev, "tls_protocol")
        if not proto:
            return self.finding("N_A", "Sin información de protocolo TLS.")
        if "1.3" in proto:
            return self.finding("CUMPLE", f"Negociado {proto}.")
        if "1.2" in proto:
            return self.finding("PARCIAL", f"Negociado {proto} (recomendado 1.3).")
        return self.finding("INCUMPLE", f"Protocolo obsoleto: {proto}.")


RULES = [G1_HTTPS(), G2_HSTS(), G3_CSP(), G4_Frame(), G5_ContentType(), G6_Referrer(), G7_TLS()]

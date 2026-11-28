"""Bloque J — Encargados, CDNs y proveedores (Art. 15 bis)."""
from urllib.parse import urlparse

from scanner.rules.base_rule import BaseRule, has_policy

ADS_HOSTS = (
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "facebook.net", "facebook.com", "hotjar.com", "mixpanel.com", "clarity.ms",
)


def _third_hosts(ev):
    target_host = (urlparse(ev.get("target") or "").hostname or "").lower()
    hosts = {}
    for r in ev.get("requests", []):
        h = (urlparse(r.get("url") or "").hostname or "").lower()
        if not h or not target_host:
            continue
        if h != target_host and h != "www." + target_host and "www." + h != target_host:
            hosts[h] = hosts.get(h, 0) + 1
    return hosts


class J1_CDNsTerceros(BaseRule):
    code = "J1"; bloque = "J"; nombre = "Mapa de CDNs y proveedores"; norma = "Art. 15 bis"; severity = "leve"

    def evaluate(self, ev):
        third = _third_hosts(ev)
        if not ev.get("requests"):
            return self.finding("N_A", "Sin peticiones registradas.")
        if not third:
            return self.finding("CUMPLE", "Sin dependencias de terceros detectadas.")
        if len(third) <= 3:
            return self.finding("PARCIAL", f"{len(third)} dominio(s) de terceros: {sorted(third)}.")
        return self.finding("INCUMPLE", f"{len(third)} dominios de terceros sin mapeo de encargados: {sorted(third)[:6]}.")


class J2_DPA(BaseRule):
    code = "J2"; bloque = "J"; nombre = "Menciones de encargados/DPA"; norma = "Art. 15 bis"; severity = "leve"

    def evaluate(self, ev):
        if not ev.get("policy_links"):
            return self.finding("N_A", "Sin política de privacidad.")
        if has_policy(ev, "encargado", "proveedor", "tratamiento por cuenta", "mandato"):
            return self.finding("CUMPLE", "Régimen de encargados referido en la política.")
        return self.finding("INCUMPLE", "Sin referencias a encargados de tratamiento.")


class J3_LinksTerceros(BaseRule):
    code = "J3"; bloque = "J"; nombre = "Enlaces de privacidad de terceros"; norma = "Art. 15 bis"; severity = "leve"

    def evaluate(self, ev):
        target_host = (urlparse(ev.get("target") or "").hostname or "").lower()
        ext = [
            l for l in ev.get("links", [])
            if (l.get("href") or "").startswith("http")
            and target_host
            and target_host not in (l.get("href") or "")
            and ("privacy" in (l.get("href") or "").lower() or "privacidad" in (l.get("href") or "").lower())
        ]
        if ext:
            return self.finding("CUMPLE", f"{len(ext)} enlace(s) a políticas de terceros.")
        if _third_hosts(ev):
            return self.finding("PARCIAL", "Hay terceros pero sin enlaces a sus políticas.")
        return self.finding("N_A", "Sin terceros detectados.")


class J4_AnalyticsAds(BaseRule):
    code = "J4"; bloque = "J"; nombre = "Analítica/publicidad de terceros"; norma = "Art. 15 bis"; severity = "grave"

    def evaluate(self, ev):
        third = _third_hosts(ev)
        if not ev.get("requests"):
            return self.finding("N_A", "Sin peticiones registradas.")
        hits = [h for h in third if h in ADS_HOSTS or h.endswith(tuple("." + a for a in ADS_HOSTS))]
        if hits:
            return self.finding("INCUMPLE", f"Rastreadores de analítica/publicidad activos: {sorted(hits)}.")
        return self.finding("CUMPLE", "Sin rastreadores conocidos de analítica/publicidad.")


RULES = [J1_CDNsTerceros(), J2_DPA(), J3_LinksTerceros(), J4_AnalyticsAds()]

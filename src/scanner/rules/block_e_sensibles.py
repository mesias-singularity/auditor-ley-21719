"""Bloque E — Detección de RUT y datos sensibles (Art. 16°)."""
import re

from scanner.rules.base_rule import BaseRule, has_home, has_policy

RUT_RE = re.compile(r"(rut|run|rol [uú]nico|c[eé]dula|documento de identidad)", re.I)
SALUD_RE = re.compile(r"(salud|isapre|fonasa|ficha cl[ií]nica|previsi)", re.I)
BIO_RE = re.compile(r"(biom[eé]tric|reconocimiento facial|huella (dactilar|digital))", re.I)
OTROS_RE = re.compile(
    r"(religi[oó]n|sindicato|orientaci[oó]n|afiliaci[oó]n pol[ií]tica|ideolog[ií]a|etnia|g[eé]nero)", re.I
)
FIN_RE = re.compile(r"(tarjeta|cvv|cuenta bancaria|n[oú]mero de cuenta|medio de pago)", re.I)


def _field_hit(ev, pattern):
    for f in ev.get("forms", []):
        for i in f.get("inputs", []):
            blob = f'{i.get("name", "")} {i.get("placeholder", "")} {i.get("pattern", "")}'.lower()
            if pattern.search(blob):
                return i
    return None


def _sensitive(code, nombre, pattern, text_kw, severity):
    class _Rule(BaseRule):
        norma = "Art. 16°"

        def evaluate(self, ev):
            hit = _field_hit(ev, pattern)
            if not hit and text_kw:
                hit = has_home(ev, *text_kw)
            if not hit:
                return self.finding("CUMPLE", "Sin campos que recaben este dato.")
            if has_policy(ev, "base legal", "finalidad", "licitud", "consentimiento"):
                return self.finding("PARCIAL", "Dato solicitado; base/finalidad mencionada de forma genérica.")
            return self.finding("INCUMPLE", "Dato solicitado sin base legal visible en el sitio.")

    _Rule.code = code
    _Rule.bloque = "E"
    _Rule.nombre = nombre
    _Rule.severity = severity
    return _Rule()


E1_RUT = _sensitive("E1", "Captura de RUT", RUT_RE, ("rut", "cédula"), "grave")
E2_Salud = _sensitive("E2", "Datos de salud", SALUD_RE, ("salud", "isapre"), "gravisima")
E3_Biometricos = _sensitive("E3", "Datos biométricos", BIO_RE, ("biométric", "reconocimiento facial", "huella dactilar"), "gravisima")
E4_OtrosSensibles = _sensitive("E4", "Otros datos sensibles (Art. 16)", OTROS_RE, ("religión", "sindicato"), "gravisima")
E5_Financieros = _sensitive("E5", "Datos financieros", FIN_RE, ("tarjeta", "cuenta bancaria"), "grave")

RULES = [E1_RUT, E2_Salud, E3_Biometricos, E4_OtrosSensibles, E5_Financieros]

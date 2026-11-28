"""Bloque B — Derechos ARSOPB (Arts. 4°–11°)."""
from scanner.rules.base_rule import BaseRule, has_policy


def _derecho(code, nombre, keywords):
    class _Rule(BaseRule):
        severity = "grave"
        norma = "Arts. 4°-11°"

        def evaluate(self, ev):
            if has_policy(ev, *keywords):
                return self.finding("CUMPLE", f"Derecho de {nombre.lower()} mencionado en la política.")
            if has_policy(ev, "derechos"):
                return self.finding("PARCIAL", "Se mencionan derechos genéricos sin especificar este derecho.")
            return self.finding("INCUMPLE", f"Sin mención del derecho de {nombre.lower()}.")

    _Rule.code = code
    _Rule.bloque = "B"
    _Rule.nombre = f"Derecho de {nombre}"
    return _Rule()


B1_Acceso = _derecho("B1", "Acceso", ("acceso",))
B2_Rectificacion = _derecho("B2", "Rectificación", ("rectific",))
B3_Supresion = _derecho("B3", "Supresión", ("supresi", "eliminaci", "borrado"))
B4_Oposicion = _derecho("B4", "Oposición", ("oposici",))
B5_Portabilidad = _derecho("B5", "Portabilidad", ("portabil",))

RULES = [B1_Acceso, B2_Rectificacion, B3_Supresion, B4_Oposicion, B5_Portabilidad]

"""Registro dinámico de los 57 puntos de control (12 bloques A–L)."""
from scanner.rules import (
    block_a_principios,
    block_b_arsopb,
    block_c_cookies,
    block_d_politica,
    block_e_sensibles,
    block_f_menores,
    block_g_seguridad,
    block_h_brechas,
    block_i_diseno,
    block_j_encargados,
    block_k_transfer,
    block_l_eipd,
)

_BLOCK_MODULES = (
    block_a_principios,
    block_b_arsopb,
    block_c_cookies,
    block_d_politica,
    block_e_sensibles,
    block_f_menores,
    block_g_seguridad,
    block_h_brechas,
    block_i_diseno,
    block_j_encargados,
    block_k_transfer,
    block_l_eipd,
)

RULES = []
for mod in _BLOCK_MODULES:
    RULES.extend(mod.RULES)

assert len(RULES) == 57, f"Matriz normativa inválida: se esperaban 57 puntos, hay {len(RULES)}"


def evaluate_all(evidence):
    from scanner.rules.base_rule import apply_modifiers

    out = []
    for rule in RULES:
        try:
            f = rule.evaluate(evidence)
            f = apply_modifiers(rule, f, evidence)
        except Exception as exc:  # una regla rota no debe tumbar el motor
            f = rule.finding("N_A", f"Error interno de regla: {str(exc)[:150]}")
        out.append(f)
    return out

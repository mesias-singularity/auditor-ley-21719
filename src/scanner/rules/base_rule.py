"""Base y helpers del motor normativo: 5 estados obligatorios y agregación."""
import re

STATES = ("CUMPLE", "PARCIAL", "INCUMPLE", "N_A", "TRANSITORIO")
STATE_LABEL = {
    "CUMPLE": "☑ CUMPLE",
    "PARCIAL": "⚠ PARCIAL",
    "INCUMPLE": "☒ INCUMPLE",
    "N_A": "⚪ N/A",
    "TRANSITORIO": "🔵 TRANSITORIO",
}
STATE_WEIGHT = {"CUMPLE": 1.0, "PARCIAL": 0.5, "INCUMPLE": 0.0, "N_A": None, "TRANSITORIO": 0.5}
SEVERITY_RANK = {"leve": 1, "grave": 2, "gravisima": 3}
BAND_MAX_UTM = {"leve": 5000, "grave": 10000, "gravisima": 20000}

LEGACY_RE = re.compile(r"19\.628", re.I)
NEWLAW_RE = re.compile(
    r"21\.719|en proceso de adecuaci[oó]n|adecuaci[oó]n a la nueva ley|r[eé]gimen transitorio", re.I
)


class BaseRule:
    code: str = ""
    bloque: str = ""
    nombre: str = ""
    norma: str = ""
    severity: str = "leve"  # impacto de un INCUMPLE: leve | grave | gravisima

    def evaluate(self, evidence: dict) -> dict:
        raise NotImplementedError

    def finding(self, estado, detalle="", evidencia=None):
        return {
            "code": self.code,
            "bloque": self.bloque,
            "nombre": self.nombre,
            "norma": self.norma,
            "estado": estado,
            "detalle": detalle,
            "evidencia": evidencia or {},
            "severity": self.severity,
        }


def _all_text(ev):
    return ((ev.get("text") or "") + " " + (ev.get("policy_text") or "")).lower()


def has_any(ev, *keywords):
    t = _all_text(ev)
    return any(k.lower() in t for k in keywords)


def has_home(ev, *keywords):
    t = (ev.get("text") or "").lower()
    return any(k.lower() in t for k in keywords)


def has_policy(ev, *keywords):
    t = (ev.get("policy_text") or "").lower()
    return any(k.lower() in t for k in keywords)


def legacy_cited(ev):
    return bool(LEGACY_RE.search(_all_text(ev)))


def transitory_diligence(ev):
    return bool(NEWLAW_RE.search(_all_text(ev)))


def apply_modifiers(rule: BaseRule, finding: dict, ev: dict) -> dict:
    """TRANSITORIO si hay diligencia demostrable y cita de la ley derogada → PARCIAL."""
    f = dict(finding)
    if f["estado"] == "PARCIAL" and transitory_diligence(ev):
        f["estado"] = "TRANSITORIO"
        f["detalle"] = (f.get("detalle") or "") + " | Diligencia transitoria detectada (Ley 21.719/adecuación)."
    if (
        f["estado"] in ("CUMPLE", "PARCIAL", "TRANSITORIO")
        and legacy_cited(ev)
        and not transitory_diligence(ev)
    ):
        f["estado"] = "PARCIAL"
        f["detalle"] = (f.get("detalle") or "") + " | Cita la derogada Ley 19.628 sin mencionar la Ley 21.719."
    return f


def aggregate(findings):
    counts = {s: 0 for s in STATES}
    for f in findings:
        counts[f["estado"]] += 1
    applicable = [f for f in findings if f["estado"] != "N_A"]
    score = round(100 * sum(STATE_WEIGHT[f["estado"]] for f in applicable) / len(applicable)) if applicable else 100
    incumples = [f for f in findings if f["estado"] == "INCUMPLE"]
    exposure_utm = 0
    band = None
    if incumples:
        worst = max(SEVERITY_RANK.get(f.get("severity", "leve"), 1) for f in incumples)
        band = {1: "leve", 2: "grave", 3: "gravisima"}[worst]
        exposure_utm = min(BAND_MAX_UTM[band], max(1, len(incumples)) * BAND_MAX_UTM[band] // 10)
    by_block = {}
    for f in findings:
        by_block.setdefault(f["bloque"], {s: 0 for s in STATES})
        by_block[f["bloque"]][f["estado"]] += 1
    return {
        "score": score,
        "estados": counts,
        "total": len(findings),
        "aplicables": len(applicable),
        "incumples": len(incumples),
        "exposicion_utm": exposure_utm,
        "banda": band,
        "por_bloque": by_block,
    }

"""Verificador de cabeceras HTTP y cifrado TLS/SSL (Art. 14 quinquies)."""


def build_security_flags(evidence: dict) -> dict:
    headers = {str(k).lower(): str(v) for k, v in (evidence.get("headers") or {}).items()}
    tls = evidence.get("tls") or {}
    csp = headers.get("content-security-policy")
    return {
        "hsts": "strict-transport-security" in headers,
        "csp": bool(csp),
        "frame_options": bool(
            headers.get("x-frame-options")
            or (csp and "frame-ancestors" in str(csp).lower())
        ),
        "content_type_options": (headers.get("x-content-type-options") or "").lower() == "nosniff",
        "referrer_policy": bool(headers.get("referrer-policy")),
        "tls_protocol": tls.get("protocol"),
        "tls_issuer": tls.get("issuer"),
    }

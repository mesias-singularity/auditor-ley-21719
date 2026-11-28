"""Orquestador asíncrono del motor de auditoría (Ley N° 21.719).

Flujo: tarea (task_id) → captura forense (navegación + red + DOM) →
evaluación de los 57 puntos de control (12 bloques A–L) → resumen
(score/exposición) → evidencia persistida en disco.

Modo single-tenant: una instancia local audita un sitio a la vez y
almacena sus expedientes en AUDIT_OUT_DIR (por defecto ./audit_out).
"""
import asyncio
import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

OUT_DIR = Path(os.environ.get("AUDIT_OUT_DIR", "audit_out"))
LOG_PATH = Path(os.environ["AUDIT_LOG_PATH"]) if os.environ.get("AUDIT_LOG_PATH") else None
NAV_TIMEOUT_MS = int(os.environ.get("AUDIT_NAV_TIMEOUT_MS", "8000"))  # límite estricto de navegación
CONCURRENCY = int(os.environ.get("AUDIT_CONCURRENCY", "8"))
UTM_CLP = int(os.environ.get("AUDIT_UTM_CLP", "71721"))  # UTM (SII); actualizable por env
USER_AGENT = "AuditorLey21719/0.9 (Open-Source Single-Tenant Scanner)"

# RULE-CMP-PERSISTENCE-01 · Control C6: persistencia transversal del consentimiento
CMP_BANNER_SELECTOR = ("#cookie-consent-banner, #cookieBanner, "
                       ".cookie-banner, .cookie-consent-banner, .cookie-consent")
CMP_ACCEPT_SELECTOR = ("#cookie-accept-all, #cookieAccept, "
                       "button:has-text(\"Aceptar\")")
CMP_POLICY_PATH_RE = re.compile(r"(privacidad|privacy|terminos|politica|policy)", re.I)

semaphore = None
_semaphore_loop = None


def _semaphore():
    global semaphore, _semaphore_loop
    loop = asyncio.get_running_loop()
    if semaphore is None or _semaphore_loop is not loop:
        semaphore = asyncio.Semaphore(CONCURRENCY)
        _semaphore_loop = loop
    return semaphore


def _canonical_projection(evidence: dict) -> dict:
    """Proyección canónica determinista para el sellado.

    El DOM crudo con trackers de terceros es no-determinista (rotadores,
    nonces, session IDs). Se hashea esta proyección —matriz de controles
    + cabeceras + TLS + timestamp— y el snapshot raw se guarda aparte
    para replay forense. Sin TSA RFC 3161 el hash prueba integridad,
    no fecha cierta.
    """
    headers = {k.lower(): v for k, v in (evidence.get("headers") or {}).items()
               if k.lower() not in ("date", "etag", "age", "x-request-id", "cf-ray")}
    req_hosts = sorted({(r.get("host") or "") for r in (evidence.get("requests") or []) if r.get("host")})
    return {
        "target": evidence.get("target"),
        "final_url": evidence.get("final_url"),
        "http_status": evidence.get("http_status"),
        "title": evidence.get("title"),
        "forms_count": len(evidence.get("forms") or []),
        "policy_links": sorted([(l.get("texto") or "")[:120] for l in (evidence.get("policy_links") or [])]),
        "policy_text_sha": hashlib.sha256((evidence.get("policy_text") or "")[:50_000].encode()).hexdigest(),
        "cookies_names": sorted({c.get("name", "") for c in (evidence.get("cookies") or [])}),
        "request_hosts": req_hosts,
        "set_cookie_count": len(evidence.get("set_cookie") or []),
        "tls": evidence.get("tls"),
        "headers": headers,
        "security": evidence.get("security"),
        "has_cookie_banner": evidence.get("has_cookie_banner"),
        "cmp_persistence": evidence.get("cmp_persistence"),
    }


def _es_escaneo_parcial(evidence: dict) -> bool:
    """Nunca reportar 'bajo cumplimiento' por un timeout.
    Si el sitio bloquea headless o la navegación falla, el resultado es
    PARCIAL por cobertura, no INCUMPLE normativo."""
    return bool(evidence.get("timeout") or evidence.get("nav_error") or not evidence.get("http_status"))


def _now():
    return datetime.now(timezone.utc).isoformat()


def _state_path(task_id):
    return OUT_DIR / f"{task_id}.state.json"


def _result_path(task_id):
    return OUT_DIR / f"{task_id}.result.json"


def _evidence_path(task_id):
    return OUT_DIR / f"{task_id}.evidence.json"


def _pdf_path(task_id):
    return OUT_DIR / f"{task_id}.pdf"


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return default


def read_state(task_id):
    return read_json(_state_path(task_id))


def read_result(task_id):
    return read_json(_result_path(task_id))


def write_state(task_id, state):
    Path(_state_path(task_id)).write_text(json.dumps(state, ensure_ascii=False, default=str))


def _append_log(event: dict):
    if LOG_PATH is None:
        return
    try:
        with LOG_PATH.open("a") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
    except Exception:
        pass


def new_task(target, razon_social="", email_contacto="", task_id=None, meta=None):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    # Identificador maestro del expediente: AUD-<AÑO>-<HASH12> (48 bits).
    task_id = task_id or (
        f"AUD-{datetime.now(timezone.utc).strftime('%Y')}-"
        f"{uuid.uuid4().hex[:12].upper()}"
    )
    write_state(task_id, {
        "task_id": task_id,
        "status": "queued",
        "created_at": _now(),
        "started_at": None,
        "completed_at": None,
        "progress": 0,
        "current_block": None,
        "target": target,
        "razon_social": razon_social,
        "email_contacto": email_contacto,
        "meta": meta or {},
        "error": None,
    })
    return task_id


async def run_task(task_id: str, target: str):
    st = read_state(task_id) or {}
    st.update(status="running", started_at=_now(), progress=5, current_block="navegacion")
    write_state(task_id, st)
    try:
        async with _semaphore():
            evidence = await _collect_evidence(target)
        from scanner.rules.rules_registry import evaluate_all
        from scanner.rules.base_rule import aggregate

        findings = evaluate_all(evidence)
        summary = aggregate(findings)
        summary["exposicion_clp"] = summary["exposicion_utm"] * UTM_CLP
        summary["utm_clp"] = UTM_CLP
        # Sellar la proyección canónica (determinista), no el DOM crudo.
        canon = _canonical_projection(evidence)
        evidence_sha = hashlib.sha256(
            json.dumps(canon, ensure_ascii=False, sort_keys=True, default=str).encode()
        ).hexdigest()
        # Cobertura parcial por bloqueo anti-headless → advertencia explícita.
        parcial = _es_escaneo_parcial(evidence)
        summary["escaneo_parcial"] = parcial
        if parcial:
            summary["advertencia_cobertura"] = (
                "Escaneo parcial: el sitio limitó la navegación automatizada "
                f"(timeout={bool(evidence.get('timeout'))}, nav_error={evidence.get('nav_error') or '—'}). "
                "Los puntos sin evidencia suficiente deben interpretarse como NO EVALUADOS, "
                "no como incumplimiento."
            )
        result = {
            "task_id": task_id,
            "target": target,
            "final_url": evidence.get("final_url"),
            "http_status": evidence.get("http_status"),
            "title": evidence.get("title"),
            "findings": findings,
            "summary": summary,
            "evidence_sha256": evidence_sha,
            "generated_at": _now(),
        }
        Path(_evidence_path(task_id)).write_text(json.dumps(evidence, ensure_ascii=False, default=str))
        Path(_result_path(task_id)).write_text(json.dumps(result, ensure_ascii=False))
        st.update(status="completed", completed_at=_now(), progress=100, current_block=None)
        write_state(task_id, st)
        _append_log({
            "ts": _now(), "event": "audit_task_completed", "task_id": task_id,
            "target": target, "score": summary.get("score"), "estados": summary.get("estados"),
            "exposicion_utm": summary.get("exposicion_utm"), "evidence_sha256": evidence_sha,
        })
    except Exception as exc:
        st.update(status="failed", error=str(exc)[:500], completed_at=_now())
        write_state(task_id, st)
        _append_log({"ts": _now(), "event": "audit_task_failed", "task_id": task_id, "error": str(exc)[:500]})


async def _collect_evidence(target: str) -> dict:
    from urllib.parse import urljoin

    from scanner.browser_pool import get_browser
    from scanner.html_inspector import HtmlInspector
    from scanner.network_inspector import NetworkInspector
    from scanner.security_inspector import build_security_flags

    evidence = {
        "target": target, "final_url": target, "http_status": 0, "title": "",
        "html": "", "text": "", "forms": [], "links": [], "policy_links": [],
        "policy_text": "", "cookies": [], "requests": [], "set_cookie": [],
        "tls": None, "headers": {}, "security": {}, "timeout": False,
        "has_cookie_banner": False, "nav_error": None, "cmp_persistence": {},
    }
    browser = await get_browser()
    ctx = await browser.new_context(
        user_agent=USER_AGENT, locale="es-CL", viewport={"width": 1366, "height": 900}
    )
    page = await ctx.new_page()
    inspector = NetworkInspector(page)
    resp = None
    try:
        try:
            resp = await page.goto(target, timeout=NAV_TIMEOUT_MS, wait_until="domcontentloaded")
        except Exception as exc:
            evidence["timeout"] = True
            evidence["nav_error"] = str(exc)[:300]
            await asyncio.sleep(0.5)
        evidence["final_url"] = page.url
        try:
            evidence["html"] = await page.content()
        except Exception:
            pass
        try:
            evidence["text"] = await page.evaluate("() => document.body ? document.body.innerText : ''")
        except Exception:
            pass
        if resp is not None:
            try:
                evidence["http_status"] = resp.status
            except Exception:
                pass
            try:
                evidence["headers"] = {k.lower(): v for k, v in resp.headers.items()}
            except Exception:
                pass
            try:
                # Playwright ≥1.4x devuelve security_details() como corrutina;
                # sin await, tls quedaría siempre None → G7 (TLS) en N_A.
                sd = await resp.security_details()
                if sd:
                    evidence["tls"] = {k: sd.get(k) for k in ("protocol", "issuer", "valid_from", "valid_to")}
            except Exception:
                pass
        try:
            evidence["cookies"] = [dict(c) for c in await ctx.cookies()]
        except Exception:
            pass
        hi = HtmlInspector(evidence["html"])
        evidence["title"] = hi.title()
        evidence["forms"] = hi.forms()
        evidence["links"] = hi.links()
        evidence["policy_links"] = hi.policy_links()
        evidence["has_cookie_banner"] = hi.has_cookie_banner(evidence["text"] or "")
        evidence["policy_text"] = await _fetch_policy(ctx, page, hi)
        # C6 · RULE-CMP-PERSISTENCE-01: prueba determinista de persistencia
        # transversal del consentimiento (navegación multi-página).
        evidence["cmp_persistence"] = await _probe_cmp_persistence(page, evidence)
    finally:
        evidence["requests"], evidence["set_cookie"] = inspector.snapshot()
        try:
            await ctx.close()
        except Exception:
            pass
    evidence["security"] = build_security_flags(evidence)
    return evidence


async def _fetch_policy(ctx, page, hi) -> str:
    try:
        from urllib.parse import urljoin
        for entry in hi.policy_links():
            href = (entry.get("href") or "").strip()
            if not href or href.startswith(("mailto:", "javascript:", "tel:", "#")):
                continue
            url = urljoin(page.url, href)
            if url.startswith(("http://", "https://")):
                p2 = await ctx.new_page()
                try:
                    await p2.goto(url, timeout=NAV_TIMEOUT_MS, wait_until="domcontentloaded")
                    text = await p2.evaluate("() => document.body ? document.body.innerText : ''")
                    return (text or "")[:200_000]
                finally:
                    await p2.close()
    except Exception:
        pass
    return ""


# Visibilidad real percibida por el usuario: descarta banners ocultos por
# display/visibility/opacity o desplazados fuera del viewport por transform
# (patrón de animación habitual en banners de consentimiento).
CMP_VISIBLE_JS = """() => {
  const els = document.querySelectorAll(
    '#cookie-consent-banner, #cookieBanner, ' +
    '.cookie-banner, .cookie-consent-banner, .cookie-consent');
  for (const el of els) {
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden') continue;
    if (parseFloat(s.opacity) === 0) continue;
    const r = el.getBoundingClientRect();
    if (r.width * r.height <= 40) continue;
    if (r.bottom <= 0 || r.top >= window.innerHeight) continue;
    if (r.right <= 0 || r.left >= window.innerWidth) continue;
    return true;
  }
  return false;
}"""


async def _banner_visible(page) -> bool:
    """True si algún banner CMP es perceptible por el usuario en la página."""
    try:
        banner = page.locator(CMP_BANNER_SELECTOR)
        if await banner.count() == 0:
            return False
        return bool(await page.evaluate(CMP_VISIBLE_JS))
    except Exception:
        return False


async def test_persistent_cookie_state(context, base_url: str,
                                      internal_page_path: str = None) -> dict:
    """C6 · RULE-CMP-PERSISTENCE-01 — Test Playwright multi-página.

    Verifica que la decisión tomada en la home persista al cambiar de ruta y
    que el banner permanezca ausente (100% libre de perturbación al usuario):
    home → aceptar → página interna → aserción de no visibilidad → regreso a
    la home → aserción de no visibilidad.
    """
    probe = {"banner_home": False, "internal_page": None,
             "visible_pag2": False, "visible_retorno": False, "error": None}
    try:
        page = await context.new_page()
        try:
            await page.goto(base_url, timeout=NAV_TIMEOUT_MS, wait_until="domcontentloaded")
            banner = page.locator(CMP_BANNER_SELECTOR)
            if await banner.count() == 0:
                return probe  # no requiere banner → no hay falla
            probe["banner_home"] = bool(await page.evaluate(CMP_VISIBLE_JS))
            if not probe["banner_home"]:
                return probe  # banner presente pero ya silenciado por decisión previa
            accept = page.locator(CMP_ACCEPT_SELECTOR)
            if await accept.count() == 0:
                probe["error"] = "banner visible sin botón de aceptación detectable"
                return probe
            try:
                await accept.first.click()
            except Exception:
                pass
            await page.wait_for_timeout(350)  # ciclo de evento

            ruta = internal_page_path
            if not ruta:
                base = page.url
                ruta = await _primer_enlace_interno(page, base)
            if not ruta:
                probe["error"] = "sin enlace interno verificable"
                return probe
            probe["internal_page"] = ruta
            await page.goto(ruta, timeout=NAV_TIMEOUT_MS, wait_until="domcontentloaded")
            await page.wait_for_timeout(400)
            probe["visible_pag2"] = await _banner_visible(page)
            await page.goto(base_url, timeout=NAV_TIMEOUT_MS, wait_until="domcontentloaded")
            await page.wait_for_timeout(400)
            probe["visible_retorno"] = await _banner_visible(page)
            try:
                probe["consent_keys"] = await page.evaluate(
                    "() => { try { return Object.keys(localStorage).filter("
                    "k => /consent|cookie|cmp/i.test(k)); } catch (e) { return []; } }")
            except Exception:
                pass
        finally:
            try:
                await page.close()
            except Exception:
                pass
    except Exception as exc:
        probe["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    return probe


async def _primer_enlace_interno(page, base: str):
    """Primer enlace mismo-origen no-ancla y no-home del DOM actual.

    Prefiere páginas no legales (privacidad/términos), pero cae a cualquier
    página interna: la aserción de persistencia vale para toda ruta interna
    (la política/terminos también deben llegar sin banner si hay decisión).
    """
    from urllib.parse import urlparse, urljoin
    try:
        hrefs = await page.evaluate(
            "() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0, 300)")
    except Exception:
        hrefs = []
    base_p = urlparse(base)
    internos = []
    for href in hrefs:
        try:
            p = urlparse(href)
        except Exception:
            continue
        if not href.startswith(("http://", "https://")):
            continue
        if p.hostname != base_p.hostname:
            continue
        if p.path.rstrip("/") == base_p.path.rstrip("/") or p.path in ("", "/"):
            continue
        if p.fragment:
            continue
        internos.append((bool(CMP_POLICY_PATH_RE.search(p.path)), href))
    if not internos:
        return None
    internos.sort(key=lambda x: x[0])  # no-legales primero
    return internos[0][1]


async def _probe_cmp_persistence(page, evidence: dict) -> dict:
    """Wrapper defensivo del test C6 dentro del escaneo principal (reutiliza la
    página ya abierta; un fallo jamás tumba el escaneo completo)."""
    base = evidence.get("final_url") or evidence.get("target") or ""
    if not base:
        return {"banner_home": False, "internal_page": None,
                "visible_pag2": False, "visible_retorno": False,
                "error": "sin URL base"}
    probe = {"banner_home": False, "internal_page": None,
             "visible_pag2": False, "visible_retorno": False, "error": None}
    try:
        banner = page.locator(CMP_BANNER_SELECTOR)
        if await banner.count() == 0:
            return probe  # no requiere banner → no hay falla
        probe["banner_home"] = bool(await page.evaluate(CMP_VISIBLE_JS))
        if not probe["banner_home"]:
            return probe  # ya silenciado por decisión previa (no aplica en contexto fresco)
        accept = page.locator(CMP_ACCEPT_SELECTOR)
        if await accept.count() == 0:
            probe["error"] = "banner visible sin botón de aceptación detectable"
            return probe
        try:
            await accept.first.click()
        except Exception:
            pass
        await page.wait_for_timeout(350)
        ruta = await _primer_enlace_interno(page, base)
        if not ruta:
            probe["error"] = "sin enlace interno verificable"
            return probe
        probe["internal_page"] = ruta
        await page.goto(ruta, timeout=NAV_TIMEOUT_MS, wait_until="domcontentloaded")
        await page.wait_for_timeout(400)
        probe["visible_pag2"] = await _banner_visible(page)
        await page.goto(base, timeout=NAV_TIMEOUT_MS, wait_until="domcontentloaded")
        await page.wait_for_timeout(400)
        probe["visible_retorno"] = await _banner_visible(page)
        try:
            probe["consent_keys"] = await page.evaluate(
                "() => { try { return Object.keys(localStorage).filter("
                "k => /consent|cookie|cmp/i.test(k)); } catch (e) { return []; } }")
        except Exception:
            pass
    except Exception as exc:
        probe["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
    return probe

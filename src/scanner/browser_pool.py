"""Singleton de Chromium + contextos efímeros por auditoría (browser_pool).

El navegador maestro se crea una vez por event loop: las instancias de
Playwright no sobreviven el cierre de su loop, así que este módulo
reinicializa el singleton cuando detecta un loop distinto (pruebas,
recargas del servidor).
"""
import asyncio

from playwright.async_api import async_playwright

CHROMIUM_ARGS = [
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--blink-settings=imagesEnabled=false",
]

_playwright = None
_browser = None
_loop = None
_lock = None


def _bootstrap_for_loop(loop):
    global _playwright, _browser, _loop, _lock
    if _loop is not loop:
        _playwright = None
        _browser = None
        _loop = loop
        _lock = asyncio.Lock()


async def get_browser():
    """Devuelve el navegador maestro (un único proceso Chromium por event loop)."""
    global _playwright, _browser
    loop = asyncio.get_running_loop()
    _bootstrap_for_loop(loop)
    async with _lock:
        if _browser is not None and _browser.is_connected():
            return _browser
        if _browser is not None:
            try:
                await _browser.close()
            except Exception:
                pass
        if _playwright is None:
            _playwright = await async_playwright().start()
        _browser = await _playwright.chromium.launch(headless=True, args=CHROMIUM_ARGS)
        return _browser

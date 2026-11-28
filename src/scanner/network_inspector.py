"""Intercepta peticiones y cookies (evidencia forense de red)."""


class NetworkInspector:
    def __init__(self, page):
        self._requests = []
        self._set_cookie = []
        try:
            page.on("request", self._on_request)
            page.on("response", self._on_response)
        except Exception:
            pass

    def _on_request(self, req):
        try:
            self._requests.append({"url": req.url, "type": req.resource_type or "?"})
        except Exception:
            pass

    def _on_response(self, resp):
        try:
            headers = resp.headers
            sc = headers.get("set-cookie")
            if sc:
                self._set_cookie.append({"url": resp.url, "cookie": sc[:500]})
        except Exception:
            pass

    def snapshot(self):
        return list(self._requests), list(self._set_cookie)

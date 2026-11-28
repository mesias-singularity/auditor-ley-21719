"""Sello de tiempo RFC 3161 (TSA) sobre la huella canónica de evidencia.

Diseño:
- Una sola llamada TSA por dossier, sobre evidence_sha256 (conocido ANTES
  de renderizar, por lo que el serial queda impreso en el PDF).
- Sidecar `<task>.evidence.tsr` junto al PDF, verificable con:
    openssl ts -verify -digest <evidence_sha> -in <task>.evidence.tsr \\
      -CAfile /etc/ssl/certs/ca-certificates.crt
- Si la TSA no responde (red caída, timeout), el dossier sale igual con
  estado PENDIENTE y el intento queda en el log. El hash SHA-256 sigue
  acreditando integridad; la fecha cierta llega con el primer sello OK
  (re-sellado manual disponible vía `reintentar_sello`).
- Sin dependencias nuevas: openssl CLI + urllib stdlib.

Env:
  AUDIT_TSA_URL (default https://freetsa.org/tsr)
  AUDIT_TSA_TIMEOUT_S (default 8)
  AUDIT_TSA_DISABLED=1 para operar sin TSA (estado DESHABILITADO).
"""
import http.client
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import urllib.request
from pathlib import Path

TSA_URL = os.environ.get("AUDIT_TSA_URL", "https://freetsa.org/tsr")
TSA_TIMEOUT_S = int(os.environ.get("AUDIT_TSA_TIMEOUT_S", "8"))
TSA_DISABLED = os.environ.get("AUDIT_TSA_DISABLED", "0") == "1"


class _V4HTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection con resolución IPv4 forzada.

    La ruta IPv6 hacia algunos anycast (Cloudflare) queda en SYN-SENT y urllib
    reintenta dirección por dirección; se resuelve AF_INET explícito.
    """

    def connect(self):
        infos = socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)
        ip = infos[0][4][0]
        sock = socket.create_connection((ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _V4HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_V4HTTPSConnection, req)


def _urlopen_v4(req, timeout_s):
    opener = urllib.request.build_opener(_V4HTTPSHandler())
    return opener.open(req, timeout=timeout_s)


def _serial_de_tsr(tsr_path: str) -> str:
    try:
        p = subprocess.run(
            ["openssl", "ts", "-reply", "-in", tsr_path, "-text"],
            capture_output=True, text=True, timeout=15,
        )
        m = re.search(r"serial\s*number\s*:\s*([0-9a-fA-FxX]+)", p.stdout + p.stderr, re.I)
        return (m.group(1) if m else "").strip()[:64]
    except Exception:
        return ""


def sellar_hex(digest_hex: str, out_tsr_path: str | None = None) -> dict:
    """Solicita un token RFC 3161 para un SHA-256 en hex. Nunca levanta."""
    if TSA_DISABLED:
        return {"estado": "DESHABILITADO", "tsa_url": TSA_URL,
                "detalle": "AUDIT_TSA_DISABLED=1"}
    if not re.fullmatch(r"[0-9a-fA-F]{64}", (digest_hex or "").strip()):
        return {"estado": "PENDIENTE", "tsa_url": TSA_URL,
                "error": "digest no es SHA-256 hex"}
    if shutil.which("openssl") is None:
        return {"estado": "PENDIENTE", "tsa_url": TSA_URL,
                "error": "openssl no disponible"}
    try:
        with tempfile.TemporaryDirectory() as td:
            tsq = str(Path(td) / "req.tsq")
            p = subprocess.run(
                ["openssl", "ts", "-query", "-digest", digest_hex.lower(),
                 "-sha256", "-cert", "-out", tsq],
                capture_output=True, text=True, timeout=15,
            )
            if p.returncode != 0 or not Path(tsq).exists():
                return {"estado": "PENDIENTE", "tsa_url": TSA_URL,
                        "error": f"ts-query: {(p.stderr or p.stdout)[:150]}"}
            req = urllib.request.Request(
                TSA_URL, data=Path(tsq).read_bytes(),
                headers={"Content-Type": "application/timestamp-query",
                         "User-Agent": "AuditorLey21719-TSA/1.0"},
            )
            with _urlopen_v4(req, TSA_TIMEOUT_S) as r:
                body = r.read()
            if len(body) < 100:
                return {"estado": "PENDIENTE", "tsa_url": TSA_URL,
                        "error": f"respuesta TSA corta ({len(body)}B)"}
            tsr_path = out_tsr_path
            if tsr_path:
                Path(tsr_path).parent.mkdir(parents=True, exist_ok=True)
                Path(tsr_path).write_bytes(body)
                serial = _serial_de_tsr(tsr_path)
            else:
                with tempfile.NamedTemporaryFile(suffix=".tsr", delete=False) as f:
                    f.write(body)
                    tsr_path = f.name
                serial = _serial_de_tsr(tsr_path)
            return {"estado": "OK", "tsa_url": TSA_URL,
                    "serial": serial or "—", "tsr_path": str(tsr_path),
                    "tsr_bytes": len(body)}
    except Exception as e:
        return {"estado": "PENDIENTE", "tsa_url": TSA_URL,
                "error": str(e)[:200]}


def reintentar_sello(digest_hex: str, out_tsr_path: str) -> dict:
    """Re-sellado manual de una huella existente (mismo digest, nueva TSA)."""
    return sellar_hex(digest_hex, out_tsr_path=out_tsr_path)

"""Parser DOM con BeautifulSoup4: formularios, enlaces y señales de consentimiento."""
import re

from bs4 import BeautifulSoup

POLICY_RE = re.compile(
    r"(privacidad|privacy|datos personales|protecci[oó]n de datos|pol[ií]tica de datos)", re.I
)
COOKIE_RE = re.compile(r"cookie", re.I)
CONSENT_RE = re.compile(r"(aceptar|rechazar|consentimient|configurar|personalizar)", re.I)
RUT_RE = re.compile(r"(rut|run|rol [uú]nico|c[eé]dula)", re.I)
SENS_RE = re.compile(
    r"(salud|isapre|fonasa|previsi[oó]n|biom[eé]tric|huella|religi[oó]n|sindicato|"
    r"orientaci[oó]n sexual|afiliaci[oó]n pol[ií]tica|ideolog[ií]a|tarjeta|cvv|cuenta bancaria)", re.I
)
MENOR_RE = re.compile(r"(menor|ni[nñ]o|ni[nñ]a|infantil|colegio|escolar|apoderado)", re.I)


class HtmlInspector:
    def __init__(self, html: str):
        self.soup = BeautifulSoup(html or "", "html.parser")

    def title(self) -> str:
        t = self.soup.title
        return t.get_text(strip=True) if t else ""

    def links(self):
        out = []
        for a in self.soup.find_all("a", href=True):
            out.append({"href": a["href"][:500], "text": a.get_text(" ", strip=True)[:200]})
        return out[:500]

    def policy_links(self):
        out = []
        for a in self.soup.find_all("a", href=True):
            combined = f'{a["href"]} {a.get_text(" ", strip=True)}'
            if POLICY_RE.search(combined):
                out.append({"href": a["href"][:500], "text": a.get_text(" ", strip=True)[:200]})
        return out[:10]

    def forms(self):
        out = []
        for f in self.soup.find_all("form"):
            inputs = []
            for i in f.find_all(["input", "select", "textarea"]):
                if i.name == "select":
                    inputs.append({"name": i.get("name") or "", "type": "select",
                                   "placeholder": "", "pattern": "",
                                   "required": False, "checked": False})
                    continue
                if i.name == "textarea":
                    inputs.append({"name": i.get("name") or "", "type": "textarea",
                                   "placeholder": i.get("placeholder") or "", "pattern": "",
                                   "required": i.has_attr("required"), "checked": False})
                    continue
                inputs.append({
                    "name": i.get("name") or "",
                    "type": i.get("type") or "text",
                    "placeholder": i.get("placeholder") or "",
                    "pattern": i.get("pattern") or "",
                    "required": i.has_attr("required"),
                    "checked": i.has_attr("checked"),
                })
            if inputs:
                out.append({
                    "action": f.get("action") or "",
                    "method": (f.get("method") or "get").lower(),
                    "inputs": inputs,
                })
        return out

    def has_cookie_banner(self, text: str) -> bool:
        return bool(COOKIE_RE.search(text or "") and CONSENT_RE.search(text or ""))

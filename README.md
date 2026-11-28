# auditor-ley-21719

**Motor open-source (single-tenant) de auditoría técnica web para el cumplimiento de la Ley N° 21.719 de Protección de Datos Personales en Chile** — 57 controles organizados en 12 bloques normativos (A–L), con dossier técnico PDF sellado con huella SHA-256.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python: 3.11+](https://img.shields.io/badge/python-3.11%2B-0f766e)](Dockerfile)
[![Versión normativa: v0.9 transitoria](https://img.shields.io/badge/normativa-v0.9--transitoria-92400e)](src/scanner/NORMATIVA_VERSION.json)

> ⚠️ **Advertencia legal.** Este motor entrega evidencia técnica de diligencia demostrable. **No es una certificación oficial de cumplimiento** ni un pronunciamiento de la futura Agencia de Protección de Datos Personales (APDP). Audita **únicamente sitios de tu propiedad o con autorización expresa del titular**: escanear sitios de terceros sin autorización puede constituir delito informático en Chile (Ley N° 21.459 y art. 213 del Código Penal). Ver [`SECURITY.md`](SECURITY.md).

---

## Qué es

Es el **núcleo base** del motor de auditoría de superficie web usado en producción por [Mesías Singularity SpA](https://mesias.ai), liberado como proyecto open-source bajo licencia MIT para que cualquier desarrollador, área de TI o tercero pueda:

- Ejecutar auditorías locales contra sus propios sitios, sin costo y sin depender de servicios externos.
- Inspeccionar, auditar y **derivar comercialmente** el código (la licencia MIT lo permite, sujeto a los términos de la propia licencia).

El escáner navega el dominio objetivo con un Chromium headless (Playwright) y evalúa **57 controles** en **12 bloques normativos**:

| Bloque | Vector normativo | Controles |
|---|---|---|
| A | Principios del tratamiento (Art. 3°) | 4 |
| B | Derechos ARSOPB (Arts. 4°–11°) | 5 |
| C | Cookies y consentimiento (Arts. 12°–13°) | 6 |
| D | Transparencia activa (Art. 14 ter) | 12 |
| E | Datos sensibles y RUT (Art. 16°) | 5 |
| F | Menores de edad (Art. 16 quáter) | 3 |
| G | Seguridad HTTP/TLS (Art. 14 quinquies) | 7 |
| H | Brechas de seguridad (Art. 14 sexies) | 3 |
| I | Privacidad por diseño (Art. 14 quáter) | 3 |
| J | Encargados y CDNs (Art. 15 bis) | 4 |
| K | Transferencias internacionales (Arts. 27°–29°) | 3 |
| L | EIPD — Evaluación de Impacto (Art. 15 ter) | 2 |

Cada control emite uno de cinco estados: **CUMPLE · PARCIAL · INCUMPLE · TRANSITORIO · N/A**, junto con una lectura técnica y una lectura en lenguaje simple. El resumen incluye puntaje 0–100, matriz por bloque y rango de exposición teórica en UTM/CLP.

### Alcance del escáner (lo que sí y lo que no evalúa)

- **Dentro del perímetro:** superficie pública perceptible — HTML/CSS/JS, formularios, cookies, cabeceras HTTP de seguridad, cifrado TLS, redirecciones, dominios de terceros y política de privacidad enlazada.
- **Fuera del perímetro:** bases de datos, backend, RAT, acuerdos DPA documentales, procesos internos y demás materias no perceptibles desde la superficie pública. Para eso se requiere auditoría documental y contractual.

---

## Inicio rápido (Docker, < 5 minutos)

```bash
git clone https://github.com/mesias-singularity/auditor-ley-21719.git
cd auditor-ley-21719
docker compose up -d --build
curl http://localhost:8000/health
```

Audita un sitio (la tarea se encola y se procesa en segundo plano):

```bash
curl -s -X POST http://localhost:8000/api/v1/audit \
  -H "Content-Type: application/json" \
  -d '{"url": "https://tu-dominio.cl", "razon_social": "Mi Empresa SpA"}'
# → {"task_id": "AUD-2026-3F2A9C1B04D1", "status": "queued", "target": "..."}
```

Consulta el estado y descarga el dossier:

```bash
curl -s http://localhost:8000/api/v1/status/AUD-2026-3F2A9C1B04D1 | python3 -m json.tool
curl -OJ http://localhost:8000/api/v1/report/AUD-2026-3F2A9C1B04D1/pdf
```

Los expedientes (`*.state.json`, `*.result.json`, `*.evidence.json`, `*.pdf`) quedan en `./audit_out/` del host.

## Inicio rápido (venv Python 3.11+, sin Docker)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium          # primera vez solamente
PYTHONPATH=src uvicorn app:app --app-dir src --port 8000
```

## Demo end-to-end contra un sitio de ejemplo local

El repositorio incluye un sitio HTML estático (`demo_apps/sample_site`) para probar el motor **sin escanear sitios de terceros**:

```bash
./scripts/run_local_audit.sh
```

El script levanta la API (si no está corriendo), sirve el sitio de ejemplo, lanza la auditoría, espera el resultado, imprime el resumen y guarda el dossier PDF en `./audit_out/`.

> Nota sobre la demo: el sitio de ejemplo se sirve por HTTP local, por lo que los controles del bloque G (HTTPS/HSTS/CSP…) reportarán INCUMPLE de forma esperada. Es el comportamiento correcto del motor, no un error.

---

## API (superficie single-tenant)

| Método | Ruta | Descripción |
|---|---|---|
| `POST` | `/api/v1/audit` | Encola una auditoría: `{"url": "...", "razon_social": "...", "email_contacto": "..."}` → `{task_id, status, target}` |
| `GET` | `/api/v1/status/{task_id}` | Estado y, al terminar, `summary`, `findings` y `evidence_sha256` |
| `GET` | `/api/v1/report/{task_id}/pdf` | Dossier PDF sellado (409 mientras la tarea no esté `completed`) |
| `GET` | `/health` | Liveness del servicio |

**Seguridad:** si defines `AUDIT_API_KEY`, todos los endpoints `/api/v1/*` exigen la cabecera `X-Audit-Token` (comparación en tiempo constante). Sin la variable, la API opera en modo local abierto — apropiado solo para uso personal o redes de confianza.

## Variables de entorno

| Variable | Default | Descripción |
|---|---|---|
| `AUDIT_API_KEY` | *(vacía)* | Clave que exige `X-Audit-Token` en `/api/v1/*` |
| `AUDIT_OUT_DIR` | `./audit_out` | Directorio de expedientes (estado, evidencia, PDF) |
| `AUDIT_LOG_PATH` | *(vacía)* | Log de trazabilidad append-only JSONL (desactivado si vacío) |
| `AUDIT_TSA_URL` | `https://freetsa.org/tsr` | TSA RFC 3161 para el sello de tiempo |
| `AUDIT_TSA_TIMEOUT_S` | `8` | Timeout de la TSA |
| `AUDIT_TSA_DISABLED` | `0` | `1` desactiva el sellado externo |
| `AUDIT_NAV_TIMEOUT_MS` | `8000` | Timeout de navegación por página |
| `AUDIT_CONCURRENCY` | `8` | Escaneos concurrentes máximos |
| `AUDIT_UTM_CLP` | `71721` | Valor UTM en CLP para la estimación de exposición |

Plantilla completa en [`.env.example`](.env.example).

---

## Estructura del repositorio

```
auditor-ley-21719/
├── LICENSE                  # MIT (Manuel Alejandro Rodríguez Mesías, 2026)
├── README.md
├── SUPPORT.md               # Frontera soporte comunitario vs. comercial
├── SECURITY.md              # Divulgación responsable y uso lícito
├── CONTRIBUTING.md          # Reglas para pull requests bajo MIT
├── .env.example             # Variables de entorno de ejecución local
├── .gitignore               # Excluye .env, expedientes, logs y bases de datos
├── Dockerfile               # Imagen reproducible (Python + Playwright/Chromium)
├── docker-compose.yml       # Orquestación de un solo comando
├── src/
│   ├── app.py               # API FastAPI single-tenant
│   ├── scanner/             # Motor determinista: captura forense + 57 controles
│   │   ├── engine.py        # Orquestador asíncrono (Playwright)
│   │   ├── browser_pool.py  # Singleton de Chromium headless
│   │   ├── html_inspector.py / network_inspector.py / security_inspector.py
│   │   ├── tsa.py           # Sello de tiempo RFC 3161
│   │   ├── normativa.py     # Compuerta de versión normativa (v0.9-transitoria)
│   │   └── rules/           # Matriz normativa: 12 bloques A–L, 57 controles
│   └── reporter/
│       ├── pdf_builder.py   # Generador del dossier (WeasyPrint + Jinja2)
│       ├── template.html    # Plantilla del dossier técnico
│       └── fonts/           # Fuentes OFL redistribuibles
├── demo_apps/
│   └── sample_site/         # Sitio HTML estático para pruebas offline
├── scripts/
│   └── run_local_audit.sh   # Demo CLI de un solo comando
└── tests/
    └── test_scanner.py      # Suite pytest determinista contra demo_apps/sample_site
```

---

## Modelo Open-Core

Este repositorio es el **Canal 1** de la arquitectura open-core:

| | Canal 1 — Repositorio público (gratuito) | Canal 2 — Ecosistema privado Mesías Singularity SpA |
|---|---|---|
| **Qué incluye** | Motor single-tenant de 57 controles, dossier PDF con SHA-256, demo local | Arquitectura multi-tenant, aprovisionamiento VPS/Oracle Cloud, pasarela de pagos, módulos propietarios (Creador, Editor, Reparador Asistido, etc.) |
| **Licencia** | MIT — uso, modificación y derivados comerciales permitidos | Licenciamiento comercial con facturación directa |
| **Soporte** | Comunitario, asíncrono, vía Issues (sin SLA) | Soporte empresarial con SLA |
| **Contacto** | Issues de este repositorio | `manuel@mesias.ai` |

La frontera completa está definida en [`SUPPORT.md`](SUPPORT.md).

---

## Soporte, seguridad y contribuciones

- **Soporte comunitario:** [`SUPPORT.md`](SUPPORT.md) — qué es gratis (Issues) y qué es servicio comercial (manuel@mesias.ai).
- **Divulgación responsable y uso lícito:** [`SECURITY.md`](SECURITY.md).
- **Pull requests:** [`CONTRIBUTING.md`](CONTRIBUTING.md) — las contribuciones quedan bajo MIT.

## Licencia

MIT — ver [`LICENSE`](LICENSE). Copyright (c) 2026 Manuel Alejandro Rodríguez Mesías. Las fuentes tipográficas incluidas (`src/reporter/fonts/`) son de la familia Playfair Display y Source Sans 3, distribuidas bajo SIL Open Font License 1.1.

## Créditos

Dirección técnica y arquitectura: **Manuel Alejandro Rodríguez Mesías** · Proyecto publicado por **Mesías Singularity SpA** — <https://mesias.ai>

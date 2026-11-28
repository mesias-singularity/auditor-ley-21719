# Contribuir — auditor-ley-21719

Gracias por contribuir. El proyecto se publica bajo **licencia MIT**: toda contribución que se fusione queda automáticamente disponible bajo esos términos, sin obligaciones adicionales para ti más allá de las de la propia licencia.

## Principios

1. **Single-tenant, siempre.** Este repositorio es el núcleo base del motor. No se aceptan contribuciones que introduzcan multi-tenancy, pasarelas de pago, aprovisionamiento de infraestructura ni módulos comerciales — eso vive en el ecosistema privado de Mesías Singularity SpA (ver [`SUPPORT.md`](SUPPORT.md)).
2. **Matriz normativa determinista.** Los 57 controles (bloques A–L) son el corazón del proyecto. Cualquier cambio de lógica en `src/scanner/rules/` debe explicar el fundamento normativo y mantener el conteo y la estabilidad de la matriz.
3. **Cero secretos.** Nada de claves, tokens, `.env`, bases de datos, logs ni datos de clientes. Revisa que tu rama no incluya archivos fuera de `.gitignore`.
4. **Sin conexiones externas en los tests.** La suite debe pasar offline (TSA desactivada, demo local) — ver `tests/`.

## Flujo de trabajo

1. Haz un *fork* del repositorio.
2. Crea una rama descriptiva (`fix/c6-persistencia`, `docs/docker`, …).
3. Implementa con tests cuando aplique.
4. Ejecuta la suite completa y verifica que pase:

   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   python -m playwright install chromium
   PYTHONPATH=src AUDIT_TSA_DISABLED=1 pytest -q
   ```

5. Abre un **pull request** contra `main` describiendo: problema que resuelve, cambios realizados y cómo lo verificaste.

## Requisitos de un PR

- [ ] Tests existentes en verde; tests nuevos para comportamiento nuevo.
- [ ] Código en Python 3.11+ con estilo consistente con el módulo que tocas.
- [ ] Documentación actualizada (README/env/API) si cambia comportamiento visible.
- [ ] Sin dependencias nuevas injustificadas (preferir stdlib; el motor actual usa Playwright, FastAPI, BeautifulSoup, Jinja2 y WeasyPrint).
- [ ] Commit messages en español o inglés, descriptivos y atómicos.

## Revisión

Los mantenedores revisan los PR en modo comunitario **asíncrono y sin tiempos garantizados**. Un PR puede quedar sin respuesta durante periodos prolongados; si tu cambio es urgente, puedes mantener tu fork. No se garantiza fusión de contribuciones.

## Idioma

El código, los comentarios y la documentación usan español (técnico, sin modismos internos de la operación privada). Los nombres de funciones y variables se mantienen en español por coherencia con el motor original.

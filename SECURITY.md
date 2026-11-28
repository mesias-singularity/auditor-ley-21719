# Política de seguridad — auditor-ley-21719

## Uso lícito (léelo antes de escanear)

Este motor automatiza la inspección técnica de superficie web. **Audita únicamente:**

- sitios de tu propiedad,
- sitios de clientes o mandantes con autorización expresa y verificable del titular.

Escanear, probar o interferir sitios de terceros **sin autorización** puede configurar delito informático en Chile — Ley N° 21.459 sobre Delitos Informáticos y art. 213 del Código Penal — además de violaciones a los términos de servicio de los proveedores. El titular del copyright y los mantenedores del proyecto **no asumen responsabilidad alguna** por el uso que des al software, conforme a la licencia MIT (*AS IS*, sin garantías).

## Alcance de esta política

Esta política cubre **vulnerabilidades de seguridad del propio software** (API, motor, generador de dossier, imagen Docker). **No** cubre:

- hallazgos de los sitios que audites con la herramienta;
- reportes de cumplimiento o interpretación normativa;
- configuraciones inseguras de tu propio despliegue (claves débiles, exposición pública del modo abierto, etc.).

## Versiones soportadas

| Versión | Soporte de seguridad |
|---|---|
| `main` (última) | ✅ Sí |
| Tags anteriores | Solo para regresiones reportadas con evidencia reproducible |

## Divulgación responsable

Si encuentras una vulnerabilidad (ejecución de código, *path traversal* en los IDs de tarea, inyección en la plantilla del dossier, fuga de datos, etc.):

1. **No abras un issue público** con el detalle explotable.
2. Escribe a **`manuel@mesias.ai`** con asunto `[SECURITY auditor-ley-21719]`.
3. Incluye: versión/commit, descripción del impacto, pasos mínimos para reproducir y, si aplica, un parche propuesto.

**Compromisos del mantenedor (mejor esfuerzo, sin SLA):**

- Acuse de recibo dentro de los 7 días corridos.
- Coordinación de la corrección y de la fecha de publicación del aviso.
- Crédito público al investigador (a menos que prefiera anonimato).

Plazos sugeridos de publicación tras la corrección: 30 días, prorrogables por coordinación.

## Reconocimientos

No existe programa de *bug bounty* ni recompensas económicas. Los investigadores que sigan esta política serán mencionados en los avisos y notas de versión.

## Reporte de incidentes de uso indebido

Si detectas que alguien utiliza esta herramienta para escanear sitios sin autorización, repórtalo a `manuel@mesias.ai` y al equipo de respuesta del proveedor afectado. El proyecto condena el uso no autorizado de escáneres web.

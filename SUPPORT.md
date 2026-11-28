# Soporte — auditor-ley-21719

Gracias por probar **auditor-ley-21719**. Este documento define la frontera entre el soporte comunitario gratuito (Canal 1) y los servicios comerciales de **Mesías Singularity SpA** (Canal 2).

## Alcance del soporte comunitario gratuito

Este repositorio cubre exclusivamente la ejecución local en modalidad **single-tenant** del motor base de 57 controles bajo licencia **MIT** (entregado *tal cual* / `AS IS`, con soporte comunitario asíncrono y **sin tiempos de respuesta garantizados**).

Si estás reportando un error en el núcleo del escáner, por favor adjunta los siguientes datos para poder reproducirlo:

1. **Entorno de ejecución:** sistema operativo, versión de Docker o Python/Playwright.
2. **Registro de error:** salida de consola o *traceback* completo (omitiendo credenciales o rutas privadas).
3. **Caso de prueba:** confirmación de si el comportamiento ocurre al ejecutar la auditoría contra el sitio de ejemplo incluido en `demo_apps/sample_site`.

## Fuera del alcance comunitario

Gracias por tu interés en llevar la plataforma a producción.

La configuración de infraestructura en la nube (**VPS Linux** u **Oracle Cloud Infrastructure**), endurecimiento perimetral (SSL/TLS, *firewall*), arquitectura **multi-tenant** para gestionar múltiples clientes, personalización de marca blanca y acceso a los módulos empresariales propietarios quedan fuera del alcance del soporte comunitario gratuito de este repositorio *single-tenant*.

Para solicitar implementación llave en mano, soporte técnico con SLA o licenciamiento comercial bajo facturación directa, contacta al área de ingeniería de **Mesías Singularity SpA**:

* **Correo comercial:** `manuel@mesias.ai`
* **Portal institucional:** `https://mesias.ai`

Para agilizar la evaluación técnica en tu correo, indica:

1. Infraestructura objetivo (VPS propio, Oracle Cloud u otro proveedor).
2. Cantidad estimada de dominios o clientes (*tenants*) a operar.
3. Si requieres despliegue en marca blanca o integración con módulos adicionales.

## Reglas de convivencia en Issues

- Un problema por *issue*; usa español (o inglés) técnico y claro.
- No publiques URLs que apunten a sitios de terceros sin autorización; usa `demo_apps/sample_site` o un dominio propio.
- No compartas credenciales, tokens ni datos personales en los hilos.
- Los *issues* de implementación comercial se cerrarán derivando a `manuel@mesias.ai` (ver sección anterior).

No se garantiza tiempo de respuesta, corrección de errores ni continuidad de este proyecto: el software se entrega bajo MIT, **sin garantía de ningún tipo**, conforme a los términos de la [LICENCIA](LICENSE).

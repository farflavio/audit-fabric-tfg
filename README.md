# Audit Fabric — edición académica (TFG Siglo 21)

Plataforma de apoyo a auditorías defensivas de seguridad informática: inventario, análisis de evidencias, herramientas de diagnóstico, asistencia de IA, correlación de CVE, gestión de hallazgos e informes.

> **Edición pública para revisión académica.** Este repositorio es una copia independiente del código fuente; no es el repositorio operativo ni el entorno de producción. El código se distribuye para evaluación y aprendizaje en infraestructura propia o expresamente autorizada.

## Alcance y versión

- Proyecto: Audit Fabric — Trabajo Final de Grado, Universidad Siglo 21.
- Autor: Flavio Romitti.
- Origen técnico de esta publicación: commit privado `bb911f090e67009175d851d147eda268211ab35d` (20 de noviembre de 2026).
- El TFG entregado documenta una **línea base histórica diferente** (`9d961657…`), por lo que el código publicado aquí puede contener mejoras posteriores. No debe interpretarse como evidencia de que esas mejoras integraban las pruebas originales del documento.
- El historial operativo original, secretos, datos reales, automatizaciones de despliegue y configuración del runner no se publican.

## Componentes

| Carpeta/archivo | Descripción |
| --- | --- |
| `frontend/` | Interfaz React y Vite |
| `backend/` | API FastAPI, autenticación, inventario, hallazgos, IA y reportes |
| `backend/tests/` | Pruebas automatizadas |
| `scripts/` | Integraciones y utilidades del prototipo |
| `postgres/` | Esquema inicial de base de datos |
| `docs/` | Guías funcionales y metodológicas públicas |
| `docker-compose.yml` | Servicios del prototipo; requiere revisión de variables y recursos |
| `.env.example` | Plantilla **sin credenciales reales** |
| `LICENSE` | Licencia MIT |

## Instalación de laboratorio

Necesitás Docker/Compose y recursos suficientes para los servicios opcionales de análisis. Consultá `docker-compose.yml` y `.env.example` antes de iniciar: varios componentes son opcionales o exigen variables y servicios externos.

```bash
git clone https://github.com/farflavio/audit-fabric-tfg.git
cd audit-fabric-tfg
cp .env.example .env
# Completar valores locales seguros en .env (nunca compartirlos ni versionarlos)
docker compose config
```

Para instalar y ejecutar en un laboratorio aislado, revisar previamente los requisitos de recursos, permisos y políticas de autorización. Este repositorio **no contiene claves de acceso, conjuntos de datos reales ni servidores de demostración públicos**.

## Evidencia y limitaciones

- Ejecutar un escáner sin errores **no equivale** a ausencia de vulnerabilidades.
- Una coincidencia textual con CVE, EPSS o CPE es una **candidata** hasta verificar condiciones de producto, versión, parches y evidencia.
- Si una red utiliza CDN/WAF, no atribuir IP, TLS o cabeceras del edge al servidor de origen sin pruebas adicionales.
- Las pruebas sobre terceros requieren consentimiento y alcance documentado. No usar las herramientas para acceder sin autorización.
- Los informes y los análisis IA requieren revisión humana; registrar pruebas fallidas y límites de cobertura.

## Seguridad y publicación

La edición pública excluye los workflows privados de despliegue, los scripts del runner autoalojado, datos de auditorías reales y el historial Git del repositorio operativo. Las credenciales se configuran exclusivamente de forma local.

La publicación de este código **no constituye una auditoría de seguridad independiente** ni una certificación de todas las herramientas. Las mejoras de producto posteriores a la entrega académica pueden estar sujetas a validación adicional.

## Licencia

MIT. Consultar [LICENSE](LICENSE).

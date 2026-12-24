# Audit Fabric — edición académica (TFG Siglo 21)

Plataforma de apoyo a auditorías defensivas de seguridad informática: inventario, análisis de evidencias, herramientas de diagnóstico, asistencia de IA, correlación de CVE, gestión de hallazgos e informes.

> **Edición pública para revisión académica.** Código fuente de Audit Fabric destinado a evaluación y aprendizaje en infraestructura propia o expresamente autorizada.

## Alcance y versión

- Proyecto: Audit Fabric — Trabajo Final de Grado, Universidad Siglo 21.
- Autor: Flavio Romitti.
- El TFG entregado documenta una **línea base histórica diferente** (`9d961657…`), por lo que el código publicado aquí puede contener mejoras posteriores. No debe interpretarse como evidencia de que esas mejoras integraban las pruebas originales del documento.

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

Para instalar y ejecutar en un laboratorio aislado, revisá previamente los requisitos de recursos, permisos y políticas de autorización. Las credenciales y configuraciones locales deben definirse para cada instalación.

## Evidencia y limitaciones

- Ejecutar un escáner sin errores **no equivale** a ausencia de vulnerabilidades.
- Una coincidencia textual con CVE, EPSS o CPE es una **candidata** hasta verificar condiciones de producto, versión, parches y evidencia.
- Si una red utiliza CDN/WAF, no atribuir IP, TLS o cabeceras del edge al servidor de origen sin pruebas adicionales.
- Las pruebas sobre terceros requieren consentimiento y alcance documentado. No usar las herramientas para acceder sin autorización.
- Los informes y los análisis IA requieren revisión humana; registrar pruebas fallidas y límites de cobertura.

## Uso responsable y alcance

Cada instalación requiere configuración propia y pruebas dentro de un entorno expresamente autorizado. El código, sus integraciones y ejemplos no representan autorización para evaluar sistemas de terceros.

La publicación **no constituye una auditoría de seguridad independiente** ni una certificación de todas las herramientas. Las mejoras de producto posteriores a la entrega académica pueden estar sujetas a validación adicional.

## Licencia

MIT. Consultar [LICENSE](LICENSE).

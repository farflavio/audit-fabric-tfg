# Audit Fabric — edición académica (TFG Siglo 21)

Plataforma de apoyo a auditorías defensivas de seguridad informática: inventario, análisis de evidencias, herramientas de diagnóstico, asistencia de IA, correlación de CVE, gestión de hallazgos e informes.

> **Edición pública para revisión académica.** Código fuente de Audit Fabric destinado a evaluación y aprendizaje en infraestructura propia o expresamente autorizada.

## Alcance y versión

- Proyecto: Audit Fabric — Trabajo Final de Grado, Universidad Siglo 21.
- Autor: Flavio Romitti.
- El TFG entregado documenta una **línea base histórica diferente** (`9d961657…`), por lo que el código publicado aquí puede contener mejoras posteriores. No debe interpretarse como evidencia de que esas mejoras integraban las pruebas originales del documento.

## ¿Qué hace Audit Fabric?

Audit Fabric reúne en un mismo expediente una evaluación autorizada, sus activos, las ejecuciones de herramientas, los resultados obtenidos, los hallazgos, las evidencias y el informe final. Su valor principal está en la **integración, normalización y trazabilidad**: no reemplaza los motores de detección especializados ni convierte automáticamente una alerta en una vulnerabilidad confirmada.

### Herramientas principales del MVP (alcance formal del TFG)

| Herramienta | Función | Qué entrega a Audit Fabric |
| --- | --- | --- |
| **Nmap** | Descubrimiento de hosts, puertos y servicios | Inventario técnico, versiones observables y evidencia de presencia |
| **Nuclei** | Comprobaciones de seguridad basadas en plantillas | Coincidencias con identificador de plantilla, severidad y evidencias; requieren validación |
| **OWASP ZAP** | Análisis dinámico de seguridad web (DAST) | Alertas asociadas a aplicaciones, solicitudes y resultados de evaluación |

**Estos tres componentes constituyen el MVP evaluado en el TFG.** Los demás módulos amplían el catálogo del prototipo, pero no deben confundirse con integraciones igualmente probadas ni con capacidades garantizadas para cualquier entorno.

### Herramientas y capacidades complementarias

| Área | Herramientas y módulos representativos | Utilidad |
| --- | --- | --- |
| **Reconocimiento y OSINT** | Subfinder, DNSx, dig, WHOIS, crt.sh, Shodan/InternetDB, theHarvester | Contexto sobre dominios, DNS, certificados y activos visibles |
| **Red y exposición** | Naabu, Masscan, Nmap, Netcat, tcpdump | Identificación de servicios y puertos dentro del alcance aprobado |
| **Aplicaciones web** | WhatWeb, httpx, Katana, ffuf, Gobuster, Nikto, WAFW00F | Identificación de tecnologías, inventario de rutas y observación de protecciones |
| **Cifrado y correo** | sslscan, testssl.sh, Mail Security | Evaluación de configuraciones TLS y registros de seguridad del correo |
| **Código y dependencias** | Trivy, Semgrep, Gitleaks | Análisis de componentes, reglas estáticas y presencia de secretos en materiales autorizados |
| **Inventario de directorio** | Enum4linux, Kerbrute, NetExec, BloodHound CE | Análisis especializado de información de redes y Active Directory autorizados |
| **Servicios adicionales** | OpenVAS/GVM | Escaneo de vulnerabilidades como integración opcional de mayor consumo de recursos |
| **Correlación y asistencia** | NVD/CVE, CPE, CISA KEV, FIRST EPSS, Proof Engine y asistente IA | Priorización de candidatos, revisión de evidencia y sugerencias para el analista |

El catálogo de la interfaz contempla también utilidades de validación avanzada en laboratorios autorizados. **Que una herramienta aparezca en el catálogo no significa que esté instalada, operativa o validada.** Su disponibilidad depende de binarios, configuraciones, permisos, componentes externos y versiones. OpenVAS y BloodHound requieren servicios adicionales y no forman parte del MVP formal.

### Flujo de una evaluación

1. **Proyecto y autorización:** registrar responsables, objetivos y reglas de compromiso (RoE).
2. **Reconocimiento:** reunir información de los activos autorizados y registrar su fuente.
3. **Análisis técnico:** ejecutar herramientas disponibles o importar resultados estructurados.
4. **Normalización y evidencia:** vincular cada resultado con el objetivo, la ejecución y el artefacto original; verificar integridad SHA-256 cuando corresponda.
5. **Proof Engine:** separar una observación o coincidencia candidata de una vulnerabilidad demostrada. Los niveles V0–V4 se utilizan para expresar la profundidad de evidencia.
6. **Riesgo y revisión:** evaluar contexto, limitaciones, impacto y remediación con supervisión humana.
7. **Informe:** generar reportes basados en resultados persistidos, sin atribuir pruebas no realizadas.

El asistente de IA puede redactar borradores, interpretar evidencias y sugerir siguientes verificaciones, pero **no reemplaza la autorización, las comprobaciones técnicas ni la aprobación humana**. Si existe un CDN/WAF, el análisis distingue lo observado en el intermediario de lo atribuible a la aplicación o al origen.

Para más detalles: [guía operativa](docs/GUIA_OPERATIVA.md), [Proof Engine](docs/GUIA_PROOF_ENGINE.md) y [flujo operativo](docs/FLUJO_OPERATIVO.md).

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

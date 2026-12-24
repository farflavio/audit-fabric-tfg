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

## Requisitos y despliegue de laboratorio

**Antes de clonar o instalar, consultá la [guía de requisitos y despliegue](docs/REQUISITOS_DESPLIEGUE.md)**. Incluye dimensionamiento orientativo, versiones y herramientas necesarias, chequeos de conectividad, limitaciones de laboratorios web, perfiles opcionales y solución de errores.

| Recurso | Núcleo académico (recomendación orientativa) | Con servicios adicionales |
| --- | --- | --- |
| Sistema | VM Linux Ubuntu/Debian, **x86_64/amd64**, apta para Docker | Igual |
| CPU | **4 vCPU** | **8 vCPU o más**, según carga |
| RAM | **8 GiB** | **16–32 GiB o más**, según servicios |
| Disco libre | **40 GiB** | **100 GiB o más**, según feeds, modelos y evidencia |
| Software | Git, Docker Engine y plugin **Docker Compose v2** | Igual |
| Red | DNS funcional, acceso HTTPS a GitHub, Docker Hub y descargas de dependencias | Igual, con ancho de banda adicional |
| GPU | No requerida | Opcional para modelos de IA |

Estas cifras son **estimaciones de dimensionamiento para laboratorio, no mínimos medidos ni pruebas de rendimiento**. Los servicios OpenVAS, BloodHound y Ollama son opcionales y tienen requisitos propios.

**Preflight de la VM:**

```bash
cat /etc/os-release
uname -m
free -h
df -h /
getent hosts github.com
curl -I --max-time 10 https://github.com
git --version
docker --version
docker compose version
docker info
```

Si falla DNS, Docker o el acceso HTTPS, corregí el problema antes de continuar. En plataformas de laboratorio web puede no existir el daemon de Docker; preferí una VM Linux completa.

### Scripts incluidos: cuál usar y cuándo

| Archivo | Para qué sirve | Cuándo ejecutarlo |
| --- | --- | --- |
| **`install_ubuntu.sh`** | Instalador de Ubuntu/Debian: comprueba archivos, instala paquetes base, intenta instalar Docker Engine y Compose, genera `.env` e inicia el sistema. | **Primera instalación en una VM propia con privilegios de administrador.** Requiere acceso a Internet y permisos para instalar paquetes; el instalador debe validarse para la versión de tu sistema antes de usarlo. |
| **`startsistema.sh`** | Construye e inicia Audit Fabric con Docker Compose; admite `--demo`, `--ai`, `--openvas` y `--heavy`. | Cuando **Docker y Compose ya funcionan**, para iniciar o reconstruir el sistema. |
| **`scripts/init_env.py`** | Genera el archivo de configuración local `.env` a partir de `.env.example`, sustituyendo contraseñas y secretos de ejemplo por valores aleatorios. No reemplaza un `.env` existente. | Si necesitás preparar manualmente la configuración; el instalador y `startsistema.sh` ya pueden generarla. |
| **`scripts/*.sh`** | Adaptadores que utiliza la aplicación para integrar distintas herramientas técnicas. | **No** son el instalador general; se invocan desde los módulos correspondientes. |

**Orden recomendado en una VM nueva:** comprobar sistema y red → instalar Git si no está disponible → **clonar el repositorio** → entrar en su carpeta → elegir **un** método de instalación. El instalador no puede reparar una clonación fallida, porque antes hay que descargarlo.

**Opción A — instalador automático (Ubuntu/Debian compatible, VM administrable):**

```bash
git clone https://github.com/farflavio/audit-fabric-tfg.git
cd audit-fabric-tfg
bash install_ubuntu.sh
```

El instalador requiere permisos elevados y **modifica la VM**: instala paquetes, configura el repositorio de Docker y pone en marcha servicios. No lo ejecutes en un shell compartido o una plataforma WebIO que no permita Docker, ni sin conocer las restricciones de tu proveedor. El instalador no garantiza compatibilidad con todas las versiones de Debian; si falla su configuración de Docker, utilizá el procedimiento manual oficial indicado en la guía.

**Opción B — Docker ya instalado:**

```bash
git clone https://github.com/farflavio/audit-fabric-tfg.git
cd audit-fabric-tfg
bash startsistema.sh
```

El segundo método también construye la imagen e inicia el núcleo, pero **no instala Docker**. Para activar opciones adicionales en una VM con recursos suficientes: `bash startsistema.sh --demo` (Juice Shop y Nginx de laboratorio), `--ai` (Ollama), `--openvas` (OpenVAS) o `--heavy` (servicios pesados). `--heavy` consume significativamente más recursos; las opciones dependen de servicios y descargas adicionales. `bash startsistema.sh --help` muestra la ayuda integrada.

> **Si aparece `Could not resolve host: github.com`**, no sigas con `cd`, `.env` ni los scripts: el repositorio no llegó a descargarse. Comprobá DNS con `getent hosts github.com` y HTTPS con `curl -I https://github.com`. Si aparece `docker: command not found`, Docker todavía no está instalado: el arranque manual fallará y primero deberás instalarlo o usar una VM apta. Revisá [diagnóstico de errores](docs/REQUISITOS_DESPLIEGUE.md#5-problemas-frecuentes).

**Instalación básica, una vez cumplidos los requisitos:**

```bash
git clone https://github.com/farflavio/audit-fabric-tfg.git
cd audit-fabric-tfg
python3 scripts/init_env.py
# Revisar .env localmente; no publicarlo
docker compose config --quiet
docker compose up --build -d
docker compose ps
curl -fsS http://127.0.0.1:8080/api/health
```

El puerto predeterminado es `8080` (variable `APP_PORT`). La construcción descarga e instala varias dependencias: puede tardar y requerir bastante memoria, disco y conexión. El despliegue básico inicia **solo `app` y `db`**. Ni los servicios pesados ni el laboratorio Juice Shop se activan por defecto.

### Servicios iniciados y comprobaciones

| Servicio | Para qué se utiliza | Arranque |
| --- | --- | --- |
| `app` (imagen construida desde `Dockerfile.full`) | Audit Fabric: frontend, API, análisis y reportes. Puerto local predeterminado **8080**. | **Básico** |
| `db` (`postgres:16-alpine`) | Base de datos PostgreSQL persistente del sistema. | **Básico** |
| `juice-shop` (`bkimminich/juice-shop:v20.3.0`) | Aplicación intencionalmente vulnerable de **laboratorio adicional**. | **Opcional: `demo`** |
| `juice-demo-proxy` (`nginx:1.27-alpine`) | Proxy interno del laboratorio Juice Shop, **no** el servidor web principal. | **Opcional: `demo`** |
| OpenVAS, BloodHound, Neo4j y su base | Servicios de análisis complementarios que requieren más recursos. | **Opcional: `heavy`** |
| Ollama | Modelos locales de IA. | **Opcional: `ai` / `heavy`** |

**Importante para el TFG:** la demostración presentada en el informe académico (apartado 6.5 y Anexo G) utiliza **AltoroJ/Altoro Mutual**, no OWASP Juice Shop. Juice Shop es un entorno adicional para pruebas controladas y no es obligatorio para instalar Audit Fabric.

```bash
# Qué servicios declara el Compose básico
docker compose config --services

# Qué contenedores están funcionando
docker compose ps

# Diagnóstico de la aplicación y base
docker compose logs --tail=80 app db
curl -fsS http://127.0.0.1:8080/api/health
docker compose exec -T db sh -c 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Para activar y verificar el laboratorio adicional: `bash startsistema.sh --demo` y luego `docker compose --profile demo ps`. La [guía de despliegue](docs/REQUISITOS_DESPLIEGUE.md#4-qué-se-despliega-y-cómo-verificarlo) explica cada imagen, su función y los comandos de comprobación.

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

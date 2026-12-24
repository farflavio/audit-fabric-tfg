# Requisitos y despliegue de Audit Fabric (laboratorio académico)

Esta guía documenta los requisitos del **código publicado**, distinguiendo el núcleo de la aplicación de los módulos adicionales. Los valores de CPU/RAM/disco son **dimensionamientos orientativos de laboratorio**, no resultados de pruebas de carga ni mínimos garantizados. Se recomienda verificar disponibilidad de memoria y disco durante la construcción de la imagen, que incorpora numerosas herramientas.

## 1. Plataforma de ejecución

| Requisito | Núcleo (app + PostgreSQL + demostración aislada) | Con servicios adicionales |
| --- | --- | --- |
| Arquitectura | **Linux x86_64 / amd64** recomendada: el Dockerfile descarga varios binarios específicos para Linux amd64 | Linux x86_64 / amd64 |
| Sistema operativo | VM o servidor Ubuntu/Debian Linux con Docker Engine | Igual, con recursos ampliados |
| CPU | **4 vCPU sugeridas** para compilación y laboratorio | **8 vCPU o más sugeridas**, según herramientas |
| RAM | **8 GiB sugeridos**; más memoria facilita construir la imagen; 4 GiB puede ser insuficiente | **16–32 GiB o más orientativos** según OpenVAS, BloodHound, Neo4j y Ollama |
| Disco libre | **40 GiB sugeridos** para imágenes, build, contenedores y datos de prueba; ampliar según artefactos y actualizaciones | **100 GiB o más orientativos**, especialmente por feeds, modelos y evidencias |
| Red | Conectividad HTTPS y DNS funcionales para GitHub, Docker Hub, repositorios de paquetes y descargas de herramientas | Más espacio/ancho de banda para feeds, modelos y datos |
| Virtualización | VM con Docker Engine funcional y permisos de administración; contenedores compartidos pueden impedir Docker/privilegios de red | VM recomendada |
| Software | Git, Docker Engine, **Docker Compose v2** (comando `docker compose`) | Igual |

**El núcleo no necesita GPU.** Ollama es opcional y el rendimiento de los modelos locales depende de RAM, CPU, tamaño del modelo y, si se utiliza, GPU. No hay una exigencia de GPU para instalar Audit Fabric.

**No se certifica soporte sobre WebIO**: algunos laboratorios web o shells de navegador son contenedores sin Docker daemon, permisos de red adecuados o almacenamiento persistente. Para una instalación reproducible, preferí una VM Linux completa.

## 2. Comprobaciones previas (antes de clonar)

Ejecutar en la máquina destinada al despliegue:

```bash
cat /etc/os-release
uname -m
nproc
free -h
df -h /
ip route
getent hosts github.com
curl -I --max-time 10 https://github.com
git --version
docker --version
docker compose version
docker info
```

Interpretación:

- Si `getent hosts github.com` falla, primero reparar **DNS**; si hay salida a Internet pero DNS falla, no se podrá clonar.
- Si `curl` falla y DNS funciona, revisar conectividad saliente, proxy, TLS y firewall.
- Si `docker: command not found`, instalar Docker Engine y el plugin Compose siguiendo **la documentación oficial** para la distribución: [Ubuntu](https://docs.docker.com/engine/install/ubuntu/) o [Debian](https://docs.docker.com/engine/install/debian/).
- Si `docker info` no responde, verificar que el daemon esté activo, los permisos del usuario y que se trate de una VM apta para Docker.
- Si la arquitectura no es `x86_64`, revisar la compatibilidad de binarios del Dockerfile antes de iniciar la compilación.
- Para operaciones sobre Docker en un equipo compartido, considerar que pertenecer al grupo `docker` concede privilegios elevados.

## 3. Despliegue de laboratorio

### Scripts de instalación y operación

**`install_ubuntu.sh`** automatiza la primera instalación sobre una VM Ubuntu/Debian compatible: instala paquetes base, intenta instalar Docker y Compose, inicializa el archivo `.env` y ejecuta `docker compose up --build -d`. Requiere privilegios administrativos, conectividad y un sistema que permita correr Docker. Está orientado al entorno Ubuntu y su compatibilidad concreta con Debian debe comprobarse antes de ejecutarlo. Es un script de instalación, **no** una prueba de que la VM cumpla todos los requisitos.

**`startsistema.sh`** está destinado a una VM donde Docker Engine y Compose v2 ya funcionan. Si falta `.env`, lo crea usando `scripts/init_env.py`; luego construye e inicia el sistema. Opciones: `--ai` activa Ollama y descarga el modelo configurado; `--openvas` activa OpenVAS; `--heavy` activa el conjunto opcional pesado. No instala Docker ni repara DNS.

**`scripts/init_env.py`** crea un `.env` local con secretos aleatorios a partir de la plantilla. Nunca sobreescribe una configuración existente. No hace falta ejecutarlo manualmente si utilizás los otros scripts.

#### Instalación por primera vez

Comprobá primero que `getent hosts github.com` y `curl -I https://github.com` funcionen. Si no, solucioná el problema de red **antes** de intentar `git clone`.

```bash
git clone https://github.com/farflavio/audit-fabric-tfg.git
cd audit-fabric-tfg
```

Luego elegí **una de estas dos alternativas**, no las dos juntas:

- **Instalador automático en VM administrable:** `bash install_ubuntu.sh`. Puede instalar paquetes y Docker; se recomienda verificar previamente la compatibilidad del SO y sus repositorios.
- **Docker ya instalado:** `bash startsistema.sh`. Requiere Docker Engine/Compose funcionales y los permisos correspondientes.

La instalación automática modifica el sistema. No ejecutes scripts con privilegios administrativos sin revisar su contenido y entender qué van a configurar. Para instalación manual de Docker consultá la [documentación oficial de Ubuntu](https://docs.docker.com/engine/install/ubuntu/) o [Debian](https://docs.docker.com/engine/install/debian/).

### Procedimiento manual equivalente


Se requiere una VM propia o autorizada. La imagen se **construye localmente**: necesita acceso a imágenes base y a diversos repositorios/descargas. Algunas herramientas opcionales intentan instalarse en el build y pueden quedar no disponibles; comprobar después su estado real en el catálogo.

```bash
git clone https://github.com/farflavio/audit-fabric-tfg.git
cd audit-fabric-tfg
python3 scripts/init_env.py
```

El script `scripts/init_env.py` crea `.env` a partir de `.env.example` y genera secretos aleatorios para los valores marcados como ejemplos. Revisar el archivo local, incluido `ADMIN_INITIAL_PASSWORD`, sin compartir su contenido.

```bash
# Comprobar la configuración antes de descargar o iniciar servicios
docker compose config --quiet

# Construir e iniciar el stack de laboratorio
docker compose up --build -d

# Verificar estados y errores
docker compose ps
docker compose logs --tail=100 app
```

La interfaz se publica en `http://localhost:8080` en la máquina local, salvo que se cambie `APP_PORT`; si se ingresa desde otro equipo, usar la dirección y el puerto permitidos por la red del laboratorio. Para acceso remoto se debe configurar transporte seguro HTTPS mediante una terminación TLS apropiada; no publicar el prototipo directamente a Internet sin endurecimiento.

Pruebas de salud:

```bash
curl -fsS http://127.0.0.1:8080/api/health
curl -I http://127.0.0.1:8080/
```

La inicialización puede fallar si la VM carece de espacio, memoria, conexión a Internet, privilegios o dependencias. Revisar logs antes de afirmar que está funcionando. `docker compose config --quiet` comprueba sintaxis y variables, **no** demuestra disponibilidad ni funcionalidad.

### Servicios adicionales

El archivo Compose define servicios bajo perfiles opcionales:

- `docker compose --profile ai up -d`: servicio Ollama. El modelo necesita estar disponible, y su descarga/ejecución tiene requisitos propios.
- `docker compose --profile heavy up -d`: OpenVAS/GVM, BloodHound, Neo4j, base adicional y Ollama. **No utilizar en una VM pequeña**. Requiere configuración, memoria, almacenamiento y revisión de licencias/versiones de dependencias.
- El laboratorio de demostración incluido utiliza **OWASP Juice Shop** detrás de un proxy interno de Docker. No deben exponerse sus puertos a redes externas.

El perfil del **Dockerfile** (`AUDITFABRIC_BUILD_PROFILE=core` o `full`) no es lo mismo que los perfiles Compose `ai` y `heavy`. El perfil `full` incorpora más materiales durante el build y puede exigir más tiempo, RAM y disco.

## 4. Problemas frecuentes

| Mensaje | Explicación | Qué revisar |
| --- | --- | --- |
| `Could not resolve host: github.com` | DNS no responde en la VM | `getent hosts github.com`, `/etc/resolv.conf`, ruta y DNS del proveedor |
| `cd: audit-fabric-tfg: No such file or directory` | La clonación previa falló | Corregir red/DNS y volver a clonar |
| `cp: cannot stat '.env.example'` | No estás dentro de la carpeta clonada | `pwd`, `ls -la`, resultado del `git clone` |
| `docker: command not found` | Docker Engine o CLI no están instalados | Instalación oficial para Ubuntu/Debian |
| `Cannot connect to the Docker daemon` | Docker no se ejecuta o faltan permisos | `docker info`, servicio Docker, virtualización |
| `port is already allocated` | Puerto ocupado por otro servicio | `APP_PORT` y mapeos del Compose |
| `no space left on device` | Disco insuficiente para imágenes/build/feed | `df -h`, uso del almacenamiento Docker |
| Error en instalación de tool | Dependencia externa u opción no disponible | Logs de compilación y diagnóstico individual |

## 5. Seguridad y uso responsable

Las pruebas activas deben limitarse a objetivos propios o expresamente autorizados; la ejecución debe respetar alcance y reglas de compromiso. Nunca subir `.env`, tokens, contraseñas, backups ni resultados reales de terceros. La aplicación requiere revisión adicional antes de usarse fuera de un laboratorio académico.

Documentación de operación: [Guía operativa](GUIA_OPERATIVA.md), [Proof Engine](GUIA_PROOF_ENGINE.md).

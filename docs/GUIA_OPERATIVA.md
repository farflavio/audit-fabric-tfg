# AuditFabric - Guia operativa

Esta guia describe un flujo recomendado para usar AuditFabric como plataforma defensiva de evaluacion, evidencia, riesgo, cumplimiento e informes.

## 1. Preparacion inicial

1. Entrar a `http://IP_SERVIDOR:8080`.
2. Iniciar sesion con el usuario administrador.
3. Cambiar la clave por defecto.
4. Ir a **Configuracion > Informes** y cargar:
   - nombre de empresa,
   - clasificacion por defecto,
   - logo por URL o desde el generador de politicas.
5. Ir a **Configuracion > APIs Externas** y cargar las claves que apliquen:
   - HIBP para brechas de emails/dominios,
   - AbuseIPDB para reputacion de IPs,
   - Shodan para inteligencia pasiva,
   - proveedor de IA si se necesita redaccion y analisis asistido.

## 2. Flujo profesional recomendado

1. **Setup Guiado**
   - Usar la seccion **Setup Guiado** para ordenar el trabajo.
   - Confirmar alcance, permisos, activos, evidencia, riesgo, responsables e informe.

2. **Proyecto**
   - Crear un proyecto por cliente, auditoria o engagement.
   - Completar cliente, alcance, descripcion y nivel de riesgo inicial.
   - Registrar activos conocidos antes de ejecutar herramientas.

3. **Reglas de trabajo**
   - Documentar alcance permitido, exclusiones, horarios, contactos y limites.
   - Evitar ejecutar herramientas activas fuera del alcance autorizado.

4. **Recoleccion de informacion**
   - Usar herramientas pasivas primero: Shodan, crt.sh, OSINT, DNS, certificados.
   - Luego usar validacion activa controlada: Exposure Discovery, Web Recon, Nmap, TLS, mail security.
   - Guardar resultados en proyecto cuando aporten activos, hallazgos o evidencia.

5. **Brechas e inteligencia**
   - Consultar dominios, emails, IPs, hashes, URLs o marcas cuando aplique.
   - Usar el bloque de evaluacion para explicar riesgo, limitaciones y proximas acciones.
   - No tratar inteligencia externa como prueba final sin validacion.

6. **Riesgo y responsables**
   - Registrar vulnerabilidades con impacto, probabilidad, criticidad del activo y exposicion.
   - Asignar responsable y fecha objetivo.
   - Usar el mapa de calor por proyecto para priorizar.

7. **Frameworks y politicas**
   - Elegir framework: CIS, ISO 27001, NIST CSF, OWASP, PCI DSS o MITRE.
   - En **Aplicar controles**, revisar objetivo, evidencia, roles y metricas.
   - En **Politicas**, elegir tipo de politica, controles aplicables, madurez y marca del documento.
   - Si aplica Argentina y datos personales, activar referencia a Ley 25.326.
   - Descargar en PDF, Word, HTML o Markdown.

8. **Informes**
   - Generar informe ejecutivo, tecnico, cumplimiento, auditoria o completo.
   - Revisar que portada, marca, clasificacion, evidencias y controles sean correctos.
   - Adjuntar plan de remediacion y fechas de retest.

9. **Retest y cierre**
   - Validar correcciones con pruebas no destructivas.
   - Actualizar estado de hallazgos.
   - Cerrar con evidencia de antes/despues y aceptaciones formales cuando corresponda.

## 3. Criterios de calidad de evidencia

Cada evidencia deberia responder:

- que se evaluo,
- cuando se evaluo,
- desde donde se evaluo,
- que herramienta o fuente se uso,
- que resultado se obtuvo,
- cual es la limitacion de esa evidencia,
- que accion se recomienda.

La evidencia ideal no es solo una captura: debe permitir reproducir o verificar el hallazgo sin exponer secretos innecesarios.

## 4. Uso de frameworks

### CIS Controls
Recomendado para roadmap tecnico priorizado. Util para reducir exposicion y ordenar hardening.

### ISO 27001
Recomendado para gobierno, SGSI, politicas, controles organizacionales y auditoria.

### NIST CSF
Recomendado para comunicar riesgo a direccion y mapear capacidades de gobierno, proteccion, deteccion, respuesta y recuperacion.

### OWASP
Recomendado para aplicaciones web y APIs.

### PCI DSS
Recomendado si hay datos de tarjetas o ambientes de pago.

### MITRE ATT&CK
Recomendado para explicar tacticas, tecnicas, detecciones y cadenas de ataque simuladas.

## 5. Politicas de seguridad

Para generar una politica presentable:

1. Seleccionar framework rector.
2. Seleccionar tipo de politica.
3. Definir organizacion, responsable, aprobador y frecuencia.
4. Seleccionar controles aplicables.
5. Elegir madurez: base, intermedia o avanzada.
6. Agregar referencia legal si aplica.
7. Revisar el documento generado.
8. Descargar PDF/Word.
9. Enviar a revision interna de Seguridad, Legal/Compliance y Direccion.

## Ejecuciones delegadas: seguimiento y recuperación

En **Automatización → Tareas programadas**, **Ejecutar ahora** acepta la solicitud y abre automáticamente la vista del plan. No se debe pulsar de nuevo mientras muestre **En ejecución**.

La pantalla de detalle se refresca periódicamente y distingue:

1. **Preparación**: solicitud registrada; carga del proyecto y validación de alcance y reglas de autorización (RoE).
2. **Herramientas**: muestra la herramienta en curso y el estado individual de las demás (pendiente, ejecutando, completada, bloqueada, fallida o no disponible). Un bloqueo por RoE **no se saltea**.
3. **Evidencias**: muestra si los resultados se incorporaron o requieren revisión manual.
4. **Informe**: generación del PDF y acceso a descarga desde el historial.
5. **Comunicación**: indica si se envió el correo o quedó sin enviar.

Cada paso deja un evento con hora en la bitácora. Las respuestas de consulta al historial contienen un resumen liviano; los registros técnicos siguen almacenados en el proyecto y en los resultados de ejecución. En el detalle se muestran las últimas quince ejecuciones.

**Estados finales:** Finalizada (todas las herramientas correctas); Finalizada con advertencias (alguna herramienta bloqueada, omitida o fallida); Fallida (ninguna herramienta pudo completarse o hubo un error del proceso). Una programación desactivada no implica que su última ejecución haya fallado.

**Reinicio o interrupción del servidor:** las ejecuciones que quedaron marcadas como activas se identifican como fallidas por interrupción en el siguiente arranque; no se reanudan ni se relanzan automáticamente. Antes de repetir una ejecución, verificar el motivo y que no haya otra activa. El sistema impide nuevas ejecuciones manuales duplicadas mientras el plan figura activo.

**Restricción operativa:** el botón de ejecución directa necesita el backend disponible para aceptar la orden; la ejecución posterior corre como tarea del proceso de aplicación. No sustituye todavía una cola persistente con workers independientes ni garantiza supervivencia ante un reinicio.

## Gestión unificada de evaluaciones manuales y asistidas por IA

**Principio operativo:** ambos caminos usan el mismo **proyecto**, sus reglas de alcance
y autorización (RoE), el normalizador de resultados y los registros de activos,
vulnerabilidades, evidencias, Proof Engine, planes de acción y retests. La IA
no constituye otro expediente ni certifica hallazgos automáticamente.

1. **Evaluación supervisada/manual:** el operador selecciona y ejecuta herramientas
   autorizadas, revisa resultados, valida evidencias, registra decisiones de
   mitigación y aprueba el cierre del hallazgo.
2. **Evaluación asistida por IA:** el motor automatizado sigue las mismas reglas de
   alcance y conserva los resultados en el proyecto. El operador puede elegir
   **Analizar resultados con IA** para generar observaciones y sugerencias
   vinculadas a una ejecución. Estas sugerencias son un borrador, no nuevas
   vulnerabilidades confirmadas.
3. **Convertir recomendaciones en trabajo:** desde la ejecución, **Crear borrador
   en Planes de acción** genera un plan con actividades, prioridades, evidencia
   requerida y criterios de retest. Los mismos responsables que gestionan
   planes manuales revisan, asignan, aprueban y cierran esas tareas.
4. **Revalidación:** el retest genera una ejecución nueva; no sobrescribe
   el historial, las evidencias ni las aprobaciones anteriores.

**Informes y Artifact:**

- **PDF consolidado + evidencias (+ IA si existe):** utiliza exactamente el
  generador del módulo **Informes**, leyendo los activos, hallazgos,
  pruebas y planes persistidos en el proyecto al momento de descargar.
  Las cifras principales son *consolidadas del proyecto* y pueden incluir
  auditorías anteriores. El **anexo de ejecución** identifica claramente las
  herramientas y el estado de la ejecución seleccionada, así como las
  recomendaciones IA como borrador.
- **Copia histórica:** conserva el archivo PDF original creado al finalizar
  aquella ejecución, sin cambiarlo retroactivamente. Las copias históricas
  antiguas pueden conservar el formato anterior.
- **Artifact del proyecto:** en **Evaluaciones de Seguridad → Ver detalle →
  Abrir Artifact del proyecto** o **Informes → Abrir Artifact** se muestra
  una lectura visual e interactiva del mismo expediente: KPIs, activos,
  hallazgos, pruebas y cronología. Un PDF es estático y no contiene
  animaciones; su función es la descarga formal y auditable.
- **Informe interactivo IA:** visualiza observaciones, recomendaciones,
  gráficos de ejecución y hoja de ruta. No reemplaza los registros oficiales
  del proyecto ni la aprobación humana.

**Interpretación responsable:** una herramienta ejecutada correctamente no
demuestra la ausencia de vulnerabilidades; un timeout tampoco es una
vulnerabilidad. Los hallazgos sin evidencia reproducible permanecen pendientes
de validación, y los borradores IA nunca se presentan como correcciones realizadas.

## 6. Operacion y mantenimiento

Comandos utiles:

```bash
docker compose ps
docker compose logs -f app
docker compose restart app
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"'  > backup.sql
```

Recomendaciones:

- Hacer backup periodico de PostgreSQL.
- Persistir uploads y resultados.
- Rotar claves por defecto.
- No exponer la app directamente a Internet sin proxy inverso, TLS y control de acceso.
- Revisar logs despues de actualizar herramientas.
- Mantener templates de Nuclei y feeds de herramientas actualizados.

## Shodan e InternetDB: comportamiento de las consultas

En **Centro de Evidencia Técnica → Reconnaissance → Shodan — Inteligencia Pasiva** se ofrecen los siguientes modos:

- **InternetDB gratis:** realiza una consulta pasiva por IPv4 pública a InternetDB sin API key. Devuelve los puertos, nombres de host, CPE, etiquetas y referencias de CVE que tenga indexados. Un HTTP 404 significa que no hay datos para la IP y no constituye un error del escáner.
- **Host por IP:** intenta primero la API de Shodan si hay una clave configurada. Si falta la clave o la API devuelve HTTP 401/403, consulta InternetDB automáticamente. El resultado indica la fuente utilizada.
- **Dominio DNS:** intenta la API de Shodan cuando hay clave. Sin clave o ante HTTP 401/403, resuelve el dominio usando DNS y consulta InternetDB para un máximo de cuatro IPv4 públicas. La respuesta identifica InternetDB como fuente. Este resultado no es un inventario histórico o completo del dominio: puede reflejar IPs de CDN/proxies y no incluye todas las IPs posibles.
- **Conteo avanzado:** sigue requiriendo los permisos correspondientes de Shodan API; InternetDB no proporciona un equivalente.

La indicación **Configurada** en Ajustes solo confirma que existe una clave guardada. La comprobación de conexión muestra si Shodan la reconoce, pero no garantiza derechos para todos los endpoints.

**Lectura de evidencias:** InternetDB y Shodan proporcionan inteligencia pasiva basada en información indexada, potencialmente antigua. Los puertos y las CVE mostradas son *señales que requieren validación*, no resultados de pruebas activas ni confirmación de explotación. Una ausencia de resultados tampoco demuestra ausencia de exposición. Para el TFG, preservar explícitamente la fuente y esta limitación al interpretar resultados.

## 7. Buenas practicas de alcance

- Trabajar siempre con autorizacion.
- Registrar limites, exclusiones y horarios.
- Separar inteligencia pasiva de validacion activa.
- Evitar pruebas destructivas salvo autorizacion expresa.
- No incluir credenciales o secretos completos en informes.
- Documentar falsos positivos, limitaciones y supuestos.

## 8. Ideas de evolucion

- Vista ejecutiva unica por proyecto con riesgo, cumplimiento, politicas, brechas y SLA.
- Generacion de plan de remediacion por sprint.
- Evidencia versionada con antes/despues.
- Matriz RACI por control y por hallazgo.
- Integracion con Jira/GitLab issues.
- Plantillas de politicas por industria.
- Paquete final descargable por proyecto: informe, evidencias, politicas, mapa de calor y plan de retest.

# Guía rápida — Proof Engine

El Proof Engine sirve para transformar una señal de scanner en una conclusión técnica reproducible. Incluye recetas automáticas no destructivas y también permite documentar pruebas manuales. Toda conclusión sigue necesitando revisión humana.

## Concepto fundamental

Una detección no es automáticamente una vulnerabilidad confirmada. AuditFabric utiliza cinco niveles:

| Nivel | Significado | Ejemplo |
|---|---|---|
| V0 | Candidato | Un scanner asocia una versión con un CVE. |
| V1 | Presencia confirmada | Se observó directamente el servicio o condición. |
| V2 | Vulnerabilidad reproducida | Una prueba segura confirmó el comportamiento vulnerable. |
| V3 | Explotabilidad demostrada | Se demostró una capacidad concreta autorizada. |
| V4 | Impacto demostrado | La capacidad se vinculó con un impacto de negocio autorizado. |

Sólo V2, V3 y V4 deben presentarse como vulnerabilidades técnicamente demostradas. V0 y V1 requieren lenguaje prudente y validación adicional.

### Integración automática con el MVP

Al usar **Guardar en proyecto**, AuditFabric crea el expediente inicial del Proof Engine cuando el hallazgo es nuevo:

- **Nmap → V1 / review / confianza alta:** el servicio y el puerto fueron observados directamente. Esto confirma presencia, no explotabilidad.
- **Nuclei → V0 / candidate / confianza media:** la coincidencia de template queda como candidato hasta reproducción/revisión.
- **OWASP ZAP → V0 / candidate / confianza media:** la alerta DAST queda como candidato hasta confirmar request/response y contexto.

La relación se conserva mediante `vulnerability_id`, `source_scan_id` y `audit_trace_links`. Guardar nuevamente el mismo hallazgo no debe crear expedientes duplicados para la misma fuente.

## Crear una validación

1. Entrar en **Operación → Proof Engine**.
2. Seleccionar un proyecto. El proyecto debe tener alcance y RoE definidos antes de realizar pruebas activas.
3. Pulsar **Nueva validación**.
4. Completar:
   - **Hallazgo relacionado:** opcional; permite validar una vulnerabilidad ya registrada.
   - **Título:** nombre corto de la prueba.
   - **Afirmación:** aquello que se pretende demostrar.
   - **Target autorizado:** host, URL, IP o recurso evaluado.
   - **Nivel inicial:** normalmente V0 para resultados de scanner o V1 si la condición ya fue observada.
   - **Confianza:** grado de confianza actual, separado de la severidad.
   - **Resultado esperado:** criterio de éxito antes de ejecutar la prueba.
   - **Limitaciones:** partes que la prueba no cubre o no puede demostrar.
5. Pulsar **Crear expediente de validación**.

## Documentar el procedimiento

Abrir la validación y añadir un paso por cada acción realizada. Un buen procedimiento contiene:

1. Una petición o medición de control.
2. La prueba segura.
3. El resultado esperado.
4. El resultado observado.
5. Una repetición cuando sea necesaria para descartar inestabilidad.
6. La condición que obligaría a detener la prueba.

El campo **Comando sanitizado** admite un comando reproducible o pseudocomando. Sustituir siempre contraseñas, cookies, tokens y datos personales por marcadores como `<TOKEN_PRUEBA>`.

## Ejecutar una receta segura

1. Abrir un expediente de validación.
2. En **Receta segura automática**, elegir una comprobación.
3. Leer su descripción y nivel máximo.
4. Pulsar **Ejecutar**.
5. Revisar el paso y artefacto creados automáticamente.
6. Confirmar o rechazar la conclusión mediante revisión humana.

Recetas disponibles:

| Receta | Acción | Nivel máximo automático |
|---|---|---|
| Baseline HTTP | Una petición GET, sin seguir redirecciones ni conservar el cuerpo. | V1 |
| Cabeceras HTTP | Comprueba HSTS, CSP, X-Content-Type-Options y Referrer-Policy. | V1 |
| Reflexión CORS | Envía un Origin canario y verifica reflexión con credenciales. | V2 |
| Certificado TLS | Realiza un handshake y registra protocolo, cifrado y certificado. | V1 |

“Nivel máximo” significa que la receta nunca puede promover por sí sola el expediente por encima de ese nivel. Una comprobación negativa conserva el nivel anterior y deja el expediente en revisión.

### Guardrails obligatorios

AuditFabric bloquea la ejecución si:

- No existe un RoE completo y firmado.
- El proyecto no tiene alcance definido.
- El target no coincide inequívocamente con ese alcance.
- El target o path está excluido.
- La fecha actual queda fuera del período autorizado.
- La hora actual queda fuera del horario autorizado.

Las recetas HTTP no siguen redirecciones. De esta forma, un target autorizado no puede derivar silenciosamente hacia otro host. Las cabeceras sensibles como `Set-Cookie` se sustituyen por `<REDACTED>` antes de guardar el artefacto, y nunca se conserva el cuerpo de la respuesta.

## Adjuntar evidencia textual

1. Indicar un nombre descriptivo.
2. Elegir el tipo: request, response, log, command u otro.
3. Pegar únicamente el fragmento mínimo necesario.
4. Eliminar secretos, credenciales, datos personales y contenido no necesario.
5. Marcar la confirmación de sanitización.
6. Guardar.

AuditFabric calcula un SHA-256 del contenido y lo muestra junto al artefacto. Si el contenido cambia, el hash también cambia.

> Esta versión guarda evidencia textual y JSON estructurado. Para archivos grandes, PCAP, vídeos o capturas completas se incorporará almacenamiento de objetos en una fase posterior.

## Revisar y cerrar

Estados disponibles:

- `candidate`: señal pendiente de trabajo.
- `in_progress`: validación en curso.
- `review`: lista para revisión técnica.
- `validated`: aceptada por un revisor humano.
- `rejected`: evidencia insuficiente, resultado falso positivo o prueba inválida.

Al seleccionar `validated` o `rejected`, AuditFabric registra el usuario revisor y la fecha. Antes de validar, comprobar:

- El target pertenece al alcance autorizado.
- La evidencia corresponde al target y fecha indicados.
- Existe una medición de control cuando aplica.
- El resultado puede reproducirse.
- El nivel V0–V4 coincide con lo realmente demostrado.
- El impacto redactado no excede la evidencia.
- No quedan secretos ni datos personales en los artefactos.

## Ejemplo breve

**Afirmación:** Un usuario estándar puede consultar configuración reservada para administradores.

**Resultado esperado seguro:** La API debe responder `403` al token de usuario estándar.

**Pasos:**

1. Autenticar una cuenta de prueba con rol `user`.
2. Confirmar que el token contiene únicamente ese rol.
3. Solicitar el endpoint administrativo autorizado para la prueba.
4. Registrar status code y fragmento sanitizado de la respuesta.
5. Repetir la petición para confirmar el comportamiento.

**Conclusión posible:** Si devuelve datos administrativos de forma consistente, puede elevarse a V2. Sólo debe elevarse a V3 o V4 si se demuestra una capacidad o impacto adicional permitido expresamente por el RoE.

## Límites de seguridad

- No ejecutar una prueba activa sin alcance y autorización.
- Aplicar siempre la prueba mínima suficiente.
- Detenerse si aparecen datos personales, inestabilidad, errores repetidos o efectos no previstos.
- No pegar credenciales reales en comandos o evidencias.
- No elevar el nivel basándose únicamente en CVE, banner o versión.
- La aprobación humana es obligatoria aunque una herramienta produzca una coincidencia positiva.

## API

La documentación interactiva está disponible en `/api/docs`, grupo **Proof Engine**. Los endpoints principales son:

- `GET /api/proof/`: listar validaciones.
- `GET /api/proof/recipes`: consultar recetas seguras disponibles.
- `POST /api/proof/`: crear una validación.
- `GET /api/proof/{id}`: consultar expediente completo.
- `PATCH /api/proof/{id}`: actualizar nivel, confianza o estado.
- `POST /api/proof/{id}/steps`: añadir un paso reproducible.
- `POST /api/proof/{id}/artifacts`: guardar evidencia y calcular SHA-256.
- `POST /api/proof/{id}/execute`: ejecutar una receta segura bajo los guardrails del RoE.
- `GET /api/proof/summary`: obtener métricas por nivel y estado.

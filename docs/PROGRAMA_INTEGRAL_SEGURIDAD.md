# Programa Integral de Seguridad — guía operativa

## Objetivo

El módulo **Programa de Seguridad** organiza el trabajo desde el diagnóstico inicial hasta la revisión continua. Mantiene una ruta, explica cada actividad y exige evidencia verificable para cerrarla. No reemplaza el criterio profesional, jurídico o de auditoría.

Toda la información se procesa y conserva localmente en AuditFabric.

## Recorrido recomendado

1. Crear o seleccionar un proyecto y abrir **Programa de Seguridad**.
2. Completar el asistente de organización, alcance, riesgo, framework y responsables.
3. Trabajar las cinco fases en orden, atendiendo primero actividades críticas y vencidas.
4. Abrir cada actividad para conocer propósito, implementación, evidencia, criterio de cierre, fuente normativa y módulo relacionado.
5. Registrar responsable, fecha, notas y evidencia.
6. Usar **Actualizar señales** para detectar trabajo existente en activos, controles, políticas, planes y análisis.
7. Revisar mensualmente el avance y actualizarlo ante cambios significativos.

## Estados y validación

- **Pendiente:** todavía no comenzó.
- **En curso:** existe trabajo activo.
- **Revisar evidencia:** AuditFabric detectó actividad relacionada; una persona debe validar su suficiencia.
- **En revisión:** la evidencia está siendo revisada.
- **Completada/Aceptada:** existe evidencia y se cumplió el criterio de cierre.
- **No aplica:** requiere justificación y riesgo residual.
- **Bloqueada:** no puede continuar; el motivo se registra en notas.

AuditFabric no completa automáticamente una actividad sólo porque encontró un objeto relacionado. Por ejemplo, un backup configurado no demuestra que una restauración haya funcionado.

## Evidencia mínima

Puede referenciar documentos controlados, reportes, configuraciones, tickets, hashes, actas, capturas sanitizadas o resultados de herramientas. Debe permitir comprobar qué se hizo, cuándo, sobre qué alcance y con qué resultado. No se deben copiar secretos, contraseñas, tokens ni datos personales innecesarios.

## Matriz y mapas de riesgos

La matriz corporativa registra escenarios con la estructura **causa → evento → consecuencia**. Utiliza escalas de probabilidad (P) e impacto (I) de 1 a 5:

- Riesgo inherente: exposición antes del tratamiento.
- Respuesta: mitigar, evitar, transferir o aceptar.
- Riesgo residual: exposición estimada después de los controles.

La pantalla presenta mapas de calor inherente y residual. No debe confundirse con el mapa técnico de vulnerabilidades: un riesgo corporativo puede reunir múltiples hallazgos, activos, procesos y controles.

Los informes PDF ejecutivos, técnicos, completos y de cumplimiento incorporan automáticamente la matriz, los riesgos priorizados y ambos mapas cuando existen registros para el proyecto.

Los campos obligatorios se identifican con `*`. Las sugerencias son borradores y deben adaptarse al alcance real antes de guardarse.

## Tipos documentales

- **Política:** decisión y obligación de la organización.
- **Estándar:** requisito medible que implementa la política.
- **Procedimiento:** pasos para realizar una actividad.
- **Playbook:** respuesta concreta ante un escenario.
- **Evidencia:** prueba de implementación o ejecución.
- **Registro:** resultado fechado de una actividad.

Los documentos públicos deben excluir arquitectura sensible, vulnerabilidades y afirmaciones sin respaldo. Privacidad y Términos del Servicio requieren revisión jurídica según la jurisdicción.

## Glosario breve

- **AUP:** Política de Uso Aceptable.
- **BCP:** Plan de Continuidad del Negocio.
- **CIA:** confidencialidad, integridad y disponibilidad.
- **CIS:** Center for Internet Security.
- **CSF:** Cybersecurity Framework.
- **DRP:** Plan de Recuperación ante Desastres.
- **IAM:** gestión de identidades y accesos.
- **KPI/KRI:** indicadores de desempeño y de riesgo.
- **MFA:** autenticación mediante dos o más factores.
- **NDA:** acuerdo de confidencialidad.
- **NIST:** National Institute of Standards and Technology.
- **PCI DSS:** estándar de seguridad para datos de tarjetas.
- **RACI:** responsable, aprobador, consultado e informado.
- **RPO:** pérdida máxima de datos tolerable medida en tiempo.
- **RTO:** tiempo máximo aceptable de recuperación.
- **SLA:** plazo o nivel de servicio acordado.
- **SoA:** Declaración de Aplicabilidad.
- **ToS:** Términos del Servicio.

En la interfaz, las abreviaturas muestran una explicación breve al pasar el cursor o utilizar el teclado.

## Operación y métricas

La consola **Operación y métricas** reúne:

- inventario enriquecido con propietario, criticidad, clasificación, ubicación, proceso, proveedor, dependencias y ciclo de vida;
- evaluación de proveedores con accesos, puntaje, contrato, evidencia, contacto de incidentes y plan de salida;
- capacitaciones, aceptación de políticas, onboarding/offboarding y simulacros técnicos;
- revisiones ejecutivas con participantes, decisiones, riesgos aceptados, recursos y próxima revisión;
- KPI de cobertura y KRI de exposición pendiente.

**KPI** indica desempeño o avance. **KRI** advierte una condición de riesgo que requiere atención.

La pantalla **Trazabilidad de riesgos** vincula cada escenario con activos, controles, acciones, vulnerabilidades, políticas y documentos. Cada edición de un riesgo guarda automáticamente una versión anterior completa.

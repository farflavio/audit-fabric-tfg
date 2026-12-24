# AuditFabric — flujo operativo local

AuditFabric es una plataforma local/on-premise. Los proyectos, usuarios, evidencias, informes y configuraciones permanecen en este servidor. Las consultas a proveedores externos son opcionales y sólo se realizan cuando el operador usa expresamente una integración configurada.

## Punto de entrada

La navegación se organiza por objetivo:

1. **Inicio:** comenzar, revisar el resumen o elegir proyecto.
2. **Programa de seguridad:** roadmap, riesgos, operación, políticas, planes e informes.
3. **Pentest y validación:** autorización, ejecuciones, herramientas, evidencia y hallazgos.
4. **Operación y respuesta:** alertas, indicadores, automatización y asistente local.
5. **Más herramientas:** consultas especializadas y mapa completo.

Si el usuario no conoce el módulo correcto, debe entrar siempre por **Comenzar / ruta guiada**.

Para gobierno y mejora continua, usar **Programa de Seguridad**. Crea un roadmap persistente y adaptable de cinco fases, enlazado con proyectos, activos, frameworks, políticas, SoA, vulnerabilidades, planes, herramientas y evidencias. Ver [PROGRAMA_INTEGRAL_SEGURIDAD.md](PROGRAMA_INTEGRAL_SEGURIDAD.md).

Usar **Setup Guiado** y seleccionar el modo de trabajo:

1. **Pentest / evaluación**: autorización, OSINT, exposición, validación, riesgo, informe y retest.
2. **Incidente / exposición**: triage, preservación, contención, recuperación y cierre.
3. **Plan de acción**: objetivo, aprobación, ejecución con evidencia, validación y entrega.
4. **Riesgo y cumplimiento**: framework, controles, brechas, roadmap e informe.

## Regla común

Todo trabajo profesional sigue el mismo ciclo:

`Objetivo → Proyecto → Alcance/RoE → Activos → Evaluación → Evidencia → Riesgo → Plan → Informe → Retest/cierre`

Las herramientas pasivas pueden utilizarse como recolección preliminar. Toda técnica activa exige en el servidor:

- proyecto accesible por el usuario;
- alcance definido;
- target inequívocamente dentro del alcance;
- RoE y controles requeridos según impacto;
- fecha y horario autorizados;
- ausencia de coincidencia con exclusiones.

No existe un bypass de interfaz para estas validaciones.

## Plan de acción

Un plan no se considera completo por tener tareas marcadas. Debe incluir:

- objetivo, prioridad, propietario y criterio de cierre;
- aprobación para ejecución;
- acciones con estado, responsable, vencimiento y dependencias;
- motivo para cada bloqueo;
- evidencia cuando la acción la requiere;
- validación o retest cuando corresponda;
- historial de eventos y entregable final.

Estados de acción: `pending`, `in_progress`, `blocked`, `evidence_pending`, `validation`, `done`, `accepted`, `not_applicable`.

Estados de plan: `draft`, `pending_approval`, `active`, `blocked`, `validation`, `completed`, `cancelled`.

## Política local

- Preferir Ollama y funciones deterministas para análisis local.
- No colocar secretos completos en evidencias, comandos o informes.
- Las APIs externas y el correo son opt-in; revisar el destino antes de activarlos.
- OpenVAS, BloodHound y Ollama siguen siendo servicios del mismo servidor mediante Docker Compose.
- PostgreSQL y uploads se conservan en volúmenes locales.

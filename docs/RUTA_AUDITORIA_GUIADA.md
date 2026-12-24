# AuditFabric — Ruta de auditoría guiada

**AuditFabric** conecta una evaluación ofensiva autorizada con la gestión de riesgo y el seguimiento de la remediación.

Su principio operativo es: **pensar como atacante, operar como auditor y reportar como responsable de seguridad**.

## Cadena de trazabilidad

Toda actividad relevante debe poder recorrerse de extremo a extremo:

`autorización → activo → herramienta → ejecución → evidencia → hallazgo → ruta de ataque → riesgo → control → remediación → retest → informe`

## Recorrido

1. **Preparar la auditoría:** objetivo, alcance, autorización y reglas de compromiso.
2. **Modelar la superficie:** activos, dominios, servicios, tecnologías y exposición.
3. **Plantear hipótesis:** escenarios verificables con activos, impacto y evidencia esperada.
4. **Ejecutar con autorización:** herramientas y parámetros dentro del alcance aprobado.
5. **Validar la evidencia:** reproducción, impacto, falsos positivos y cadena de custodia.
6. **Construir rutas de ataque:** relaciones entre debilidades y objetivos alcanzables.
7. **Alinear riesgo y controles:** impacto de negocio y framework aplicable.
8. **Remediar y verificar:** responsables, fechas, evidencia de cierre, retest y riesgo residual.
9. **Informar y dar seguimiento:** entregables ejecutivos, técnicos y de cumplimiento.

## Playbooks por perfil

Al crear una auditoría, AuditFabric genera un playbook persistente de seis fases según el perfil elegido:

- **Aplicación web:** OWASP WSTG, OWASP ASVS y PTES.
- **Perímetro externo:** PTES, NIST SP 800-115 y CIS Controls.
- **Active Directory:** PTES, MITRE ATT&CK y CIS Controls.
- **Evaluación híbrida:** PTES, OWASP WSTG y MITRE ATT&CK.

Cada fase explica por qué se realiza, qué actividades ejecutar, qué herramientas pueden ayudar, qué evidencia mínima conservar, cuándo se considera terminada y qué sección del informe alimenta. Las herramientas son sugerencias metodológicas: su ejecución sigue condicionada por el alcance y las reglas de compromiso.

## Criterio de progreso

La Ruta de auditoría no utiliza casillas manuales. Consulta el expediente del proyecto y considera una fase respaldada cuando existen datos persistidos suficientes. La pantalla destaca una sola siguiente acción sin bloquear el acceso a los módulos avanzados.

El porcentaje expresa cobertura verificable del expediente; no garantiza por sí mismo que la auditoría sea exhaustiva ni sustituye el criterio profesional del auditor.

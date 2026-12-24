"""Planes de acción, recomendaciones y expediente de respuesta a incidentes."""
import hashlib
from datetime import datetime, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
import io
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from database import get_db
from auth import get_current_user, get_project_for_user, is_admin, User

router = APIRouter()

TEMPLATES = [
 {"id":"custom-guide","title":"Guía personalizada — respuesta paso a paso","description":"Guía base editable para afrontar un incidente cuando no se desea aplicar un playbook específico.","reference_url":"https://csrc.nist.gov/projects/incident-response","actions":[("1. Declarar y registrar el incidente","Asignar un responsable, registrar fecha/hora, canal de comunicación, severidad inicial y criterio de activación.","prevention"),("2. Confirmar y delimitar","Validar señales, sistemas, identidades, datos y terceros involucrados sin alterar evidencias.","evidence"),("3. Contener de forma segura","Aislar activos o cuentas afectadas, aplicar bloqueos reversibles y documentar cada decisión.","containment"),("4. Preservar evidencias","Recolectar logs, capturas, hashes y línea de tiempo; registrar custodios y ubicación.","evidence"),("5. Erradicar la causa","Eliminar persistencia, corregir la vulnerabilidad, rotar secretos y validar controles.","eradication"),("6. Recuperar y monitorear","Restaurar servicios confiables, comprobar integridad y mantener monitoreo reforzado.","recovery"),("7. Comunicar y cumplir","Evaluar notificaciones legales, contractuales, regulatorias y comunicación ejecutiva.","compliance"),("8. Cerrar y mejorar","Obtener aprobación, documentar causa raíz, lecciones aprendidas y acciones preventivas.","prevention")]},
 {"id":"nist-800-61r3","title":"NIST SP 800-61 Rev. 3 — respuesta integrada","description":"Modelo actualizado para integrar respuesta y recuperación dentro de la gestión de riesgo basada en CSF 2.0.","reference_url":"https://csrc.nist.gov/projects/incident-response","actions":[("Definir autoridad y criterios de activación","Registrar quién declara el incidente, severidades, umbrales y comunicaciones obligatorias.","prevention"),("Detectar y analizar","Consolidar señales, validar el incidente, alcance, impacto y activos afectados.","evidence"),("Responder y contener","Coordinar decisiones, limitar efectos y mantener un registro cronológico.","containment"),("Erradicar y recuperar","Eliminar la causa, restaurar servicios confiables y monitorear la recuperación.","recovery"),("Mejorar el riesgo","Convertir lecciones aprendidas en controles, responsables y fechas verificables.","prevention")]},
 {"id":"nist-800-61","title":"NIST SP 800-61 — respuesta a incidentes","description":"Preparación, detección/análisis, contención/erradicación/recuperación y lecciones aprendidas.","reference_url":"https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final","actions":[("Preparar equipo y contactos de respuesta","Documentar responsables, escalamiento y ventana de comunicación.","prevention"),("Preservar evidencias","Registrar hora, origen, hash y custodios antes de modificar sistemas.","evidence"),("Contener el incidente","Aislar activos afectados y bloquear indicadores sin destruir evidencia.","containment"),("Erradicar la causa","Eliminar persistencia, corregir la vulnerabilidad y rotar credenciales.","eradication"),("Recuperar y monitorear","Restaurar desde fuentes confiables y verificar telemetría reforzada.","recovery"),("Lecciones aprendidas","Registrar causa raíz, controles faltantes y acciones preventivas.","prevention")]},
 {"id":"cisa-playbooks","title":"CISA — Incident Response Playbooks","description":"Playbooks operativos para respuesta y vulnerabilidades con pasos verificables.","reference_url":"https://www.cisa.gov/resources-tools/resources/incident-response-and-vulnerability-response-playbooks","actions":[("Confirmar alcance","Validar qué activos, identidades y datos están afectados.","evidence"),("Aplicar contención priorizada","Reducir exposición con cambios reversibles y aprobados.","containment"),("Notificar partes interesadas","Activar comunicación interna, legal y regulatoria según corresponda.","compliance"),("Validar recuperación","Ejecutar pruebas de funcionamiento y monitoreo posterior.","recovery")]},
 {"id":"nist-csf","title":"NIST Cybersecurity Framework 2.0","description":"Plan basado en Govern, Identify, Protect, Detect, Respond y Recover, con resultados verificables.","reference_url":"https://www.nist.gov/cyberframework","actions":[("GV — Activar gobierno y autoridad","Declarar el incidente, designar responsable, interesados, criterios de decisión, tolerancia al riesgo y obligaciones aplicables.","governance"),("ID — Determinar activos, impacto y riesgo","Inventariar sistemas, identidades, datos y terceros afectados; estimar impacto y priorizar según riesgo confirmado.","evidence"),("PR — Proteger y reducir exposición","Aplicar controles compensatorios, restringir accesos, proteger backups y rotar secretos con cambios autorizados y reversibles.","containment"),("DE — Detectar y ampliar visibilidad","Conservar y correlacionar telemetría, definir indicadores y monitorear alcance, recurrencia y nuevas señales.","evidence"),("RS — Gestionar la respuesta","Contener, analizar causa, coordinar comunicaciones y ejecutar las decisiones manteniendo una línea temporal.","containment"),("RC — Recuperar y validar servicios","Restaurar desde fuentes confiables, probar integridad y función, monitorear y obtener confirmación del propietario.","recovery"),("GV/ID — Incorporar mejoras","Actualizar riesgos, controles, procedimientos y métricas con responsables y fechas verificables.","prevention")]},
 {"id":"iso-27035","title":"ISO/IEC 27035 — gestión de incidentes","description":"Plan basado en preparación, evaluación, respuesta y aprendizaje del proceso ISO/IEC 27035.","reference_url":"https://www.iso.org/standard/78973.html","actions":[("Planificar y preparar la gestión del incidente","Activar política, equipo, contactos, clasificación, canales, herramientas de registro y autoridad para decidir.","governance"),("Detectar y reportar el evento","Registrar fuente, fecha, activo, síntomas e informante; preservar la información original y confirmar recepción.","evidence"),("Evaluar y decidir","Determinar si es incidente, clasificar severidad, impacto, alcance y necesidad de escalamiento o notificación.","evidence"),("Responder y contener","Seleccionar medidas proporcionales, documentar autorización, ejecutar contención y controlar consecuencias imprevistas.","containment"),("Erradicar y recuperar","Eliminar causa y persistencia, corregir controles, restaurar operación y verificar integridad y seguridad.","recovery"),("Aprender y mejorar","Realizar revisión posterior, medir desempeño, identificar causa raíz y convertir conclusiones en acciones preventivas.","prevention"),("Conservar evidencias","Mantener identificación, integridad, acceso y custodia de la evidencia conforme a requisitos internos y legales.","compliance")]},
]

class PlanCreate(BaseModel): project_id: str; project_name: Optional[str]=None; framework_id: Optional[str]=None; framework_title: Optional[str]=None; title: str; incident_type: str='security_incident'; plan_type: str='remediation'; objective: Optional[str]=None; priority: str='high'; owner: Optional[str]=None; due_date: Optional[str]=None
class PlanUpdate(BaseModel): title: Optional[str]=None; status: Optional[str]=None; approval_status: Optional[str]=None; objective: Optional[str]=None; priority: Optional[str]=None; owner: Optional[str]=None; due_date: Optional[str]=None
class ItemCreate(BaseModel): title: str; description: Optional[str]=None; category: str='prevention'; priority: str='medium'; owner: Optional[str]=None; due_date: Optional[str]=None; recommendation: Optional[str]=None; acceptance_criteria: Optional[str]=None; source_document: Optional[str]=None; evidence_required: bool=True; dependency_ids: List[str]=Field(default_factory=list)
class ItemUpdate(BaseModel): status: Optional[str]=None; owner: Optional[str]=None; due_date: Optional[str]=None; evidence_text: Optional[str]=None; completion_evidence: Optional[str]=None; blocked_reason: Optional[str]=None; validation_status: Optional[str]=None; dependency_ids: Optional[List[str]]=None
class DocumentCreate(BaseModel): name: str; document_type: str='incident_record'; description: Optional[str]=None; content: str=''; reference_url: Optional[str]=None
class AttachmentCreate(BaseModel): source_type: str; source_id: str; label: Optional[str]=None
class SectionCreate(BaseModel): title: str; purpose: Optional[str]=None; guidance: Optional[str]=None; position: int=0

def row(r): return dict(r._mapping)
PLAN_STATUSES={'draft','pending_approval','active','blocked','validation','completed','cancelled'}
ITEM_STATUSES={'pending','in_progress','blocked','evidence_pending','validation','done','accepted','not_applicable'}
VALIDATION_STATUSES={'not_required','pending','approved','rejected'}

async def add_event(db, plan_id, user_id, event_type, message, item_id=None, metadata=None):
    await db.execute(text('INSERT INTO action_plan_events (plan_id,action_item_id,event_type,message,metadata,created_by) VALUES (:plan,:item,:type,:message,CAST(:metadata AS JSONB),:user)'), {'plan':plan_id,'item':item_id,'type':event_type,'message':message,'metadata':__import__('json').dumps(metadata or {}, default=str),'user':user_id})

def plan_metrics(items):
    total=len(items); done=sum(1 for i in items if i.get('status') in {'done','accepted','not_applicable'}); blocked=sum(1 for i in items if i.get('status')=='blocked'); overdue=sum(1 for i in items if i.get('due_date') and str(i.get('due_date')) < datetime.now().date().isoformat() and i.get('status') not in {'done','accepted','not_applicable'})
    return {'total':total,'completed':done,'blocked':blocked,'overdue':overdue,'progress':round(done*100/total) if total else 0}

def _value(value, fallback='Pendiente de completar'):
    value=str(value or '').strip()
    return value if value else fallback

async def generate_master_document(db, plan_id: str, user_id) -> dict:
    """Redacta localmente el documento operativo completo y conserva la versión anterior."""
    plan=(await db.execute(text('''SELECT p.*, pr.name AS project_name, pr.client, pr.scope, pr.description AS project_description
        FROM action_plans p JOIN projects pr ON pr.id=p.project_id WHERE p.id=:id'''),{'id':plan_id})).mappings().first()
    if not plan: raise HTTPException(404,'Plan no encontrado')
    items=[dict(x) for x in (await db.execute(text('SELECT * FROM action_items WHERE plan_id=:id ORDER BY position,id'),{'id':plan_id})).mappings().all()]
    roe=(await db.execute(text('SELECT * FROM rules_of_engagement WHERE project_id=:id'),{'id':str(plan['project_id'])})).mappings().first()
    findings=(await db.execute(text("SELECT title,severity,status,remediation_owner,due_date FROM vulnerabilities WHERE project_id=:id ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END LIMIT 30"),{'id':str(plan['project_id'])})).mappings().all()
    metrics=plan_metrics(items)
    categories={}
    for item in items: categories.setdefault(item.get('category') or 'general',[]).append(item)
    action_blocks=[]
    for index,item in enumerate(items,1):
        dependencies=item.get('dependency_ids') or []
        dependency_names=[next((x.get('title') for x in items if str(x.get('id'))==str(dep)),str(dep)) for dep in dependencies]
        action_blocks.append(f"""### {index}. {_value(item.get('title'))}

- **Fase:** {_value(item.get('category'),'General')}
- **Prioridad:** {_value(item.get('priority'),'medium')}
- **Responsable:** {_value(item.get('owner'))}
- **Fecha objetivo:** {_value(item.get('due_date'))}
- **Estado:** {_value(item.get('status'),'pending')}
- **Dependencias:** {', '.join(dependency_names) if dependency_names else 'Sin dependencias declaradas'}
- **Fuente:** {_value(item.get('source_document'),'Definición interna')}
- **Evidencia obligatoria:** {'Sí' if item.get('evidence_required') else 'No'}

**Qué recomienda:** {_value(item.get('recommendation') or item.get('description'))}

**Cómo implementarlo:** {_value(item.get('description'),'Definir el procedimiento técnico y organizacional, ejecutarlo dentro del alcance autorizado y registrar el resultado paso a paso.')}

**Quién lo recomienda:** {_value(item.get('source_document'),'Definición interna del responsable del plan')}

**Criterio de aceptación:** {_value(item.get('acceptance_criteria'),'La acción debe demostrar el resultado esperado, adjuntar evidencia y ser validada por el responsable designado.')}

**Evidencia esperada:** {_value(item.get('completion_evidence') or item.get('evidence_text'),'Registro fechado de ejecución, resultado observado, responsable y referencia verificable.')}
""")
    finding_rows='\n'.join(f"| {_value(f['severity'],'info')} | {_value(f['title'])} | {_value(f['status'])} | {_value(f['remediation_owner'])} | {_value(f['due_date'])} |" for f in findings) or '| — | No hay hallazgos vinculados | — | — | — |'
    phase_rows='\n'.join(f"| {name} | {len(group)} | {sum(1 for x in group if x.get('status') in {'done','accepted','not_applicable'})} |" for name,group in categories.items()) or '| General | 0 | 0 |'
    reference=_value(plan.get('framework_title') or plan.get('framework_id'),'Políticas internas y normativa aplicable')
    issued=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    content=f"""# {_value(plan.get('title'),'Plan de acción')}

## Control del documento

| Campo | Valor |
|---|---|
| Proyecto | {_value(plan.get('project_name'))} |
| Cliente / área | {_value(plan.get('client'))} |
| Tipo de plan | {_value(plan.get('plan_type'),'remediation')} |
| Tipo de evento | {_value(plan.get('incident_type'),'security_incident')} |
| Clasificación | CONFIDENCIAL |
| Estado | {_value(plan.get('status'),'draft')} |
| Estado de aprobación | {_value(plan.get('approval_status'),'draft')} |
| Propietario | {_value(plan.get('owner'))} |
| Prioridad | {_value(plan.get('priority'),'high')} |
| Fecha objetivo | {_value(plan.get('due_date'))} |
| Generado | {issued} |

## 1. Resumen ejecutivo

Este documento establece el plan integral para **{_value(plan.get('objective'),'gestionar, remediar y verificar la situación identificada')}**. El plan se ejecutará dentro del proyecto **{_value(plan.get('project_name'))}**, con prioridad **{_value(plan.get('priority'),'high')}**, trazabilidad de decisiones, evidencia obligatoria cuando corresponda y validación antes del cierre.

El avance actual es **{metrics['progress']}%**: {metrics['completed']} de {metrics['total']} acciones están completadas, {metrics['blocked']} bloqueadas y {metrics['overdue']} vencidas. La finalización administrativa no implica cierre técnico hasta verificar los criterios de aceptación, los retests y la aprobación formal.

## 2. Antecedentes y situación

**Contexto del proyecto:** {_value(plan.get('project_description'))}

**Situación que origina el plan:** {_value(plan.get('objective'))}

**Impacto a controlar:** indisponibilidad, acceso no autorizado, pérdida de confidencialidad o integridad, incumplimiento, recurrencia del incidente y afectación a terceros. El responsable deberá ajustar esta sección con el impacto confirmado.

## 3. Objetivo y resultados esperados

### Objetivo general

{_value(plan.get('objective'))}

### Resultados esperados

1. Riesgo inmediato contenido mediante cambios autorizados y reversibles.
2. Causa técnica u organizacional identificada y corregida.
3. Servicios y controles restaurados o fortalecidos.
4. Evidencias preservadas, sanitizadas y vinculadas a cada acción.
5. Hallazgos críticos validados mediante retest o aceptación formal.
6. Responsables, fechas y decisiones documentados.
7. Informe final aprobado y lecciones aprendidas convertidas en controles.

## 4. Alcance, exclusiones y supuestos

**Alcance autorizado:** {_value(plan.get('scope'),'Debe definirse antes de ejecutar acciones técnicas.')}

**Ventana autorizada:** {_value(roe.get('testing_hours') if roe else None)}

**Exclusiones de IP/activos:** {_value(roe.get('excluded_ips') if roe else None,'No declaradas')}

**Exclusiones de rutas/procesos:** {_value(roe.get('excluded_paths') if roe else None,'No declaradas')}

**Contacto de emergencia:** {_value(roe.get('emergency_contact') if roe else None)}

Supuestos: existe autorización suficiente, los propietarios de activos participarán en las decisiones, los backups serán verificados antes de cambios irreversibles y ninguna acción ampliará el alcance sin aprobación registrada.

## 5. Gobierno, roles y autoridad

| Rol | Responsabilidad | Asignación |
|---|---|---|
| Patrocinador / aprobador | Autorizar prioridad, recursos, excepciones y cierre | Pendiente |
| Responsable del plan | Coordinar acciones, bloqueos, comunicaciones y entregables | {_value(plan.get('owner'))} |
| Responsable técnico | Ejecutar cambios y aportar evidencia | Según cada acción |
| Revisor / validador | Revisar evidencia y ejecutar retest independiente | Pendiente |
| Legal / Compliance | Evaluar obligaciones de notificación y conservación | Según aplicabilidad |
| Comunicaciones | Coordinar mensajes internos, clientes y terceros | Pendiente |

El responsable del plan puede detener una actividad ante impacto imprevisto. Las excepciones, aceptación de riesgo y cambios de alcance requieren aprobación registrada.

## 6. Criterios de prioridad y escalamiento

- **Crítica:** riesgo activo o impacto severo; contención inmediata y actualización ejecutiva frecuente.
- **Alta:** exposición significativa; responsable y fecha prioritaria.
- **Media:** riesgo controlable; incorporar al siguiente ciclo de remediación.
- **Baja:** mejora preventiva; calendarizar y verificar.
- Escalar ante pérdida de servicio, aparición de datos personales, evidencia de compromiso, terceros afectados, incumplimiento de SLA o imposibilidad de contener.

## 7. Fases del plan

| Fase | Acciones | Completadas |
|---|---:|---:|
{phase_rows}

La secuencia recomendada es: preparación y autorización; preservación; contención; análisis; erradicación; recuperación; validación; comunicación; prevención y cierre. Las dependencias declaradas prevalecen sobre el orden visual.

## 8. Procedimiento y matriz completa de acciones

{''.join(action_blocks) if action_blocks else 'No hay acciones cargadas. Agregar acciones o aplicar una plantilla y regenerar este documento.'}

## 9. Hallazgos y riesgos vinculados

| Severidad | Hallazgo | Estado | Responsable | Vencimiento |
|---|---|---|---|---|
{finding_rows}

## 10. Preservación y gestión de evidencia

Cada evidencia debe identificar fecha UTC, origen, herramienta o fuente, target, resultado, limitaciones, custodio y hash cuando aplique. Deben eliminarse secretos, tokens y datos personales no necesarios. Las acciones marcadas con evidencia obligatoria no pueden cerrarse sin una descripción verificable.

## 11. Comunicación y notificación

1. Mantener un canal operativo único y una línea temporal de decisiones.
2. Definir frecuencia de actualización según severidad.
3. Separar información técnica, ejecutiva y legal.
4. Confirmar destinatarios antes de enviar datos sensibles.
5. Evaluar notificaciones contractuales, regulatorias y a terceros.
6. Registrar quién aprobó cada comunicación y su contenido final.

## 12. Continuidad, recuperación y rollback

Antes de cada cambio debe existir respaldo verificable, responsable de rollback, condición de detención y tiempo máximo aceptable. La recuperación requiere pruebas funcionales, control de integridad, monitoreo reforzado y confirmación del propietario del servicio.

## 13. Métricas y seguimiento

- Avance por acciones completadas: {metrics['progress']}%.
- Acciones bloqueadas: {metrics['blocked']}.
- Acciones vencidas: {metrics['overdue']}.
- Tiempo desde detección hasta contención.
- Tiempo hasta remediación y validación.
- Porcentaje de acciones con evidencia aprobada.
- Hallazgos reabiertos después del retest.
- Riesgo residual aceptado y fecha de revisión.

## 14. Criterios de validación y cierre

El plan sólo puede cerrarse cuando todas las acciones estén completadas, aceptadas o justificadas como no aplicables; no existan dependencias abiertas; las acciones críticas tengan evidencia; los retests requeridos estén aprobados; el riesgo residual esté documentado; el propietario confirme la operación y el aprobador firme el cierre.

## 15. Lecciones aprendidas y prevención

Registrar causa raíz, controles que fallaron, señales disponibles, tiempos de respuesta, decisiones efectivas, problemas de coordinación y mejoras priorizadas. Cada lección debe transformarse en una acción con responsable, fecha y criterio de aceptación.

## 16. Referencias

- {reference}
- {_value(next((t.get('reference_url') for t in TEMPLATES if t.get('id')==plan.get('framework_id')),None),'NIST Cybersecurity Framework y políticas internas')}
- Reglas de engagement, evidencias, hallazgos e informes almacenados localmente en AuditFabric.

## 17. Aprobaciones

| Rol | Nombre | Firma / aprobación | Fecha |
|---|---|---|---|
| Responsable del plan | {_value(plan.get('owner'))} | Pendiente | Pendiente |
| Propietario del servicio | Pendiente | Pendiente | Pendiente |
| Seguridad / Riesgo | Pendiente | Pendiente | Pendiente |
| Aprobador ejecutivo | Pendiente | Pendiente | Pendiente |

---

Documento maestro generado localmente por AuditFabric. Debe revisarse y adaptarse antes de su aprobación definitiva.
"""
    digest=hashlib.sha256(content.encode()).hexdigest()
    existing=(await db.execute(text("SELECT * FROM action_documents WHERE plan_id=:id AND document_type='action_plan_master' ORDER BY created_at DESC LIMIT 1"),{'id':plan_id})).mappings().first()
    if existing:
        await db.execute(text('INSERT INTO action_document_versions (document_id,name,content,sha256,reference_url,created_by) VALUES (:id,:name,:content,:sha,:url,:user)'),{'id':str(existing['id']),'name':existing['name'],'content':existing['content'],'sha':existing['sha256'],'url':existing['reference_url'],'user':user_id})
        updated=(await db.execute(text("UPDATE action_documents SET name=:name,description=:description,content=:content,sha256=:sha WHERE id=:id RETURNING *"),{'id':str(existing['id']),'name':f"Documento maestro — {plan['title']}",'description':'Plan integral editable, generado localmente y versionado.','content':content,'sha':digest})).first()
        document=row(updated)
    else:
        created=(await db.execute(text("INSERT INTO action_documents (plan_id,name,document_type,description,content,sha256,created_by) VALUES (:plan,:name,'action_plan_master',:description,:content,:sha,:user) RETURNING *"),{'plan':plan_id,'name':f"Documento maestro — {plan['title']}",'description':'Plan integral editable, generado localmente y versionado.','content':content,'sha':digest,'user':user_id})).first()
        document=row(created)
    await add_event(db,plan_id,user_id,'master_document_generated','Documento maestro completo generado o actualizado',metadata={'document_id':str(document['id']),'sha256':digest})
    return document
async def plan_access(db, plan_id, user):
    r=await db.execute(text('SELECT * FROM action_plans WHERE id=:id'), {'id':plan_id}); p=r.first()
    if not p: raise HTTPException(404,'Plan no encontrado')
    await get_project_for_user(db, str(p.project_id), user); return p

@router.get('/templates')
async def templates(current_user: User=Depends(get_current_user)): return TEMPLATES

@router.post('/{plan_id}/seed', status_code=201)
async def seed_plan(plan_id: str, template_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    await plan_access(db, plan_id, current_user)
    template = next((x for x in TEMPLATES if x['id'] == template_id), None)
    if not template: raise HTTPException(404, 'Plantilla no encontrada')
    await db.execute(text('UPDATE action_plans SET framework_id=:framework_id,framework_title=:framework_title,updated_at=now() WHERE id=:id'),{'id':plan_id,'framework_id':template['id'],'framework_title':template['title']})
    for pos, (title, description, category) in enumerate(template.get('actions', []), 1):
        await db.execute(text("INSERT INTO action_items (plan_id,position,title,description,category,priority,source_document,source_url,source_section,recommendation,evidence_required,validation_status) VALUES (:plan_id,:position,:title,:description,:category,:priority,:source,:url,:section,:recommendation,TRUE,'pending')"), {'plan_id':plan_id,'position':pos,'title':title,'description':description,'category':category,'priority':'high' if category in ('containment','eradication') else 'medium','source':template['title'],'url':template['reference_url'],'section':'Proceso / fase aplicable','recommendation':description})
    await add_event(db,plan_id,current_user.id,'template_applied',f"Plantilla aplicada: {template['title']}")
    document=await generate_master_document(db,plan_id,current_user.id)
    await db.commit(); return {'message':'Plantilla aplicada y documento maestro generado','count':len(template.get('actions', [])),'document_id':str(document['id']),'sha256':document['sha256']}

@router.get('/')
async def list_plans(project_id: Optional[str]=Query(None), db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    q="""SELECT p.*, count(i.id) AS item_count,
        count(i.id) FILTER (WHERE i.status IN ('done','accepted','not_applicable')) AS completed_count,
        count(i.id) FILTER (WHERE i.status='blocked') AS blocked_count,
        count(i.id) FILTER (WHERE i.due_date < CURRENT_DATE AND i.status NOT IN ('done','accepted','not_applicable')) AS overdue_count
        FROM action_plans p LEFT JOIN action_items i ON i.plan_id=p.id"""
    params={}
    if project_id:
        await get_project_for_user(db,project_id,current_user); q+=' WHERE p.project_id=:project_id'; params['project_id']=project_id
    elif not is_admin(current_user):
        q+=' WHERE p.project_id IN (SELECT id FROM projects WHERE owner_id=:owner_id)'; params['owner_id']=str(current_user.id)
    q+=' GROUP BY p.id ORDER BY p.updated_at DESC'; r=await db.execute(text(q),params); return [row(x) for x in r.fetchall()]

@router.post('/', status_code=201)
async def create_plan(data: PlanCreate, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    if data.project_id == 'new':
        pr=await db.execute(text("INSERT INTO projects (name,description,client,scope,status,risk_level,owner_id) VALUES (:name,:description,'','Gestión documental y respuesta a incidentes','active','medium',:owner) RETURNING id"), {'name':data.project_name or 'Proyecto de plan de acción','description':'Proyecto creado automáticamente para gestionar un plan de acción','owner':current_user.id}); data.project_id=str(pr.scalar_one())
    await get_project_for_user(db,data.project_id,current_user)
    r=await db.execute(text('INSERT INTO action_plans (project_id,framework_id,framework_title,title,incident_type,plan_type,objective,priority,owner,due_date,created_by) VALUES (:project_id,:framework_id,:framework_title,:title,:incident_type,:plan_type,:objective,:priority,:owner,:due_date,:user) RETURNING *'), {**data.model_dump(exclude={'project_name'}),'user':current_user.id}); created=row(r.first()); await add_event(db,str(created['id']),current_user.id,'plan_created','Plan creado'); document=await generate_master_document(db,str(created['id']),current_user.id); await db.commit(); created['master_document_id']=str(document['id']); return created

@router.get('/{plan_id}')
async def get_plan(plan_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    p=await plan_access(db,plan_id,current_user); sr=await db.execute(text('SELECT * FROM action_sections WHERE plan_id=:id ORDER BY position,id'),{'id':plan_id}); ir=await db.execute(text('SELECT * FROM action_items WHERE plan_id=:id ORDER BY position,id'),{'id':plan_id}); dr=await db.execute(text('SELECT * FROM action_documents WHERE plan_id=:id ORDER BY created_at DESC'),{'id':plan_id}); er=await db.execute(text('SELECT * FROM action_plan_events WHERE plan_id=:id ORDER BY created_at DESC LIMIT 100'),{'id':plan_id}); out=row(p); out['sections']=[row(x) for x in sr.fetchall()]; out['items']=[row(x) for x in ir.fetchall()]; out['documents']=[row(x) for x in dr.fetchall()]; out['events']=[row(x) for x in er.fetchall()]; out['metrics']=plan_metrics(out['items']); return out

@router.post('/{plan_id}/sections', status_code=201)
async def add_section(plan_id: str, data: SectionCreate, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    await plan_access(db, plan_id, current_user); r=await db.execute(text('INSERT INTO action_sections (plan_id,position,title,purpose,guidance) VALUES (:plan_id,:position,:title,:purpose,:guidance) RETURNING *'), {**data.model_dump(),'plan_id':plan_id}); await db.commit(); return row(r.first())

@router.delete('/{plan_id}', status_code=204)
async def delete_plan(plan_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    await plan_access(db, plan_id, current_user); await db.execute(text('DELETE FROM action_plans WHERE id=:id'), {'id':plan_id}); await db.commit()

@router.patch('/{plan_id}')
async def update_plan(plan_id: str, data: PlanUpdate, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    await plan_access(db,plan_id,current_user); vals=data.model_dump(exclude_none=True)
    if not vals:return {'message':'Sin cambios'}
    if vals.get('status') and vals['status'] not in PLAN_STATUSES: raise HTTPException(400,'Estado de plan inválido')
    if vals.get('status')=='completed':
        pending=(await db.execute(text("SELECT count(*) FROM action_items WHERE plan_id=:id AND status NOT IN ('done','accepted','not_applicable')"),{'id':plan_id})).scalar()
        if pending: raise HTTPException(409,f'No se puede completar: quedan {pending} acciones abiertas')
    sets=', '.join(f'{k}=:{k}' for k in vals); vals['id']=plan_id; await db.execute(text(f'UPDATE action_plans SET {sets}, updated_at=now() WHERE id=:id'),vals); await db.commit(); return {'message':'Plan actualizado'}

@router.post('/{plan_id}/items', status_code=201)
async def add_item(plan_id: str,data: ItemCreate,db: AsyncSession=Depends(get_db),current_user: User=Depends(get_current_user)):
    await plan_access(db,plan_id,current_user); payload=data.model_dump(); payload['dependency_ids']=__import__('json').dumps(payload['dependency_ids']); r=await db.execute(text("INSERT INTO action_items (plan_id,title,description,category,priority,owner,due_date,recommendation,acceptance_criteria,source_document,evidence_required,dependency_ids,validation_status) VALUES (:plan_id,:title,:description,:category,:priority,:owner,:due_date,:recommendation,:acceptance_criteria,:source_document,:evidence_required,CAST(:dependency_ids AS JSONB),CASE WHEN :evidence_required THEN 'pending' ELSE 'not_required' END) RETURNING *"),{**payload,'plan_id':plan_id}); created=row(r.first()); await add_event(db,plan_id,current_user.id,'item_created',f"Acción creada: {created['title']}",str(created['id'])); await db.commit(); return created

@router.patch('/items/{item_id}')
async def update_item(item_id: str,data: ItemUpdate,db: AsyncSession=Depends(get_db),current_user: User=Depends(get_current_user)):
    r=await db.execute(text('SELECT plan_id FROM action_items WHERE id=:id'),{'id':item_id}); x=r.first()
    if not x: raise HTTPException(404,'Acción no encontrada')
    await plan_access(db,str(x.plan_id),current_user); current=(await db.execute(text('SELECT * FROM action_items WHERE id=:id'),{'id':item_id})).mappings().first(); vals=data.model_dump(exclude_none=True)
    if not vals: return {'message':'Sin cambios'}
    if vals.get('status') and vals['status'] not in ITEM_STATUSES: raise HTTPException(400,'Estado de acción inválido')
    if vals.get('validation_status') and vals['validation_status'] not in VALIDATION_STATUSES: raise HTTPException(400,'Estado de validación inválido')
    if vals.get('status')=='done' and current['evidence_required'] and not (vals.get('completion_evidence') or vals.get('evidence_text') or current.get('completion_evidence') or current.get('evidence_text')): raise HTTPException(409,'Esta acción requiere evidencia antes de completarse')
    if vals.get('status')=='done' and current.get('dependency_ids'):
        dependency_ids=current['dependency_ids'] if isinstance(current['dependency_ids'],list) else []
        if dependency_ids:
            open_dependencies=(await db.execute(text("SELECT title FROM action_items WHERE id::text = ANY(:ids) AND status NOT IN ('done','accepted','not_applicable')"),{'ids':dependency_ids})).scalars().all()
            if open_dependencies: raise HTTPException(409,'Dependencias pendientes: '+', '.join(open_dependencies))
    if 'dependency_ids' in vals: vals['dependency_ids']=__import__('json').dumps(vals['dependency_ids'])
    sets=', '.join(f"{k}=CAST(:{k} AS JSONB)" if k=='dependency_ids' else f'{k}=:{k}' for k in vals); vals['id']=item_id
    if data.status=='done': sets+=', completed_at=now(), completed_by=:actor'; vals['actor']=current_user.id
    if data.validation_status=='approved': sets+=', validated_at=now(), validated_by=:actor'; vals['actor']=current_user.id
    await db.execute(text(f'UPDATE action_items SET {sets}, updated_at=now() WHERE id=:id'),vals); await add_event(db,str(x.plan_id),current_user.id,'item_updated',f"Acción actualizada: {current['title']}",item_id,vals); await db.commit(); return {'message':'Acción actualizada'}

@router.post('/{plan_id}/approve')
async def approve_plan(plan_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    await plan_access(db,plan_id,current_user)
    await db.execute(text("UPDATE action_plans SET approval_status='approved',status=CASE WHEN status='draft' THEN 'active' ELSE status END,approved_by=:user,approved_at=now(),updated_at=now() WHERE id=:id"),{'id':plan_id,'user':current_user.id})
    await add_event(db,plan_id,current_user.id,'plan_approved','Plan aprobado para ejecución'); await db.commit(); return {'message':'Plan aprobado'}

@router.post('/{plan_id}/generate-document')
async def generate_document(plan_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    await plan_access(db,plan_id,current_user)
    document=await generate_master_document(db,plan_id,current_user.id)
    await db.commit()
    return {'message':'Documento maestro completo generado','document_id':str(document['id']),'sha256':document['sha256']}

@router.delete('/items/{item_id}', status_code=204)
async def delete_item(item_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    r=await db.execute(text('SELECT plan_id FROM action_items WHERE id=:id'), {'id':item_id}); x=r.first()
    if not x: raise HTTPException(404,'Acción no encontrada')
    await plan_access(db,str(x.plan_id),current_user); await db.execute(text('DELETE FROM action_items WHERE id=:id'), {'id':item_id}); await db.commit()

@router.post('/{plan_id}/documents', status_code=201)
async def add_document(plan_id: str,data: DocumentCreate,db: AsyncSession=Depends(get_db),current_user: User=Depends(get_current_user)):
    await plan_access(db,plan_id,current_user); digest=hashlib.sha256(data.content.encode()).hexdigest(); r=await db.execute(text('INSERT INTO action_documents (plan_id,name,document_type,description,content,reference_url,sha256,created_by) VALUES (:plan_id,:name,:document_type,:description,:content,:reference_url,:sha256,:user) RETURNING *'),{**data.model_dump(),'plan_id':plan_id,'sha256':digest,'user':current_user.id}); await db.commit(); return row(r.first())

@router.patch('/documents/{document_id}')
async def update_document(document_id: str, data: DocumentCreate, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    r=await db.execute(text('SELECT * FROM action_documents WHERE id=:id'), {'id':document_id}); old=r.first()
    if not old: raise HTTPException(404,'Documento no encontrado')
    await plan_access(db, str(old.plan_id), current_user)
    await db.execute(text('INSERT INTO action_document_versions (document_id,name,content,sha256,reference_url,created_by) VALUES (:id,:name,:content,:sha256,:url,:user)'), {'id':document_id,'name':old.name,'content':old.content,'sha256':old.sha256,'url':old.reference_url,'user':current_user.id})
    digest=hashlib.sha256(data.content.encode()).hexdigest()
    await db.execute(text('UPDATE action_documents SET name=:name,document_type=:document_type,description=:description,content=:content,reference_url=:reference_url,sha256=:sha256 WHERE id=:id'), {**data.model_dump(),'sha256':digest,'id':document_id}); await db.commit(); return {'message':'Documento actualizado','sha256':digest}

@router.get('/documents/{document_id}/versions')
async def document_versions(document_id: str, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    r=await db.execute(text('SELECT plan_id FROM action_documents WHERE id=:id'), {'id':document_id}); d=r.first()
    if not d: raise HTTPException(404,'Documento no encontrado')
    await plan_access(db,str(d.plan_id),current_user); r=await db.execute(text('SELECT * FROM action_document_versions WHERE document_id=:id ORDER BY created_at DESC'), {'id':document_id}); return [row(x) for x in r.fetchall()]

@router.post('/{plan_id}/attachments', status_code=201)
async def attach_result(plan_id: str, data: AttachmentCreate, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    await plan_access(db, plan_id, current_user)
    r=await db.execute(text('INSERT INTO action_attachments (plan_id,source_type,source_id,label,created_by) VALUES (:plan_id,:source_type,:source_id,:label,:user) RETURNING *'), {**data.model_dump(),'plan_id':plan_id,'user':current_user.id}); await db.commit(); return row(r.first())

@router.get('/{plan_id}/pdf')
async def export_plan_pdf(plan_id: str, prepared_for: str='Dirección y comité de respuesta', classification: str='CONFIDENCIAL', report_title: str='Informe de plan de acción', document_state: str='Definitivo', theme: str='azul', include_evidence: bool=True, db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    p=await plan_access(db,plan_id,current_user); ir=await db.execute(text('SELECT * FROM action_items WHERE plan_id=:id ORDER BY position,id'),{'id':plan_id}); items=[row(x) for x in ir.fetchall()]; dr=await db.execute(text('SELECT * FROM action_documents WHERE plan_id=:id ORDER BY created_at'),{'id':plan_id}); docs=[row(x) for x in dr.fetchall()]
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
    from reportlab.lib import colors
    from xml.sax.saxutils import escape
    out=io.BytesIO(); pdf=SimpleDocTemplate(out,pagesize=A4,rightMargin=16*mm,leftMargin=16*mm,topMargin=16*mm,bottomMargin=16*mm,title=report_title,author='AuditFabric'); styles=getSampleStyleSheet(); styles.add(ParagraphStyle(name='SmallGray',parent=styles['BodyText'],fontSize=8,textColor=colors.HexColor('#667085'),leading=10)); styles.add(ParagraphStyle(name='Cover',parent=styles['Title'],fontSize=25,leading=31,textColor=colors.HexColor('#163047'),spaceAfter=18)); story=[]
    safe=lambda v: escape(str(v or ''))
    palette={'azul':'#163047','verde':'#155E4A','gris':'#374151','violeta':'#4C1D95'}; accent=colors.HexColor(palette.get(theme,'#163047'))
    done=sum(1 for x in items if x.get('status')=='done'); open_items=len(items)-done
    story += [Spacer(1,28*mm),Paragraph(safe(report_title),styles['Cover']),Paragraph(safe(p.title),styles['Heading1']),Spacer(1,12),Paragraph('ENTREGABLE PROFESIONAL · GESTIÓN DE RESPUESTA Y REMEDIACIÓN',styles['Heading3']),Spacer(1,25),Table([['Preparado para',safe(prepared_for)],['Clasificación',safe(classification)],['Fecha de emisión',datetime.now().strftime('%d/%m/%Y')],['Documento',safe(document_state)],['Prioridad',safe(p.priority)]],colWidths=[42*mm,120*mm],style=[('BACKGROUND',(0,0),(0,-1),colors.HexColor('#E8F0F7')),('GRID',(0,0),(-1,-1),.4,colors.HexColor('#CBD5E1')),('FONTNAME',(0,0),(0,-1),'Helvetica-Bold'),('FONTSIZE',(0,0),(-1,-1),9),('VALIGN',(0,0),(-1,-1),'TOP')]),Spacer(1,35),Paragraph('Documento controlado. Revisar, aprobar y adaptar a las obligaciones contractuales y regulatorias aplicables.',styles['SmallGray']),PageBreak()]
    framework=safe(getattr(p,'framework_title',None) or getattr(p,'framework_id',None) or 'Metodología interna')
    story += [Paragraph('1. Resumen ejecutivo',styles['Heading1']),Paragraph(safe(p.objective or 'Este plan organiza la respuesta, remediación y verificación de cierre del incidente.'),styles['BodyText']),Spacer(1,6),Paragraph('<b>Marco seleccionado:</b> '+framework,styles['BodyText']),Spacer(1,8),Table([['Indicador','Valor'],['Acciones totales',str(len(items))],['Completadas',str(done)],['Pendientes',str(open_items)],['Documentos registrados',str(len(docs))]],colWidths=[70*mm,45*mm],style=[('BACKGROUND',(0,0),(-1,0),colors.HexColor('#163047')),('TEXTCOLOR',(0,0),(-1,0),colors.white),('GRID',(0,0),(-1,-1),.4,colors.grey),('FONTSIZE',(0,0),(-1,-1),9)]),Spacer(1,14),Paragraph('2. Contexto, objetivo y criterios de cierre',styles['Heading1']),Paragraph('Objetivo: '+safe(p.objective),styles['BodyText']),Paragraph('Criterio de cierre recomendado: todas las acciones críticas completadas, evidencias preservadas, servicios validados y aprobación formal del responsable.',styles['BodyText']),PageBreak(),Paragraph('3. Acciones recomendadas y forma de implementación',styles['Heading1']),Paragraph('Las siguientes fichas convierten el framework seleccionado en actividades operativas, asignables y verificables.',styles['BodyText']),Spacer(1,8)]
    for n,x in enumerate(items,1):
        meta=Table([[Paragraph('<b>Fase</b><br/>'+safe(x.get('category') or 'general'),styles['SmallGray']),Paragraph('<b>Prioridad</b><br/>'+safe(x.get('priority') or 'medium'),styles['SmallGray']),Paragraph('<b>Estado</b><br/>'+safe(x.get('status') or 'pending'),styles['SmallGray']),Paragraph('<b>Responsable</b><br/>'+safe(x.get('owner') or 'Sin asignar'),styles['SmallGray'])]],colWidths=[39*mm,39*mm,39*mm,39*mm],style=[('BACKGROUND',(0,0),(-1,-1),colors.HexColor('#F6F8FA')),('BOX',(0,0),(-1,-1),.4,colors.HexColor('#CBD5E1')),('INNERGRID',(0,0),(-1,-1),.25,colors.HexColor('#E2E8F0')),('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),5),('RIGHTPADDING',(0,0),(-1,-1),5)])
        card=[Paragraph(f'{n}. '+safe(x.get('title')),styles['Heading3']),meta,Spacer(1,5),Paragraph('<b>Qué se recomienda:</b> '+safe(x.get('recommendation') or x.get('description')),styles['BodyText']),Paragraph('<b>Cómo hacerlo:</b> '+safe(x.get('description') or 'Definir el procedimiento, ejecutarlo dentro del alcance autorizado y registrar evidencia verificable.'),styles['BodyText']),Paragraph('<b>Quién lo recomienda:</b> '+safe(x.get('source_document') or framework),styles['BodyText']),Paragraph('<b>Criterio de aceptación:</b> '+safe(x.get('acceptance_criteria') or 'Resultado verificado, evidencia registrada y aprobación del responsable.'),styles['BodyText']),Spacer(1,9)]
        story.append(KeepTogether(card))
    story += [Spacer(1,4),Paragraph('4. Fuentes normativas y respaldo',styles['Heading1']),Paragraph('Las recomendaciones se derivan del marco seleccionado y deben adaptarse al contexto, alcance, normativa y riesgo de la organización.',styles['BodyText'])]
    refs=sorted({x.get('source_document') for x in items if x.get('source_document')}); story += [Paragraph('• '+safe(x),styles['BodyText']) for x in refs] or [Paragraph('• Acciones personalizadas: sin fuente normativa declarada.',styles['BodyText'])]
    if include_evidence: story += [PageBreak(),Paragraph('5. Evidencias y documentos anexos',styles['Heading1'])]
    if include_evidence:
        for d in docs:
            if d.get('document_type')=='action_plan_master':
                story += [Paragraph(safe(d['name']),styles['Heading3']),Paragraph('Documento maestro integrado en este informe · SHA-256: '+safe(d.get('sha256')),styles['SmallGray']),Spacer(1,8)]
            else:
                content=safe(d.get('content')).replace('\n','<br/>')
                story += [Paragraph(safe(d['name']),styles['Heading3']),Paragraph('Tipo: '+safe(d.get('document_type'))+' · SHA-256: '+safe(d.get('sha256')),styles['SmallGray']),Paragraph(safe(d.get('description')),styles['BodyText']),Paragraph(content,styles['BodyText']),Paragraph(safe(d.get('reference_url')),styles['SmallGray']),Spacer(1,8)]
    story += [PageBreak(),Paragraph('6. Aprobación y seguimiento',styles['Heading1']),Paragraph('Responsable del plan: '+safe(getattr(p,'owner',None) or 'Pendiente de asignación'),styles['BodyText']),Spacer(1,20),Table([['Rol','Nombre / firma','Fecha'],['Responsable de seguridad','',''],['Dueño del servicio','',''],['Aprobador ejecutivo','','']],colWidths=[55*mm,70*mm,35*mm],rowHeights=[8*mm]*4,style=[('GRID',(0,0),(-1,-1),.4,colors.grey),('BACKGROUND',(0,0),(-1,0),colors.HexColor('#E8F0F7')),('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),('FONTSIZE',(0,0),(-1,-1),8)]),Spacer(1,18),Paragraph('Fin del informe · AuditFabric',styles['SmallGray'])]
    pdf.build(story); out.seek(0); return StreamingResponse(out,media_type='application/pdf',headers={'Content-Disposition':f'attachment; filename="plan_accion_{plan_id}.pdf"'})

@router.get('/{plan_id}/docx')
async def export_plan_docx(plan_id: str, prepared_for: str='Dirección y comité de respuesta', classification: str='CONFIDENCIAL', report_title: str='Informe de plan de acción', document_state: str='Definitivo', db: AsyncSession=Depends(get_db), current_user: User=Depends(get_current_user)):
    p=await plan_access(db,plan_id,current_user); ir=await db.execute(text('SELECT * FROM action_items WHERE plan_id=:id ORDER BY position,id'),{'id':plan_id}); items=[row(x) for x in ir.fetchall()]; dr=await db.execute(text('SELECT * FROM action_documents WHERE plan_id=:id ORDER BY created_at'),{'id':plan_id}); docs=[row(x) for x in dr.fetchall()]
    try:
        from docx import Document
        from docx.shared import Inches
    except ImportError: raise HTTPException(503,'Exportación DOCX no disponible en esta instalación')
    d=Document(); sec=d.sections[0]; sec.top_margin=Inches(.65); sec.bottom_margin=Inches(.65); sec.left_margin=Inches(.75); sec.right_margin=Inches(.75)
    d.add_heading(report_title,0); d.add_heading(str(p.title),1); d.add_paragraph(f'Preparado para: {prepared_for} · Clasificación: {classification} · Documento: {document_state}')
    framework=str(getattr(p,'framework_title',None) or getattr(p,'framework_id',None) or 'Metodología interna')
    d.add_heading('Resumen ejecutivo',1); d.add_paragraph(str(p.objective or 'Plan de respuesta, remediación y recuperación.')); d.add_paragraph('Framework seleccionado: '+framework); d.add_heading('Acciones recomendadas y forma de implementación',1)
    for n,x in enumerate(items,1):
        d.add_heading(f"{n}. {x.get('title') or 'Acción'}",2)
        meta=d.add_table(rows=4,cols=2); meta.style='Table Grid'
        for cells,(label,value) in zip(meta.rows,[('Fase',x.get('category') or 'general'),('Prioridad / estado',f"{x.get('priority') or 'medium'} / {x.get('status') or 'pending'}"),('Responsable',x.get('owner') or 'Sin asignar'),('Fecha objetivo',x.get('due_date') or 'Sin definir')]): cells.cells[0].text=str(label); cells.cells[1].text=str(value)
        d.add_paragraph('Qué se recomienda: '+str(x.get('recommendation') or x.get('description') or 'Pendiente de definir.'))
        d.add_paragraph('Cómo hacerlo: '+str(x.get('description') or 'Definir el procedimiento, ejecutarlo dentro del alcance autorizado y registrar evidencia verificable.'))
        d.add_paragraph('Quién lo recomienda: '+str(x.get('source_document') or framework))
        d.add_paragraph('Criterio de aceptación: '+str(x.get('acceptance_criteria') or 'Resultado verificado, evidencia registrada y aprobación del responsable.'))
    d.add_heading('Fuentes y evidencias',1)
    for x in docs:
        d.add_heading(str(x.get('name') or ''),2)
        if x.get('document_type')=='action_plan_master': d.add_paragraph(f"Documento maestro integrado en este informe. SHA-256: {x.get('sha256') or ''}")
        else: d.add_paragraph(f"SHA-256: {x.get('sha256') or ''}\n{x.get('content') or ''}\n{x.get('reference_url') or ''}")
    d.add_heading('Aprobación y seguimiento',1); d.add_paragraph('Responsable de seguridad: ____________________    Fecha: __________\nAprobador ejecutivo: __________________________    Fecha: __________')
    out=io.BytesIO(); d.save(out); out.seek(0); return StreamingResponse(out,media_type='application/vnd.openxmlformats-officedocument.wordprocessingml.document',headers={'Content-Disposition':f'attachment; filename="plan_accion_{plan_id}.docx"'})

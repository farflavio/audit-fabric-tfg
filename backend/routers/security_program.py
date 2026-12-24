"""Programa Integral de Seguridad: roadmap guiado, dinámico y basado en evidencia."""
import json
from datetime import date, timedelta
from typing import Optional, List

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from auth import User, get_current_user, get_project_for_user
from database import get_db

router = APIRouter()

FRAMEWORK_LABELS = {
    "cis": "CIS Controls v8", "nist_csf": "NIST CSF 2.0", "iso27001": "ISO/IEC 27001:2022",
    "pci_dss": "PCI DSS 4.0", "owasp": "OWASP Top 10", "mitre": "MITRE ATT&CK",
}

GLOSSARY = {
    "AUP": "Acceptable Use Policy: Política de Uso Aceptable de tecnología.",
    "BCP": "Business Continuity Plan: Plan de Continuidad del Negocio.",
    "CIA": "Confidentiality, Integrity and Availability: confidencialidad, integridad y disponibilidad.",
    "CIS": "Center for Internet Security: organización que publica controles de seguridad priorizados.",
    "CSF": "Cybersecurity Framework: marco de ciberseguridad del NIST.",
    "DPA": "Data Processing Agreement: acuerdo sobre tratamiento de datos personales.",
    "DRP": "Disaster Recovery Plan: Plan de Recuperación ante Desastres.",
    "IAM": "Identity and Access Management: gestión de identidades y accesos.",
    "ISO": "International Organization for Standardization: organización internacional de normalización.",
    "KPI": "Key Performance Indicator: indicador clave de desempeño.",
    "KRI": "Key Risk Indicator: indicador clave de riesgo.",
    "MFA": "Multi-Factor Authentication: autenticación mediante dos o más factores.",
    "NDA": "Non-Disclosure Agreement: acuerdo de confidencialidad.",
    "NIST": "National Institute of Standards and Technology: organismo que publica guías y marcos técnicos.",
    "PCI DSS": "Payment Card Industry Data Security Standard: estándar de seguridad para datos de tarjetas.",
    "RACI": "Responsible, Accountable, Consulted, Informed: matriz de responsabilidades.",
    "RPO": "Recovery Point Objective: pérdida máxima de datos tolerable medida en tiempo.",
    "RTO": "Recovery Time Objective: tiempo máximo aceptable para restaurar un servicio.",
    "SLA": "Service Level Agreement: nivel de servicio o plazo acordado.",
    "SoA": "Statement of Applicability: Declaración de Aplicabilidad de controles.",
    "ToS": "Terms of Service: Términos del Servicio.",
}

class ProgramCreate(BaseModel):
    project_id: str
    organization_name: str
    industry: Optional[str] = None
    organization_size: str = "small"
    business_model: str = "general"
    scope_type: str = "organization"
    scope_description: Optional[str] = None
    framework: str = "cis"
    target_maturity: str = "baseline"
    target_months: int = 6
    owner: str = "Responsable de Seguridad"
    sponsor: str = "Dirección"
    personal_data: bool = True
    payment_data: bool = False
    health_data: bool = False
    software_company: bool = False
    regulated: bool = False
    remote_work: bool = True
    cloud_use: bool = True
    critical_third_parties: bool = False
    public_service: bool = False
    requirements: Optional[str] = None

class TaskUpdate(BaseModel):
    status: Optional[str] = None
    owner: Optional[str] = None
    # asyncpg requires a real date object for PostgreSQL DATE columns.
    due_date: Optional[date] = None
    evidence_text: Optional[str] = None
    notes: Optional[str] = None
    exception_reason: Optional[str] = None
    residual_risk: Optional[str] = None
    approved_by_name: Optional[str] = None

class RiskInput(BaseModel):
    title: str; category: str="operational"; scenario: str; affected_assets: Optional[str]=None; existing_controls: Optional[str]=None
    inherent_likelihood: int=3; inherent_impact: int=3; treatment: str="mitigate"; treatment_plan: Optional[str]=None
    residual_likelihood: int=2; residual_impact: int=2; owner: Optional[str]=None; due_date: Optional[date]=None
    review_date: Optional[date]=None; status: str="identified"; evidence: Optional[str]=None; acceptance_reason: Optional[str]=None
    accepted_by_name: Optional[str]=None; framework_refs: Optional[str]=None

    @field_validator("due_date", "review_date", mode="before")
    @classmethod
    def empty_date_as_none(cls, value):
        return None if value == "" else value

def risk_level(score): return "critical" if score>=20 else "high" if score>=12 else "medium" if score>=6 else "low"
def risk_dict(r):
    x=dict(r); x["inherent_score"]=x["inherent_likelihood"]*x["inherent_impact"]; x["residual_score"]=x["residual_likelihood"]*x["residual_impact"]
    x["inherent_level"]=risk_level(x["inherent_score"]); x["residual_level"]=risk_level(x["residual_score"]); return x

def task(key, phase, position, title, purpose, how, evidence, criterion, route, source, controls, owner="Seguridad / TI", offset=30, priority="medium", audience="internal", abbreviations=None):
    return {"task_key":key,"phase":phase,"position":position,"title":title,"purpose":purpose,"guidance":how,
        "evidence_required":evidence,"acceptance_criteria":criterion,"route":route,"source":source,"control_refs":controls,
        "default_owner":owner,"offset":offset,"priority":priority,"audience":audience,"abbreviations":abbreviations or []}

def build_tasks(p: ProgramCreate):
    fw = FRAMEWORK_LABELS.get(p.framework, p.framework)
    tasks = [
      task("scope",1,10,"Definir alcance y objetivos","Acordar qué organización, servicios, datos, ubicaciones y exclusiones protege el programa.","Documentar límites organizacionales, técnicos, físicos y de terceros; identificar sponsor y responsables.","Alcance aprobado, exclusiones justificadas y responsables.","Alcance, dueño y aprobación registrados.","/projects",fw,"GV / Inventario",p.owner,7,"high"),
      task("asset_inventory",1,20,"Inventariar y clasificar activos críticos","No se puede proteger ni priorizar lo que no está identificado.","Registrar sistemas, datos, SaaS, equipos, procesos y proveedores; asignar propietario y criticidad.","Inventario con propietario, criticidad, ubicación y datos tratados.","Todos los activos críticos tienen dueño y clasificación.","/projects","CIS Controls 1 y 2 · NIST CSF ID.AM","CIS-01, CIS-02 / ID.AM",p.owner,20,"high",abbreviations=["CIS","CSF"]),
      task("risk_register",1,30,"Crear matriz simplificada de riesgos","Relacionar amenazas, activos, impacto y medidas de tratamiento.","Registrar al menos los diez escenarios principales, probabilidad, impacto, controles, responsable y riesgo residual.","Matriz de riesgos revisada y fecha de próxima revisión.","Riesgos prioritarios tienen tratamiento o aceptación formal.","/frameworks","ISO 27001 cláusula 6 · NIST CSF GV.RM","GV.RM",p.owner,25,"high",abbreviations=["ISO","CSF"]),
      task("gap_analysis",1,40,"Ejecutar Gap Analysis","Comparar la situación actual con los requisitos del marco elegido.","Inicializar controles, evaluar estado, responsable, evidencia y brecha; evitar marcar implementado sin prueba.","SoA o evaluación de controles completa.","Cada control aplicable tiene estado, dueño y evidencia o plan.","/frameworks",fw,"SoA / controles",p.owner,30,"high",abbreviations=["SoA"]),
      task("general_policy",2,10,"Aprobar Política General de Seguridad","Formalizar el compromiso, principios, roles y controles mínimos.","Generarla desde el perfil de la empresa, revisar, versionar y someter a aprobación de Dirección.","Documento aprobado, versión, hash y próxima revisión.","Política aprobada y comunicada.","/frameworks",fw,"Política general",p.owner,45,"high"),
      task("employee_policies",2,20,"Emitir políticas para empleados","Traducir el gobierno en reglas claras de trabajo diario.","Preparar Uso Aceptable, Contraseñas/MFA, trabajo remoto, dispositivos, reporte y onboarding/offboarding.","Documentos aprobados y registro de comunicación/aceptación.","Personal alcanzado recibió y aceptó los documentos.","/frameworks","CIS Controls 5, 6 y 14","CIS-05, CIS-06, CIS-14","RR. HH. / Seguridad",55,"medium",abbreviations=["AUP","MFA"]),
      task("incident_plan",2,30,"Definir plan y playbooks de incidentes","Asegurar una respuesta coordinada, verificable y rápida.","Definir roles, severidades, contacto, preservación, contención, comunicación, recuperación y lecciones; crear playbooks por escenario.","Plan aprobado, contactos, playbooks y registro de simulacro.","Plan documentado y al menos un ejercicio realizado.","/action-plans","NIST SP 800-61 · ISO/IEC 27035","RS / Gestión de incidentes",p.owner,60,"high",abbreviations=["NIST","ISO"]),
      task("least_privilege",3,10,"Aplicar mínimo privilegio y ciclo de accesos","Reducir abuso, errores y permanencia de permisos innecesarios.","Definir altas, cambios, bajas, cuentas privilegiadas, revisiones periódicas y separación de funciones.","Matriz de accesos, muestra de altas/bajas y recertificación.","Sin cuentas huérfanas; accesos críticos revisados.","/action-plans","CIS Controls 5 y 6 · NIST PR.AA","IAM / PR.AA","TI / Dueños de sistemas",75,"high",abbreviations=["IAM","CIS","NIST"]),
      task("mfa",3,20,"Exigir MFA según riesgo","Reducir compromisos por robo o reutilización de credenciales.","Priorizar administradores, correo, VPN, cloud, repositorios y aplicaciones críticas; documentar excepciones temporales.","Reporte de cobertura, cuentas excluidas y medida compensatoria.","Cobertura objetivo alcanzada y excepciones aprobadas.","/action-plans","CIS Control 6 · NIST PR.AA","MFA / PR.AA","TI",85,"critical",abbreviations=["MFA","CIS","NIST"]),
      task("backup",3,30,"Implementar backups resilientes y probar restauración","Asegurar recuperación frente a ransomware, error o desastre.","Definir RPO/RTO, regla de copias, cifrado, aislamiento/inmutabilidad, monitoreo y restauración periódica.","Configuración, reporte de ejecución y acta de restauración.","Restauración completa dentro de RPO y RTO aprobados.","/action-plans","CIS Control 11 · NIST PR.DS y RC.RP","Backup / BCP / DRP","Infraestructura",95,"critical",abbreviations=["RPO","RTO","BCP","DRP"]),
      task("patching",3,40,"Gestionar vulnerabilidades, configuración y parches","Reducir exposición conocida según riesgo y criticidad.","Inventariar versiones, definir SLA, automatizar donde sea seguro, escanear, remediar y retestear excepciones.","Reportes de escaneo, parches, excepciones y retest.","Sin críticos vencidos o con aceptación vigente.","/vulnerabilities","CIS Controls 4 y 7 · NIST ID.RA","CIS-04, CIS-07 / ID.RA","TI / Desarrollo",105,"high",abbreviations=["SLA","CIS","NIST"]),
      task("awareness",4,10,"Capacitar y medir cultura de seguridad","Reducir errores humanos y mejorar el reporte temprano.","Formar al ingreso y anualmente; cubrir phishing, datos, credenciales e incidentes; medir sin castigar el reporte honesto.","Contenido, asistencia, evaluación y acciones de refuerzo.","Cobertura y resultado mínimo definidos por la organización.","/action-plans","CIS Control 14 · NIST PR.AT","Concientización","RR. HH. / Seguridad",125,"medium",abbreviations=["CIS","NIST"]),
      task("public_documents",4,20,"Preparar documentación pública y de clientes","Dar transparencia sin revelar información sensible ni afirmar controles no demostrados.","Generar privacidad, ToS, declaración de seguridad y canal de reporte; separar el paquete NDA y validar legalmente.","Versiones aprobadas, revisión legal y matriz de afirmaciones/evidencias.","Toda afirmación pública posee evidencia vigente.","/frameworks","Privacidad aplicable · prácticas de transparencia","Privacidad / confianza","Legal / Dirección",135,"high","public",["ToS","NDA"]),
      task("exercises",4,30,"Ejecutar simulacros técnicos","Comprobar que personas, procesos y tecnología funcionan bajo presión.","Alternar tabletop de incidentes, restauración, phishing autorizado y continuidad; registrar tiempos y lecciones.","Acta, participantes, resultados, evidencia y acciones correctivas.","Hallazgos del ejercicio tienen responsable y fecha.","/action-plans","NIST CSF RS y RC · ISO 27035","RS / RC",p.owner,150,"high",abbreviations=["NIST","CSF","ISO"]),
      task("executive_metrics",5,10,"Revisión ejecutiva mensual","Mantener decisiones, recursos y riesgos visibles para Dirección.","Revisar KPI/KRI: brechas, controles, vulnerabilidades, incidentes, restauraciones, formación, excepciones y vencimientos.","Minuta, tablero, decisiones y responsables.","Revisión realizada y decisiones trazables.","/dashboard",fw,"Gobierno y mejora",p.sponsor,165,"medium",abbreviations=["KPI","KRI"]),
      task("change_review",5,20,"Reevaluar ante cambios y periódicamente","Evitar que el programa quede obsoleto frente a nuevas tecnologías, proveedores o amenazas.","Definir disparadores: servicios nuevos, M&A, cloud, incidentes, regulación, arquitectura o datos; revisar al menos anualmente.","Registro de cambio, evaluación de impacto y versión actualizada.","Cambios significativos evaluados antes o inmediatamente después de producción.","/frameworks",fw,"Gestión del cambio y riesgo",p.owner,180,"medium"),
    ]
    if p.software_company or p.business_model in {"software","digital"}:
        tasks.insert(11, task("secure_sdlc",3,45,"Implantar desarrollo seguro","Prevenir defectos y secretos antes de producción.","Definir revisión, SAST, dependencias, secretos, ramas, CI/CD, pruebas y aprobación de cambios.","Resultados de Semgrep, Gitleaks, Trivy, revisión y correcciones.","Cambios críticos pasan controles y no tienen hallazgos críticos abiertos.","/tools","OWASP SAMM · NIST SSDF · CIS Control 16","SDLC / SAST / CI/CD","Desarrollo",115,"high",abbreviations=["SDLC","SAST","CI/CD","NIST","CIS"]));
    if p.critical_third_parties:
        tasks.insert(12, task("suppliers",3,50,"Gestionar proveedores críticos","Controlar riesgos introducidos por servicios y cadenas de suministro.","Clasificar terceros, evaluar controles, contratos, accesos, incidentes, continuidad y salida.","Inventario, evaluación, cláusulas y revisión vigente.","Todo tercero crítico tiene dueño y evaluación vigente.","/action-plans","CIS Control 15 · NIST GV.SC","Terceros / cadena de suministro","Compras / Legal",120,"high",abbreviations=["CIS","NIST"]));
    if p.payment_data:
        tasks.append(task("payment_scope",1,45,"Delimitar entorno de datos de pago","Reducir y controlar el alcance PCI DSS.","Diagramar flujo, segmentación, proveedores y almacenamiento; confirmar qué datos nunca se retienen.","Diagrama, inventario, segmentación y responsabilidades.","Alcance de datos de cuenta aprobado.","/frameworks","PCI DSS 4.0","PCI DSS","Pagos / Seguridad",35,"critical",abbreviations=["PCI DSS"]));
    return sorted(tasks, key=lambda x:(x["phase"],x["position"]))

async def snapshot(db, project_id):
    sql = """SELECT
      (SELECT count(*) FROM assets WHERE project_id=:id) assets,
      (SELECT count(*) FROM enterprise_risks WHERE project_id=:id) assessments,
      (SELECT count(*) FROM soa_controls WHERE project_id=:id) controls,
      (SELECT count(*) FROM soa_controls WHERE project_id=:id AND applicable AND implementation_status='implemented') controls_done,
      (SELECT count(*) FROM governance_policies WHERE project_id=:id) policies,
      (SELECT count(*) FROM governance_policies WHERE project_id=:id AND status='approved') policies_approved,
      (SELECT count(*) FROM action_plans WHERE project_id=:id) plans,
      (SELECT count(*) FROM vulnerabilities WHERE project_id=:id AND status NOT IN ('resolved','closed')) open_vulns,
      (SELECT count(*) FROM evidences WHERE project_id=:id) evidences,
      (SELECT count(*) FROM scans WHERE project_id=:id) scans"""
    return dict((await db.execute(text(sql),{"id":project_id})).mappings().one())

AUTO_SIGNALS = {"asset_inventory":("assets",1),"risk_register":("assessments",1),"gap_analysis":("controls",1),"general_policy":("policies",1),"incident_plan":("plans",1),"patching":("scans",1)}

async def program_response(db, program):
    pid=str(program["project_id"]); signals=await snapshot(db,pid)
    rows=(await db.execute(text("SELECT * FROM security_program_tasks WHERE program_id=:id ORDER BY phase,position"),{"id":str(program["id"])})).mappings().all()
    tasks=[]
    for r in rows:
        x=dict(r); signal=AUTO_SIGNALS.get(x["task_key"]); x["automatic_signal"] = {"metric":signal[0],"value":signals[signal[0]],"detected":signals[signal[0]]>=signal[1]} if signal else None
        tasks.append(x)
    phases=[]
    for n,label in [(1,"Diagnóstico y alcance"),(2,"Políticas esenciales"),(3,"Controles técnicos"),(4,"Despliegue y cultura"),(5,"Mantenimiento y revisión")]:
        group=[x for x in tasks if x["phase"]==n]; done=sum(x["status"] in {"completed","accepted","not_applicable"} for x in group)
        phases.append({"number":n,"label":label,"total":len(group),"completed":done,"progress":round(done*100/len(group)) if group else 0})
    completed=sum(x["status"] in {"completed","accepted","not_applicable"} for x in tasks)
    result=dict(program); result.update({"tasks":tasks,"phases":phases,"progress":round(completed*100/len(tasks)) if tasks else 0,"signals":signals,"glossary":GLOSSARY,"framework_label":FRAMEWORK_LABELS.get(program["framework"],program["framework"])})
    return result

@router.post("/", status_code=201)
async def create_program(data:ProgramCreate,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,data.project_id,current_user)
    old=(await db.execute(text("SELECT id FROM security_programs WHERE project_id=:id"),{"id":data.project_id})).scalar()
    if old: raise HTTPException(409,"El proyecto ya tiene un Programa Integral; abrilo para continuar")
    profile=data.model_dump(exclude={"project_id","framework","target_maturity","target_months","owner","sponsor","scope_description"})
    due=date.today()+timedelta(days=max(30,min(data.target_months,24)*30))
    p=(await db.execute(text("""INSERT INTO security_programs(project_id,organization_name,scope_description,framework,target_maturity,target_date,owner,sponsor,profile,created_by)
      VALUES(:project,:org,:scope,:framework,:maturity,:target,:owner,:sponsor,CAST(:profile AS JSONB),:user) RETURNING *"""),{"project":data.project_id,"org":data.organization_name,"scope":data.scope_description,"framework":data.framework,"maturity":data.target_maturity,"target":due,"owner":data.owner,"sponsor":data.sponsor,"profile":json.dumps(profile),"user":current_user.id})).mappings().one()
    for t in build_tasks(data):
        await db.execute(text("""INSERT INTO security_program_tasks(program_id,task_key,phase,position,title,purpose,guidance,priority,owner,due_date,evidence_required,acceptance_criteria,source,control_refs,route,audience,abbreviations)
          VALUES(:program,:task_key,:phase,:position,:title,:purpose,:guidance,:priority,:owner,:due,:evidence,:criterion,:source,:controls,:route,:audience,CAST(:abbr AS JSONB))"""),{"program":str(p["id"]),**t,"owner":t["default_owner"],"due":date.today()+timedelta(days=t["offset"]),"evidence":t["evidence_required"],"criterion":t["acceptance_criteria"],"controls":t["control_refs"],"abbr":json.dumps(t["abbreviations"])})
    await db.commit(); return await program_response(db,p)

@router.get("/project/{project_id}")
async def get_program(project_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user); p=(await db.execute(text("SELECT * FROM security_programs WHERE project_id=:id"),{"id":project_id})).mappings().first()
    return await program_response(db,p) if p else None

@router.patch("/tasks/{task_id}")
async def update_task(task_id:str,data:TaskUpdate,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    row=(await db.execute(text("SELECT t.*,p.project_id FROM security_program_tasks t JOIN security_programs p ON p.id=t.program_id WHERE t.id=:id"),{"id":task_id})).mappings().first()
    if not row: raise HTTPException(404,"Actividad no encontrada")
    await get_project_for_user(db,str(row["project_id"]),current_user); vals=data.model_dump(exclude_none=True)
    if vals.get("status") not in {None,"pending","in_progress","evidence_pending","review","completed","accepted","not_applicable","blocked"}: raise HTTPException(400,"Estado inválido")
    terminal=vals.get("status") in {"completed","accepted"}; evidence=(vals.get("evidence_text") or row["evidence_text"] or "").strip()
    if terminal and not evidence: raise HTTPException(409,"Para completar la actividad debés registrar evidencia verificable")
    if vals.get("status")=="accepted" and not (vals.get("approved_by_name") or row["approved_by_name"] or "").strip(): raise HTTPException(409,"Para aceptar la actividad debés indicar quién la aprobó")
    if vals.get("status")=="not_applicable":
        if not (vals.get("exception_reason") or row["exception_reason"] or "").strip(): raise HTTPException(409,"Justificá por qué la actividad no aplica")
        if not (vals.get("residual_risk") or row["residual_risk"] or "").strip(): raise HTTPException(409,"Describí el riesgo residual de la excepción")
    sets=", ".join(f"{k}=:{k}" for k in vals); vals["id"]=task_id
    if terminal: sets += ", completed_at=now(), completed_by=:actor"; vals["actor"]=current_user.id
    elif vals.get("status"): sets += ", completed_at=NULL, completed_by=NULL"
    if sets: await db.execute(text(f"UPDATE security_program_tasks SET {sets},updated_at=now() WHERE id=:id"),vals)
    await db.commit(); p=(await db.execute(text("SELECT * FROM security_programs WHERE id=:id"),{"id":str(row["program_id"])})).mappings().one(); return await program_response(db,p)

@router.post("/{program_id}/refresh")
async def refresh(program_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    p=(await db.execute(text("SELECT * FROM security_programs WHERE id=:id"),{"id":program_id})).mappings().first()
    if not p: raise HTTPException(404,"Programa no encontrado")
    await get_project_for_user(db,str(p["project_id"]),current_user); signals=await snapshot(db,str(p["project_id"]))
    for key,(metric,minimum) in AUTO_SIGNALS.items():
        if signals[metric]>=minimum:
            await db.execute(text("UPDATE security_program_tasks SET status=CASE WHEN status='pending' THEN 'evidence_pending' ELSE status END,notes=COALESCE(notes,'') || CASE WHEN notes IS NULL OR notes='' THEN :note ELSE '' END,updated_at=now() WHERE program_id=:program AND task_key=:key"),{"program":program_id,"key":key,"note":f"AuditFabric detectó actividad relacionada ({metric}: {signals[metric]}). Revisar y adjuntar evidencia antes de completar."})
    await db.commit(); p=(await db.execute(text("SELECT * FROM security_programs WHERE id=:id"),{"id":program_id})).mappings().one(); return await program_response(db,p)

@router.get("/glossary/all")
async def glossary(current_user:User=Depends(get_current_user)): return GLOSSARY

@router.get("/project/{project_id}/risks")
async def list_risks(project_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user); rs=(await db.execute(text("SELECT r.*,(SELECT count(*) FROM risk_links l WHERE l.risk_id=r.id) links_count,(SELECT count(*) FROM risk_history h WHERE h.risk_id=r.id) history_count FROM enterprise_risks r WHERE project_id=:id ORDER BY inherent_likelihood*inherent_impact DESC,updated_at DESC"),{"id":project_id})).mappings().all(); risks=[risk_dict(r) for r in rs]
    heat=lambda prefix:{f"{l}:{i}":sum(1 for r in risks if r[f'{prefix}_likelihood']==l and r[f'{prefix}_impact']==i) for l in range(1,6) for i in range(1,6)}
    return {"risks":risks,"inherent_heatmap":heat("inherent"),"residual_heatmap":heat("residual"),"summary":{"total":len(risks),"critical_inherent":sum(r['inherent_level']=='critical' for r in risks),"critical_residual":sum(r['residual_level']=='critical' for r in risks),"without_owner":sum(not r['owner'] for r in risks),"accepted":sum(r['status']=='accepted' for r in risks)}}

async def risk_access(db,risk_id,user):
    r=(await db.execute(text("SELECT * FROM enterprise_risks WHERE id=:id"),{"id":risk_id})).mappings().first()
    if not r: raise HTTPException(404,"Riesgo no encontrado")
    await get_project_for_user(db,str(r["project_id"]),user); return r

def validate_risk(data):
    if any(x<1 or x>5 for x in [data.inherent_likelihood,data.inherent_impact,data.residual_likelihood,data.residual_impact]): raise HTTPException(400,"Probabilidad e impacto deben estar entre 1 y 5")
    if data.treatment not in {"mitigate","avoid","transfer","accept"}: raise HTTPException(400,"Tratamiento inválido")
    if data.treatment=="accept" and not data.acceptance_reason: raise HTTPException(409,"La aceptación requiere justificación")
    if data.status=="accepted" and (not data.acceptance_reason or not data.accepted_by_name): raise HTTPException(409,"El riesgo aceptado requiere justificación y aprobador")

@router.post("/project/{project_id}/risks",status_code=201)
async def create_risk(project_id:str,data:RiskInput,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user); validate_risk(data); program=(await db.execute(text("SELECT id FROM security_programs WHERE project_id=:id"),{"id":project_id})).scalar()
    fields=data.model_dump(); r=(await db.execute(text("""INSERT INTO enterprise_risks(project_id,program_id,title,category,scenario,affected_assets,existing_controls,inherent_likelihood,inherent_impact,treatment,treatment_plan,residual_likelihood,residual_impact,owner,due_date,review_date,status,evidence,acceptance_reason,accepted_by_name,framework_refs,created_by)
      VALUES(:project,:program,:title,:category,:scenario,:affected_assets,:existing_controls,:inherent_likelihood,:inherent_impact,:treatment,:treatment_plan,:residual_likelihood,:residual_impact,:owner,:due_date,:review_date,:status,:evidence,:acceptance_reason,:accepted_by_name,:framework_refs,:user) RETURNING *"""),{"project":project_id,"program":program,"user":current_user.id,**fields})).mappings().one(); await db.commit(); return risk_dict(r)

@router.patch("/risks/{risk_id}")
async def update_risk(risk_id:str,data:RiskInput,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    old=await risk_access(db,risk_id,current_user); validate_risk(data)
    version=(await db.execute(text('SELECT COALESCE(max(version),0)+1 FROM risk_history WHERE risk_id=:id'),{'id':risk_id})).scalar()
    await db.execute(text('INSERT INTO risk_history(risk_id,version,snapshot,change_note,changed_by) VALUES(:id,:version,CAST(:snapshot AS JSONB),:note,:user)'),{'id':risk_id,'version':version,'snapshot':json.dumps(dict(old),default=str),'note':'Actualización de evaluación, tratamiento o evidencia','user':current_user.id})
    vals=data.model_dump(); sets=", ".join(f"{k}=:{k}" for k in vals); vals["id"]=risk_id
    r=(await db.execute(text(f"UPDATE enterprise_risks SET {sets},updated_at=now() WHERE id=:id RETURNING *"),vals)).mappings().one(); await db.commit(); return risk_dict(r)

@router.delete("/risks/{risk_id}",status_code=204)
async def delete_risk(risk_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await risk_access(db,risk_id,current_user); await db.execute(text("DELETE FROM enterprise_risks WHERE id=:id"),{"id":risk_id}); await db.commit()

"""Expediente de proyecto, políticas controladas y Declaración de Aplicabilidad."""
import hashlib
import io
from datetime import datetime
from typing import Optional, List
import json
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from database import get_db
from auth import get_current_user, get_project_for_user, User
from routers.frameworks import FRAMEWORKS_KB

router=APIRouter()

class PolicySave(BaseModel):
    framework: str; policy_type: str='information_security'; policy_mode: str='recommended'; title: str
    content: str; owner: Optional[str]=None; approver: Optional[str]=None; review_date: Optional[str]=None

class PolicyUpdate(BaseModel):
    title: Optional[str]=None; content: Optional[str]=None; owner: Optional[str]=None; approver: Optional[str]=None
    review_date: Optional[str]=None; status: Optional[str]=None

class SoABootstrap(BaseModel): framework: str='iso27001'; mode: str='recommended'; selected_controls: Optional[List[str]]=None
class SoAUpdate(BaseModel): applicable: Optional[bool]=None; justification: Optional[str]=None; implementation_status: Optional[str]=None; owner: Optional[str]=None; evidence: Optional[str]=None; due_date: Optional[str]=None
class QuickRiskRequest(BaseModel):
    organization_name: str='La organización'; industry: Optional[str]=None; organization_size: str='small'; business_model: str='general'
    critical_assets: List[str]=Field(default_factory=list); main_threats: List[str]=Field(default_factory=list); existing_controls: List[str]=Field(default_factory=list)
    confidentiality_impact: int=3; integrity_impact: int=3; availability_impact: int=3; likelihood: int=3
    internet_exposure: bool=True; remote_work: bool=True; cloud_use: bool=True; critical_third_parties: bool=False
    personal_data: bool=True; payment_data: bool=False; health_data: bool=False; regulated: bool=False
    regulatory_requirements: Optional[str]=None
class QuickRiskApply(BaseModel): create_treatment_plan: bool=True; initialize_soa: bool=True

def rows(result): return [dict(x._mapping) for x in result.fetchall()]

def quick_risk_result(data:QuickRiskRequest):
    impacts=[data.confidentiality_impact,data.integrity_impact,data.availability_impact]
    if any(x<1 or x>5 for x in impacts+[data.likelihood]): raise HTTPException(400,'Impacto y probabilidad deben estar entre 1 y 5')
    score=max(impacts)*data.likelihood; level='critical' if score>=20 else 'high' if score>=15 else 'medium' if score>=8 else 'low'
    reasons=[]; secondary=[]
    if data.payment_data: primary='pci_dss'; reasons.append('Procesa datos de pago o de cuenta'); secondary=['nist_csf','cis']
    elif data.regulated or data.health_data: primary='iso27001'; reasons.append('Actividad regulada o tratamiento de información especialmente sensible'); secondary=['nist_csf','cis']
    elif data.business_model in {'software','digital'}: primary='nist_csf'; reasons.append('Dependencia principal de aplicaciones, servicios digitales o cloud'); secondary=['owasp','cis']
    else: primary='cis'; reasons.append('Se prioriza una línea base técnica y operativa progresiva'); secondary=['nist_csf','iso27001']
    if data.internet_exposure: reasons.append('Exposición a Internet')
    if data.critical_third_parties: reasons.append('Dependencia de terceros críticos')
    maturity='advanced' if level=='critical' or data.payment_data else 'intermediate' if level=='high' or data.regulated else 'baseline'
    required={'inventory':'Inventario y propietario de activos','iam':'Identidad, MFA y mínimo privilegio','data':'Clasificación, cifrado y retención','vulnerability':'Vulnerabilidades, parches y configuración','logging':'Logs, monitoreo y detección','incident':'Respuesta a incidentes','backup':'Backups, continuidad y restauración','supplier':'Evaluación de proveedores','training':'Concientización y reporte','sdlc':'Desarrollo y cambios seguros'}
    existing=set(data.existing_controls); gaps=[{'id':k,'title':v,'priority':'P1' if k in {'iam','incident','backup','data'} and level in {'critical','high'} else 'P2'} for k,v in required.items() if k not in existing and not(k=='supplier' and not data.critical_third_parties) and not(k=='sdlc' and data.business_model not in {'software','digital'})]
    actions=[]
    for i,g in enumerate(gaps,1): actions.append({'position':i,'priority':g['priority'],'title':g['title'],'recommendation':f"Implementar {g['title'].lower()}, asignar responsable, fecha y evidencia verificable.",'acceptance_criteria':'Control operativo, evidencia adjunta y revisión independiente.','owner':'Seguridad / responsable del activo'})
    return {'score':score,'level':level,'primary_framework':primary,'secondary_frameworks':secondary,'maturity':maturity,'reasons':reasons,'control_gaps':gaps,'treatment_actions':actions,'summary':f'Riesgo {level} ({score}/25). Se recomienda {primary} con madurez {maturity}.','policy_setup':{'framework':primary,'maturity':maturity,'industry':data.industry,'organization_name':data.organization_name,'organization_size':data.organization_size,'remote_work':data.remote_work,'cloud_services':'Servicios cloud dentro del alcance' if data.cloud_use else 'Sin servicios cloud declarados','third_parties':'Proveedores críticos dentro del alcance' if data.critical_third_parties else 'Sin terceros críticos declarados','information_types':', '.join(x for x,ok in [('Datos personales',data.personal_data),('Datos de pago',data.payment_data),('Datos de salud',data.health_data)] if ok) or 'Información corporativa','regulatory_requirements':data.regulatory_requirements}}

@router.post('/projects/{project_id}/quick-risk',status_code=201)
async def quick_risk(project_id:str,data:QuickRiskRequest,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user); result=quick_risk_result(data)
    saved=(await db.execute(text('INSERT INTO risk_quick_assessments(project_id,organization_profile,answers,result,created_by) VALUES(:project,CAST(:profile AS JSONB),CAST(:answers AS JSONB),CAST(:result AS JSONB),:user) RETURNING *'),{'project':project_id,'profile':json.dumps({'organization_name':data.organization_name,'industry':data.industry,'size':data.organization_size,'business_model':data.business_model}),'answers':json.dumps(data.model_dump()),'result':json.dumps(result),'user':current_user.id})).mappings().first(); await db.commit(); return {**result,'assessment_id':str(saved['id'])}

@router.get('/projects/{project_id}/quick-risk/latest')
async def latest_quick_risk(project_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user); x=(await db.execute(text('SELECT * FROM risk_quick_assessments WHERE project_id=:id ORDER BY created_at DESC LIMIT 1'),{'id':project_id})).mappings().first(); return dict(x) if x else None

@router.post('/quick-risk/{assessment_id}/apply')
async def apply_quick_risk(assessment_id:str,data:QuickRiskApply,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    x=(await db.execute(text('SELECT * FROM risk_quick_assessments WHERE id=:id'),{'id':assessment_id})).mappings().first()
    if not x:raise HTTPException(404,'Diagnóstico no encontrado')
    project_id=str(x['project_id']); await get_project_for_user(db,project_id,current_user); result=x['result'] if isinstance(x['result'],dict) else json.loads(x['result']); plan_id=None; soa_count=0
    if data.create_treatment_plan:
        framework=result['primary_framework']; title=FRAMEWORKS_KB.get(framework,{}).get('name',framework)
        plan_id=str((await db.execute(text("INSERT INTO action_plans(project_id,framework_id,framework_title,title,incident_type,plan_type,objective,priority,owner,created_by) VALUES(:project,:framework,:framework_title,:title,'risk_assessment','remediation',:objective,:priority,'Seguridad / Riesgo',:user) RETURNING id"),{'project':project_id,'framework':framework,'framework_title':title,'title':f'Plan de tratamiento — {title}','objective':result['summary'],'priority':'critical' if result['level']=='critical' else 'high' if result['level']=='high' else 'medium','user':current_user.id})).scalar_one())
        for a in result['treatment_actions']:
            await db.execute(text("INSERT INTO action_items(plan_id,position,title,description,category,priority,owner,recommendation,acceptance_criteria,source_document,evidence_required,validation_status) VALUES(:plan,:position,:title,:description,'prevention',:priority,:owner,:recommendation,:acceptance,:source,TRUE,'pending')"),{'plan':plan_id,'position':a['position'],'title':a['title'],'description':a['recommendation'],'priority':'high' if a['priority']=='P1' else 'medium','owner':a['owner'],'recommendation':a['recommendation'],'acceptance':a['acceptance_criteria'],'source':title})
    if data.initialize_soa:
        framework=result['primary_framework']; fw=FRAMEWORKS_KB.get(framework) or {}; entries=fw.get('controls') or fw.get('functions') or fw.get('requirements') or fw.get('categories') or fw.get('tactics') or {}
        for code,name in entries.items():
            await db.execute(text("INSERT INTO soa_controls(project_id,framework,control_code,control_name,applicable,justification,implementation_status,updated_by) VALUES(:project,:framework,:code,:name,TRUE,'Incluido por diagnóstico rápido','not_assessed',:user) ON CONFLICT(project_id,framework,control_code) DO NOTHING"),{'project':project_id,'framework':framework,'code':code,'name':name,'user':current_user.id}); soa_count+=1
    if plan_id:
        from routers.action_plans import generate_master_document
        await generate_master_document(db,plan_id,current_user.id)
    await db.commit(); return {'message':'Recomendaciones aplicadas','plan_id':plan_id,'soa_controls':soa_count,'policy_setup':result['policy_setup']}

async def policy_access(db,policy_id,user):
    p=(await db.execute(text('SELECT * FROM governance_policies WHERE id=:id'),{'id':policy_id})).mappings().first()
    if not p: raise HTTPException(404,'Política no encontrada')
    await get_project_for_user(db,str(p['project_id']),user); return p

@router.get('/projects/{project_id}/dossier')
async def dossier(project_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    project=await get_project_for_user(db,project_id,current_user)
    q=lambda sql: db.execute(text(sql),{'id':project_id})
    vuln=(await q("SELECT count(*) total,count(*) FILTER(WHERE status NOT IN ('resolved','closed')) open,count(*) FILTER(WHERE severity='critical' AND status NOT IN ('resolved','closed')) critical,count(*) FILTER(WHERE remediation_owner IS NULL OR remediation_owner='') unassigned FROM vulnerabilities WHERE project_id=:id")).mappings().first()
    counts={}
    for key,sql in {
        'assets':'SELECT count(*) FROM assets WHERE project_id=:id','assets_without_owner':"SELECT count(*) FROM assets WHERE project_id=:id AND (owner IS NULL OR owner='')",'scans':'SELECT count(*) FROM scans WHERE project_id=:id','evidence':'SELECT count(*) FROM evidences WHERE project_id=:id','proof_artifacts':'SELECT count(*) FROM proof_artifacts a JOIN proof_validations pv ON pv.id=a.validation_id WHERE pv.project_id=:id','proofs':'SELECT count(*) FROM proof_validations WHERE project_id=:id','validated_proofs':"SELECT count(*) FROM proof_validations WHERE project_id=:id AND status IN ('validated','confirmed','completed')",'alerts_open':"SELECT count(*) FROM alerts WHERE project_id=:id AND status='open'",'retests_open':"SELECT count(*) FROM retests WHERE project_id=:id AND status NOT IN ('completed','closed')",'retests_completed':"SELECT count(*) FROM retests WHERE project_id=:id AND status IN ('completed','closed')",'plans':'SELECT count(*) FROM action_plans WHERE project_id=:id','plan_actions_open':"SELECT count(*) FROM action_items i JOIN action_plans p ON p.id=i.plan_id WHERE p.project_id=:id AND i.status NOT IN ('done','accepted','not_applicable')",'policies':'SELECT count(*) FROM governance_policies WHERE project_id=:id','policies_approved':"SELECT count(*) FROM governance_policies WHERE project_id=:id AND status='approved'",'soa_controls':'SELECT count(*) FROM soa_controls WHERE project_id=:id','soa_gaps':"SELECT count(*) FROM soa_controls WHERE project_id=:id AND applicable AND implementation_status NOT IN ('implemented','not_applicable')",'enterprise_risks':'SELECT count(*) FROM enterprise_risks WHERE project_id=:id','risk_links':'SELECT count(*) FROM risk_links l JOIN enterprise_risks r ON r.id=l.risk_id WHERE r.project_id=:id','suppliers':'SELECT count(*) FROM security_suppliers WHERE project_id=:id','culture':'SELECT count(*) FROM culture_activities WHERE project_id=:id','executive_reviews':'SELECT count(*) FROM executive_reviews WHERE project_id=:id'}.items(): counts[key]=(await q(sql)).scalar() or 0
    roe=(await q('SELECT * FROM rules_of_engagement WHERE project_id=:id')).mappings().first()
    stages=[
      {'id':'scope','label':'Preparar la auditoría','ready':bool(project.scope and roe and roe.get('authorization_letter')),'detail':'Alcance y autorización registrados' if project.scope and roe and roe.get('authorization_letter') else 'Falta completar alcance o autorización'},
      {'id':'surface','label':'Modelar la superficie','ready':counts['assets']>0,'detail':f"{counts['assets']} activos · {counts['assets_without_owner']} sin responsable"},
      {'id':'hypotheses','label':'Plantear hipótesis','ready':vuln['total']>0,'detail':f"{vuln['total']} escenarios/hallazgos · {vuln['critical']} críticos"},
      {'id':'execution','label':'Ejecutar con autorización','ready':counts['scans']>0,'detail':f"{counts['scans']} ejecuciones registradas"},
      {'id':'validation','label':'Validar evidencia','ready':(counts['evidence']+counts['proof_artifacts'])>0 or counts['validated_proofs']>0,'detail':f"{counts['evidence']+counts['proof_artifacts']} evidencias · {counts['validated_proofs']} pruebas validadas"},
      {'id':'attack_path','label':'Construir rutas de ataque','ready':counts['risk_links']>0,'detail':f"{counts['enterprise_risks']} riesgos · {counts['risk_links']} relaciones trazadas"},
      {'id':'risk_controls','label':'Alinear riesgo y controles','ready':counts['enterprise_risks']>0 and counts['soa_controls']>0,'detail':f"{counts['enterprise_risks']} riesgos · {counts['soa_controls']} controles · {counts['soa_gaps']} brechas"},
      {'id':'treatment','label':'Remediar y verificar','ready':counts['plans']>0,'detail':f"{counts['plans']} planes · {counts['plan_actions_open']} acciones abiertas · {counts['retests_completed']} retests cerrados"},
      {'id':'closure','label':'Informar y dar seguimiento','ready':vuln['total']>0 and vuln['open']==0 and counts['plan_actions_open']==0 and counts['retests_open']==0,'detail':'Expediente sin pendientes técnicos' if vuln['total']>0 and vuln['open']==0 and counts['plan_actions_open']==0 and counts['retests_open']==0 else 'Existen pendientes antes del cierre'},
    ]
    progress=round(sum(1 for s in stages if s['ready'])*100/len(stages))
    return {'project':{'id':project_id,'name':project.name,'client':project.client,'scope':project.scope,'status':project.status},'progress':progress,'stages':stages,'vulnerabilities':dict(vuln),'counts':counts,'roe':dict(roe) if roe else None}

@router.get('/projects/{project_id}/policies')
async def list_policies(project_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user); return rows(await db.execute(text('SELECT * FROM governance_policies WHERE project_id=:id ORDER BY updated_at DESC'),{'id':project_id}))

@router.post('/projects/{project_id}/policies',status_code=201)
async def save_policy(project_id:str,data:PolicySave,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user); digest=hashlib.sha256(data.content.encode()).hexdigest()
    old=(await db.execute(text('SELECT * FROM governance_policies WHERE project_id=:project AND framework=:framework AND policy_type=:type ORDER BY updated_at DESC LIMIT 1'),{'project':project_id,'framework':data.framework,'type':data.policy_type})).mappings().first()
    if old:
        await db.execute(text('INSERT INTO governance_policy_versions(policy_id,version,title,content,sha256,status,created_by) VALUES(:id,:version,:title,:content,:sha,:status,:user)'),{'id':str(old['id']),'version':old['version'],'title':old['title'],'content':old['content'],'sha':old['sha256'],'status':old['status'],'user':current_user.id})
        p=(await db.execute(text("UPDATE governance_policies SET policy_mode=:policy_mode,title=:title,content=:content,sha256=:sha,owner=:owner,approver=:approver,review_date=:review_date,status='draft',version=version+1,updated_at=now() WHERE id=:id RETURNING *"),{**data.model_dump(),'sha':digest,'id':str(old['id'])})).mappings().first()
    else:
        p=(await db.execute(text('INSERT INTO governance_policies(project_id,framework,policy_type,policy_mode,title,content,sha256,owner,approver,review_date,created_by) VALUES(:project_id,:framework,:policy_type,:policy_mode,:title,:content,:sha,:owner,:approver,:review_date,:user) RETURNING *'),{**data.model_dump(),'project_id':project_id,'sha':digest,'user':current_user.id})).mappings().first()
    await db.commit(); return dict(p)

@router.patch('/policies/{policy_id}')
async def update_policy(policy_id:str,data:PolicyUpdate,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    old=await policy_access(db,policy_id,current_user); vals=data.model_dump(exclude_none=True)
    if vals.get('status') not in {None,'draft','review','approved','obsolete'}: raise HTTPException(400,'Estado inválido')
    if 'content' in vals:
        await db.execute(text('INSERT INTO governance_policy_versions(policy_id,version,title,content,sha256,status,created_by) VALUES(:id,:version,:title,:content,:sha,:status,:user)'),{'id':policy_id,'version':old['version'],'title':old['title'],'content':old['content'],'sha':old['sha256'],'status':old['status'],'user':current_user.id}); vals['sha256']=hashlib.sha256(vals['content'].encode()).hexdigest(); vals['version']=old['version']+1
    if vals.get('status')=='approved': vals.update({'approved_by':current_user.id,'approved_at':datetime.utcnow()})
    if not vals:return dict(old)
    sets=','.join(f'{k}=:{k}' for k in vals); vals['id']=policy_id
    p=(await db.execute(text(f'UPDATE governance_policies SET {sets},updated_at=now() WHERE id=:id RETURNING *'),vals)).mappings().first(); await db.commit(); return dict(p)

@router.get('/policies/{policy_id}/versions')
async def policy_versions(policy_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await policy_access(db,policy_id,current_user); return rows(await db.execute(text('SELECT * FROM governance_policy_versions WHERE policy_id=:id ORDER BY created_at DESC'),{'id':policy_id}))

@router.post('/projects/{project_id}/soa')
async def bootstrap_soa(project_id:str,data:SoABootstrap,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user)
    fw=FRAMEWORKS_KB.get(data.framework); entries=(fw or {}).get('controls') or (fw or {}).get('functions') or {}
    selected=set(data.selected_controls or entries.keys())
    for code,name in entries.items():
        applicable=code in selected if data.mode=='selective' else True
        await db.execute(text("INSERT INTO soa_controls(project_id,framework,control_code,control_name,applicable,justification,implementation_status,updated_by) VALUES(:project,:framework,:code,:name,:applicable,:justification,:status,:user) ON CONFLICT(project_id,framework,control_code) DO UPDATE SET control_name=EXCLUDED.control_name,updated_at=now()"),{'project':project_id,'framework':data.framework,'code':code,'name':name,'applicable':applicable,'justification':'Seleccionado por alcance' if applicable else 'No seleccionado; requiere justificación formal','status':'not_assessed' if applicable else 'not_applicable','user':current_user.id})
    await db.commit(); return {'message':'Declaración de Aplicabilidad inicializada','controls':len(entries)}

@router.get('/projects/{project_id}/soa')
async def get_soa(project_id:str,framework:str='iso27001',db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    await get_project_for_user(db,project_id,current_user); controls=rows(await db.execute(text('SELECT * FROM soa_controls WHERE project_id=:id AND framework=:framework ORDER BY control_code'),{'id':project_id,'framework':framework})); implemented=sum(1 for c in controls if c['implementation_status']=='implemented'); applicable=sum(1 for c in controls if c['applicable']); return {'framework':framework,'controls':controls,'summary':{'total':len(controls),'applicable':applicable,'implemented':implemented,'coverage':round(implemented*100/applicable) if applicable else 0}}

@router.patch('/soa/{control_id}')
async def update_soa(control_id:str,data:SoAUpdate,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    c=(await db.execute(text('SELECT * FROM soa_controls WHERE id=:id'),{'id':control_id})).mappings().first()
    if not c:raise HTTPException(404,'Control no encontrado')
    await get_project_for_user(db,str(c['project_id']),current_user); vals=data.model_dump(exclude_none=True)
    if vals.get('implementation_status') not in {None,'not_assessed','planned','partial','implemented','not_applicable'}:raise HTTPException(400,'Estado inválido')
    if vals.get('applicable') is False and not vals.get('justification') and not c['justification']:raise HTTPException(409,'La exclusión requiere justificación')
    vals['id']=control_id; vals['user']=current_user.id; sets=','.join(f'{k}=:{k}' for k in vals if k not in {'id','user'})
    await db.execute(text(f'UPDATE soa_controls SET {sets},updated_by=:user,updated_at=now() WHERE id=:id'),vals); await db.commit(); return {'message':'Control actualizado'}

def build_docx(title,content):
    from docx import Document
    from docx.shared import Inches
    d=Document(); s=d.sections[0]; s.left_margin=s.right_margin=Inches(.75); s.top_margin=s.bottom_margin=Inches(.7); d.add_heading(title,0)
    for line in content.splitlines():
        clean=line.strip()
        if not clean: continue
        if clean.startswith('### '):d.add_heading(clean[4:],3)
        elif clean.startswith('## '):d.add_heading(clean[3:],1)
        elif clean.startswith('# '):d.add_heading(clean[2:],0)
        elif clean.startswith('- '):d.add_paragraph(clean[2:],style='List Bullet')
        elif clean.startswith('|'):d.add_paragraph(clean)
        else:d.add_paragraph(clean.replace('**',''))
    out=io.BytesIO(); d.save(out); out.seek(0); return out

def build_pdf(title,content):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,PageBreak
    from xml.sax.saxutils import escape
    out=io.BytesIO(); styles=getSampleStyleSheet(); styles.add(ParagraphStyle(name='PolicyBody',parent=styles['BodyText'],fontSize=9,leading=13,spaceAfter=5)); styles.add(ParagraphStyle(name='PolicyTitle',parent=styles['Title'],fontSize=22,leading=27,textColor=colors.HexColor('#163047')))
    doc=SimpleDocTemplate(out,pagesize=A4,leftMargin=18*mm,rightMargin=18*mm,topMargin=18*mm,bottomMargin=18*mm,title=title,author='AuditFabric'); story=[Paragraph(escape(title),styles['PolicyTitle']),Spacer(1,8)]
    for line in content.splitlines():
        clean=line.strip()
        if not clean: story.append(Spacer(1,3)); continue
        safe=escape(clean.replace('**',''))
        if clean.startswith('### '):story.append(Paragraph(escape(clean[4:]),styles['Heading3']))
        elif clean.startswith('## '):story.append(Paragraph(escape(clean[3:]),styles['Heading1']))
        elif clean.startswith('# '):story.append(PageBreak());story.append(Paragraph(escape(clean[2:]),styles['Heading1']))
        elif clean.startswith('| ---'):continue
        elif clean.startswith('|'):story.append(Paragraph(safe.replace('|',' &nbsp;·&nbsp; '),styles['PolicyBody']))
        elif clean.startswith('- '):story.append(Paragraph('• '+escape(clean[2:]),styles['PolicyBody']))
        else:story.append(Paragraph(safe,styles['PolicyBody']))
    doc.build(story); out.seek(0); return out

@router.get('/policies/{policy_id}/docx')
async def export_policy_docx(policy_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    p=await policy_access(db,policy_id,current_user); out=build_docx(p['title'],p['content']); return StreamingResponse(out,media_type='application/vnd.openxmlformats-officedocument.wordprocessingml.document',headers={'Content-Disposition':f'attachment; filename="politica_{policy_id}.docx"'})

@router.get('/policies/{policy_id}/pdf')
async def export_policy_pdf(policy_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    p=await policy_access(db,policy_id,current_user); out=build_pdf(p['title'],p['content']); return StreamingResponse(out,media_type='application/pdf',headers={'Content-Disposition':f'attachment; filename="politica_{policy_id}.pdf"'})

@router.get('/projects/{project_id}/soa/docx')
async def export_soa_docx(project_id:str,framework:str='iso27001',db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    project=await get_project_for_user(db,project_id,current_user); result=await get_soa(project_id,framework,db,current_user); lines=[f'# Declaración de Aplicabilidad — {project.name}','',f'Framework: {framework}',f"Cobertura: {result['summary']['coverage']}%",'']
    for c in result['controls']: lines += [f"## {c['control_code']} — {c['control_name']}",f"Aplicable: {'Sí' if c['applicable'] else 'No'}",f"Justificación: {c['justification'] or 'Pendiente'}",f"Estado: {c['implementation_status']}",f"Responsable: {c['owner'] or 'Pendiente'}",f"Evidencia: {c['evidence'] or 'Pendiente'}",'']
    out=build_docx('Declaración de Aplicabilidad','\n'.join(lines)); return StreamingResponse(out,media_type='application/vnd.openxmlformats-officedocument.wordprocessingml.document',headers={'Content-Disposition':f'attachment; filename="soa_{project_id}.docx"'})

@router.get('/projects/{project_id}/soa/pdf')
async def export_soa_pdf(project_id:str,framework:str='iso27001',db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
    project=await get_project_for_user(db,project_id,current_user); result=await get_soa(project_id,framework,db,current_user); lines=[f'# Declaración de Aplicabilidad — {project.name}','',f'Framework: {framework}',f"Cobertura: {result['summary']['coverage']}%",'']
    for c in result['controls']: lines += [f"## {c['control_code']} — {c['control_name']}",f"Aplicable: {'Sí' if c['applicable'] else 'No'}",f"Justificación: {c['justification'] or 'Pendiente'}",f"Estado: {c['implementation_status']}",f"Responsable: {c['owner'] or 'Pendiente'}",f"Evidencia: {c['evidence'] or 'Pendiente'}",'']
    out=build_pdf('Declaración de Aplicabilidad','\n'.join(lines)); return StreamingResponse(out,media_type='application/pdf',headers={'Content-Disposition':f'attachment; filename="soa_{project_id}.pdf"'})

"""Registros operativos del Programa Integral: terceros, cultura, revisiones y métricas."""
from datetime import date
from typing import Optional
from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from database import get_db
from auth import get_current_user,get_project_for_user,User

router=APIRouter()
def out(r): return dict(r) if r else None
async def project(db,pid,user): await get_project_for_user(db,pid,user)

class SupplierIn(BaseModel):
 name:str; service:str; owner:Optional[str]=None; criticality:int=3; data_access:Optional[str]=None; system_access:Optional[str]=None
 contract_expiry:Optional[date]=None; last_assessment:Optional[date]=None; next_review:Optional[date]=None; security_score:int=50
 status:str='pending'; requirements:Optional[str]=None; evidence:Optional[str]=None; exit_plan:Optional[str]=None; incident_contact:Optional[str]=None
class CultureIn(BaseModel):
 activity_type:str='training'; title:str; audience:Optional[str]=None; scheduled_date:Optional[date]=None; completed_date:Optional[date]=None
 owner:Optional[str]=None; participants_expected:int=0; participants_completed:int=0; score:Optional[float]=None; status:str='planned'
 policy_reference:Optional[str]=None; evidence:Optional[str]=None; lessons:Optional[str]=None; followup_actions:Optional[str]=None
class ReviewIn(BaseModel):
 review_date:date; period:str; attendees:Optional[str]=None; summary:Optional[str]=None; decisions:Optional[str]=None
 accepted_risks:Optional[str]=None; resources_approved:Optional[str]=None; next_review:Optional[date]=None; evidence:Optional[str]=None
class LinkIn(BaseModel): link_type:str; link_id:Optional[str]=None; label:str; reference:Optional[str]=None

CONFIG={
 'suppliers':('security_suppliers',SupplierIn), 'culture':('culture_activities',CultureIn), 'reviews':('executive_reviews',ReviewIn)
}
@router.get('/projects/{project_id}/{kind}')
async def listing(project_id:str,kind:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
 await project(db,project_id,current_user)
 if kind not in CONFIG:raise HTTPException(404,'Registro inválido')
 table,_=CONFIG[kind]; return [dict(x) for x in (await db.execute(text(f'SELECT * FROM {table} WHERE project_id=:id ORDER BY created_at DESC'),{'id':project_id})).mappings().all()]
@router.post('/projects/{project_id}/{kind}',status_code=201)
async def create(project_id:str,kind:str,payload:dict,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
 await project(db,project_id,current_user)
 if kind not in CONFIG:raise HTTPException(404,'Registro inválido')
 table,model=CONFIG[kind]; data=model(**payload).model_dump(); cols=list(data); params={**data,'project':project_id,'user':current_user.id}
 r=(await db.execute(text(f"INSERT INTO {table}(project_id,{','.join(cols)},created_by) VALUES(:project,{','.join(':'+x for x in cols)},:user) RETURNING *"),params)).mappings().one(); await db.commit(); return dict(r)
@router.patch('/{kind}/{item_id}')
async def update(kind:str,item_id:str,payload:dict,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
 if kind not in CONFIG:raise HTTPException(404,'Registro inválido')
 table,model=CONFIG[kind]; old=(await db.execute(text(f'SELECT * FROM {table} WHERE id=:id'),{'id':item_id})).mappings().first()
 if not old:raise HTTPException(404,'Registro no encontrado')
 await project(db,str(old['project_id']),current_user); data=model(**payload).model_dump(); data['id']=item_id
 r=(await db.execute(text(f"UPDATE {table} SET {','.join(k+'=:'+k for k in data if k!='id')},updated_at=now() WHERE id=:id RETURNING *"),data)).mappings().one(); await db.commit(); return dict(r)
@router.delete('/{kind}/{item_id}',status_code=204)
async def delete(kind:str,item_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
 if kind not in CONFIG:raise HTTPException(404,'Registro inválido')
 table,_=CONFIG[kind]; old=(await db.execute(text(f'SELECT project_id FROM {table} WHERE id=:id'),{'id':item_id})).mappings().first()
 if not old:raise HTTPException(404,'Registro no encontrado')
 await project(db,str(old['project_id']),current_user); await db.execute(text(f'DELETE FROM {table} WHERE id=:id'),{'id':item_id}); await db.commit()

@router.get('/projects/{project_id}/metrics/dashboard')
async def metrics(project_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
 await project(db,project_id,current_user)
 q=lambda sql:db.execute(text(sql),{'id':project_id}); values={}
 queries={'assets_total':'SELECT count(*) FROM assets WHERE project_id=:id','assets_without_owner':"SELECT count(*) FROM assets WHERE project_id=:id AND (owner IS NULL OR owner='')",'critical_risks':"SELECT count(*) FROM enterprise_risks WHERE project_id=:id AND residual_likelihood*residual_impact>=20",'risks_without_owner':"SELECT count(*) FROM enterprise_risks WHERE project_id=:id AND (owner IS NULL OR owner='')",'critical_vulns_open':"SELECT count(*) FROM vulnerabilities WHERE project_id=:id AND severity='critical' AND status NOT IN ('resolved','closed')",'controls_total':'SELECT count(*) FROM soa_controls WHERE project_id=:id AND applicable','controls_implemented':"SELECT count(*) FROM soa_controls WHERE project_id=:id AND applicable AND implementation_status='implemented'",'policies_due':"SELECT count(*) FROM governance_policies WHERE project_id=:id AND review_date<CURRENT_DATE",'suppliers_critical':'SELECT count(*) FROM security_suppliers WHERE project_id=:id AND criticality>=4','suppliers_due':"SELECT count(*) FROM security_suppliers WHERE project_id=:id AND (next_review<CURRENT_DATE OR status='pending')",'training_expected':'SELECT COALESCE(sum(participants_expected),0) FROM culture_activities WHERE project_id=:id','training_completed':'SELECT COALESCE(sum(participants_completed),0) FROM culture_activities WHERE project_id=:id','reviews':'SELECT count(*) FROM executive_reviews WHERE project_id=:id'}
 for key,sql in queries.items():values[key]=(await q(sql)).scalar() or 0
 values['control_coverage']=round(values['controls_implemented']*100/values['controls_total']) if values['controls_total'] else 0
 values['training_coverage']=round(values['training_completed']*100/values['training_expected']) if values['training_expected'] else 0
 return values

@router.get('/risks/{risk_id}/traceability')
async def trace(risk_id:str,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
 risk=(await db.execute(text('SELECT * FROM enterprise_risks WHERE id=:id'),{'id':risk_id})).mappings().first()
 if not risk:raise HTTPException(404,'Riesgo no encontrado')
 await project(db,str(risk['project_id']),current_user); links=[dict(x) for x in (await db.execute(text('SELECT * FROM risk_links WHERE risk_id=:id ORDER BY created_at'),{'id':risk_id})).mappings().all()]; history=[dict(x) for x in (await db.execute(text('SELECT * FROM risk_history WHERE risk_id=:id ORDER BY version DESC'),{'id':risk_id})).mappings().all()]; return {'links':links,'history':history}
@router.post('/risks/{risk_id}/links',status_code=201)
async def add_link(risk_id:str,data:LinkIn,db:AsyncSession=Depends(get_db),current_user:User=Depends(get_current_user)):
 risk=(await db.execute(text('SELECT project_id FROM enterprise_risks WHERE id=:id'),{'id':risk_id})).mappings().first()
 if not risk:raise HTTPException(404,'Riesgo no encontrado')
 await project(db,str(risk['project_id']),current_user); r=(await db.execute(text('INSERT INTO risk_links(risk_id,link_type,link_id,label,reference,created_by) VALUES(:risk,:type,:link,:label,:reference,:user) RETURNING *'),{'risk':risk_id,'type':data.link_type,'link':data.link_id,'label':data.label,'reference':data.reference,'user':current_user.id})).mappings().one();await db.commit();return dict(r)

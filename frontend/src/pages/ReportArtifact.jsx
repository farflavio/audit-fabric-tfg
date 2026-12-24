import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import {
  projects as projectsApi,
  vulns as vulnsApi,
  scans as scansApi,
  assets as assetsApi,
  proof as proofApi,
  securityProgram,
  enterprise,
} from '../services/api'
import { Spinner, SeverityBadge } from '../components/ui'
import {
  ArrowLeft, RefreshCw, Maximize2, Minimize2, ShieldCheck, Radar, Server,
  FlaskConical, AlertTriangle, CheckCircle2, Clock3, FileText, Sparkles,
  Activity, Target, Layers3, Gauge, Route, ChevronRight, Eye, Printer
} from 'lucide-react'

const LEVELS = {
  v0: ['Candidato', 'Señal pendiente'],
  v1: ['Presencia', 'Condición observada'],
  v2: ['Reproducida', 'Prueba repetible'],
  v3: ['Explotable', 'Capacidad demostrada'],
  v4: ['Impacto', 'Impacto demostrado'],
}
const SEVERITY_ORDER = ['critical','high','medium','low','info']
const SEVERITY_META = {
  critical: { label:'Crítico', cls:'artifact-critical' },
  high: { label:'Alto', cls:'artifact-high' },
  medium: { label:'Medio', cls:'artifact-medium' },
  low: { label:'Bajo', cls:'artifact-low' },
  info: { label:'Info', cls:'artifact-info' },
}

function getToken(){ return localStorage.getItem('sp_token') }
async function getSummary(projectId){
  const r=await fetch(`/api/reports/project/${projectId}/summary`,{headers:{Authorization:`Bearer ${getToken()}`}})
  if(!r.ok) throw new Error('No se pudo cargar el resumen del informe')
  return r.json()
}
const safeArray=v=>Array.isArray(v)?v:[]
const fmtDate=v=>{
  if(!v) return 'Sin fecha'
  const d=new Date(v)
  return Number.isNaN(d.getTime()) ? String(v) : d.toLocaleString('es-AR',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'})
}
const pct=(n,total)=> total ? Math.round((n*100)/total) : 0

function Kpi({icon:Icon,label,value,detail,tone='accent',delay=0}){
  return <div className="artifact-kpi" style={{'--artifact-delay':`${delay}ms`}}>
    <div className={`artifact-kpi-icon artifact-tone-${tone}`}><Icon size={18}/></div>
    <div>
      <div className="artifact-kpi-value">{value}</div>
      <div className="artifact-kpi-label">{label}</div>
      {detail && <div className="artifact-kpi-detail">{detail}</div>}
    </div>
  </div>
}

function Section({eyebrow,title,subtitle,icon:Icon,children,className=''}) {
  return <section className={`artifact-section ${className}`}>
    <div className="artifact-section-head">
      <div className="artifact-section-icon">{Icon && <Icon size={18}/>}</div>
      <div>
        <div className="artifact-eyebrow">{eyebrow}</div>
        <h2>{title}</h2>
        {subtitle && <p>{subtitle}</p>}
      </div>
    </div>
    {children}
  </section>
}

function EmptyMini({children}){ return <div className="artifact-empty">{children}</div> }

function AttackJourney({scans,vulns,proofs,risks,assets}){
  const types=new Set(scans.map(s=>String(s.type||'').toLowerCase()))
  const hasRecon=[...types].some(t=>['nmap','subfinder','dnsx','whois','dig','recon','naabu','masscan','shodan'].includes(t))
  const hasWeb=[...types].some(t=>['whatweb','httpx','zap','nuclei','katana','web','wafw00f','sslscan','testssl'].includes(t))
  const demonstrated=proofs.filter(p=>['v2','v3','v4'].includes(String(p.validation_level||'').toLowerCase())).length
  const phases=[
    {label:'Descubrir',done:hasRecon||scans.length>0,detail:`${scans.length} ejecución(es)`},
    {label:'Caracterizar',done:hasWeb||assets.length>0,detail:`${assets.length} activo(s)`},
    {label:'Validar',done:proofs.length>0,detail:`${proofs.length} prueba(s)`},
    {label:'Demostrar',done:demonstrated>0,detail:`${demonstrated} V2–V4`},
    {label:'Traducir a riesgo',done:risks.length>0,detail:`${risks.length} riesgo(s)`},
    {label:'Informar',done:true,detail:'Artifact vivo'},
  ]
  return <div className="artifact-journey">
    <div className="artifact-journey-line"/>
    {phases.map((p,i)=><div key={p.label} className={`artifact-journey-step ${p.done?'done':''}`} style={{'--artifact-delay':`${i*110}ms`}}>
      <div className="artifact-journey-node">{p.done?<CheckCircle2 size={15}/>:<Clock3 size={14}/>}</div>
      <div className="artifact-journey-label">{p.label}</div>
      <div className="artifact-journey-detail">{p.detail}</div>
    </div>)}
  </div>
}

export default function ReportArtifact(){
  const navigate=useNavigate()
  const [searchParams,setSearchParams]=useSearchParams()
  const initial=searchParams.get('project_id')||localStorage.getItem('sp_active_project')||''
  const [projects,setProjects]=useState([])
  const [projectId,setProjectId]=useState(initial)
  const [data,setData]=useState(null)
  const [loading,setLoading]=useState(true)
  const [error,setError]=useState('')
  const [severity,setSeverity]=useState('all')
  const [presentation,setPresentation]=useState(false)

  useEffect(()=>{
    projectsApi.list().then(ps=>{
      setProjects(ps)
      if(!projectId && ps[0]?.id) setProjectId(ps[0].id)
    }).catch(()=>{})
  },[])

  const load=async(id)=>{
    if(!id){setData(null);setLoading(false);return}
    setLoading(true);setError('')
    localStorage.setItem('sp_active_project',id)
    setSearchParams({project_id:id},{replace:true})
    try{
      const [project,summary,vulns,scans,assets,proofs,riskPack,metrics]=await Promise.all([
        projectsApi.get(id),
        getSummary(id),
        vulnsApi.list({project_id:id}).catch(()=>[]),
        scansApi.list({project_id:id}).catch(()=>[]),
        assetsApi.list({project_id:id}).catch(()=>[]),
        proofApi.list({project_id:id}).catch(()=>[]),
        securityProgram.risks(id).catch(()=>({risks:[]})),
        enterprise.metrics(id).catch(()=>({})),
      ])
      setData({
        project,summary,
        vulns:safeArray(vulns),
        scans:safeArray(scans),
        assets:safeArray(assets),
        proofs:safeArray(proofs),
        risks:safeArray(riskPack?.risks),
        metrics:metrics||{},
      })
    }catch(e){ setError(e.message||'No se pudo cargar el Artifact') }
    finally{ setLoading(false) }
  }
  useEffect(()=>{ if(projectId) load(projectId) },[projectId])

  useEffect(()=>{
    const esc=e=>{if(e.key==='Escape')setPresentation(false)}
    window.addEventListener('keydown',esc)
    return()=>window.removeEventListener('keydown',esc)
  },[])

  const filtered=useMemo(()=>{
    if(!data) return []
    return severity==='all'?data.vulns:data.vulns.filter(v=>v.severity===severity)
  },[data,severity])

  const proofCounts=useMemo(()=>{
    const out={v0:0,v1:0,v2:0,v3:0,v4:0}
    data?.proofs.forEach(p=>{const k=String(p.validation_level||'').toLowerCase();if(k in out)out[k]++})
    return out
  },[data])

  const timeline=useMemo(()=>{
    if(!data) return []
    const items=[
      ...data.scans.map(x=>({kind:'scan',title:x.name||x.type||'Scan',subtitle:`${x.type||'herramienta'} · ${x.target||'sin target'}`,date:x.completed_at||x.started_at||x.created_at,icon:Radar})),
      ...data.vulns.map(x=>({kind:'finding',title:x.title,subtitle:`${x.severity||'info'} · ${x.status||'open'}`,date:x.discovered_at||x.created_at,icon:AlertTriangle})),
      ...data.proofs.map(x=>({kind:'proof',title:x.title||x.claim||'Validación',subtitle:`${String(x.validation_level||'v0').toUpperCase()} · ${x.source||'manual'}`,date:x.updated_at||x.created_at,icon:FlaskConical})),
    ]
    return items.sort((a,b)=>new Date(b.date||0)-new Date(a.date||0)).slice(0,12)
  },[data])

  if(loading) return <div className="flex items-center justify-center h-full"><Spinner size={34}/></div>
  if(error) return <div className="p-8"><div className="card-glow text-danger">{error}</div></div>
  if(!data) return null

  const {project,summary,vulns,scans,assets,proofs,risks,metrics}=data
  const total=Math.max(1,vulns.length)
  const demonstrated=proofs.filter(p=>['v2','v3','v4'].includes(String(p.validation_level||'').toLowerCase())).length
  const avgRisk=risks.length?Math.round(risks.reduce((a,r)=>a+Number(r.residual_score||0),0)/risks.length):0

  return <div className={`artifact-page ${presentation?'artifact-presentation':''}`}>
    <div className="artifact-bg-grid"/>
    <header className="artifact-toolbar">
      <div className="flex items-center gap-2">
        <button className="btn-ghost" onClick={()=>navigate(`/reports?project_id=${projectId}`)}><ArrowLeft size={14}/> Informes</button>
        <select className="select max-w-sm" value={projectId} onChange={e=>setProjectId(e.target.value)}>
          {projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </div>
      <div className="flex items-center gap-2">
        <button className="btn-ghost" onClick={()=>load(projectId)}><RefreshCw size={14}/> Actualizar</button>
        <button className="btn-ghost" onClick={()=>window.print()}><Printer size={14}/> Imprimir</button>
        <button className="btn-primary" onClick={()=>setPresentation(v=>!v)}>
          {presentation?<Minimize2 size={14}/>:<Maximize2 size={14}/>} {presentation?'Salir':'Presentar'}
        </button>
      </div>
    </header>

    <main className="artifact-canvas">
      <section className="artifact-hero">
        <div className="artifact-hero-orb"><ShieldCheck size={26}/></div>
        <div className="min-w-0">
          <div className="artifact-eyebrow flex items-center gap-2"><Sparkles size={13}/> AUDITFABRIC · ARTIFACT INTERACTIVO</div>
          <h1>{project.name}</h1>
          <p>{project.client||'Proyecto de auditoría'} · {project.scope||'Alcance no informado'}</p>
          <div className="artifact-hero-tags">
            <span>Riesgo declarado: {project.risk_level||'—'}</span>
            <span>{scans.length} scans reales</span>
            <span>{proofs.length} validaciones</span>
            <span>{risks.length} riesgos</span>
          </div>
        </div>
        <div className="artifact-live">
          <span className="artifact-live-dot"/> datos vivos
        </div>
      </section>

      <div className="artifact-kpi-grid">
        <Kpi icon={AlertTriangle} label="Hallazgos" value={vulns.length} detail={`${summary.sev_counts?.critical||0} críticos · ${summary.sev_counts?.high||0} altos`} tone="danger" delay={0}/>
        <Kpi icon={Radar} label="Ejecuciones" value={scans.length} detail="Sólo actividad persistida" tone="accent" delay={80}/>
        <Kpi icon={Server} label="Activos" value={assets.length} detail={`${metrics.assets_without_owner||0} sin responsable`} tone="ok" delay={160}/>
        <Kpi icon={FlaskConical} label="Pruebas" value={proofs.length} detail={`${demonstrated} demostradas V2–V4`} tone="purple" delay={240}/>
        <Kpi icon={Gauge} label="Riesgo residual" value={risks.length?avgRisk:'—'} detail={risks.length?`promedio sobre ${risks.length} riesgo(s)`:'Sin riesgos registrados'} tone="warn" delay={320}/>
      </div>

      <Section eyebrow="Narrativa" title="De la superficie al riesgo" subtitle="El recorrido se ilumina únicamente cuando existe evidencia persistida." icon={Route}>
        <AttackJourney scans={scans} vulns={vulns} proofs={proofs} risks={risks} assets={assets}/>
      </Section>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Section eyebrow="Severidad" title="Pulso de hallazgos" subtitle="Distribución interactiva de los hallazgos registrados." icon={Activity}>
          <div className="space-y-3">
            {SEVERITY_ORDER.map((sev,i)=>{
              const count=summary.sev_counts?.[sev]||0
              return <button key={sev} className={`artifact-severity-row ${severity===sev?'active':''}`} onClick={()=>setSeverity(severity===sev?'all':sev)}>
                <span className={`artifact-severity-dot ${SEVERITY_META[sev].cls}`}/>
                <span className="artifact-severity-name">{SEVERITY_META[sev].label}</span>
                <span className="artifact-severity-track"><span className={`artifact-severity-fill ${SEVERITY_META[sev].cls}`} style={{width:`${pct(count,total)}%`,'--artifact-delay':`${i*90}ms`}}/></span>
                <span className="artifact-severity-count">{count}</span>
              </button>
            })}
          </div>
          {severity!=='all'&&<button className="text-xs text-accent mt-3" onClick={()=>setSeverity('all')}>Mostrar todas las severidades</button>}
        </Section>

        <Section eyebrow="Proof Engine" title="Nivel de demostración" subtitle="V0–V4 separa señales, presencia, reproducción, explotabilidad e impacto." icon={FlaskConical}>
          <div className="artifact-proof-ladder">
            {Object.entries(LEVELS).map(([level,[label,desc]],i)=>{
              const n=proofCounts[level]
              return <div key={level} className={`artifact-proof-step proof-${level} ${n?'has-data':''}`} style={{'--artifact-delay':`${i*100}ms`}}>
                <div className="artifact-proof-level">{level.toUpperCase()}</div>
                <div className="artifact-proof-copy"><b>{label}</b><span>{desc}</span></div>
                <div className="artifact-proof-count">{n}</div>
              </div>
            })}
          </div>
        </Section>
      </div>

      <Section eyebrow="Hallazgos" title="Explorar evidencia técnica" subtitle="Hallazgos registrados, descripciones contextualizadas y enlaces oficiales a NVD cuando existe un identificador CVE. La referencia no demuestra afectación." icon={Eye}>
        {!filtered.length?<EmptyMini>No hay hallazgos para el filtro seleccionado.</EmptyMini>:
        <div className="artifact-findings-grid">
          {filtered.slice(0,12).map((v,i)=><article key={v.id} className="artifact-finding" style={{'--artifact-delay':`${i*55}ms`}}>
            <div className="flex items-start justify-between gap-3">
              <SeverityBadge severity={v.severity}/>
              <span className="artifact-finding-status">{String(v.status||'open').replace('_',' ')}</span>
            </div>
            <h3>{v.title}</h3>
            <p>{String(v.description||'Sin descripción adicional.').replace(/\\*\\*([^*]+)\\*\\*/g, '$1').replace(/^#{1,4}\\s+/gm, '')}</p>
            <div className="artifact-finding-meta">
              {/^CVE-\\d{4}-\\d{4,}$/i.test(v.cve_id||'')&&
                <a href={`https://nvd.nist.gov/vuln/detail/${v.cve_id.toUpperCase()}`}
                  target="_blank" rel="noopener noreferrer" className="text-cyan-300 underline"
                  title="Consultar fuente oficial NVD; el vínculo no implica confirmación de afectación">
                  {v.cve_id.toUpperCase()} · NVD
                </a>}
              {v.cvss_score!=null&&<span>CVSS {v.cvss_score}</span>}
              {v.remediation_owner&&<span>Owner: {v.remediation_owner}</span>}
            </div>
          </article>)}
        </div>}
      </Section>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Section eyebrow="Actividad" title="Línea de tiempo" subtitle="Ejecuciones, hallazgos y validaciones ordenadas por evidencia." icon={Clock3}>
          {!timeline.length?<EmptyMini>Sin actividad persistida.</EmptyMini>:
          <div className="artifact-timeline">
            {timeline.map((x,i)=>{
              const Icon=x.icon
              return <div key={`${x.kind}-${i}`} className="artifact-timeline-row" style={{'--artifact-delay':`${i*60}ms`}}>
                <div className="artifact-timeline-icon"><Icon size={14}/></div>
                <div className="min-w-0 flex-1"><b>{x.title}</b><span>{x.subtitle}</span></div>
                <time>{fmtDate(x.date)}</time>
              </div>
            })}
          </div>}
        </Section>

        <Section eyebrow="Activos" title="Superficie observada" subtitle="Inventario consolidado durante la auditoría." icon={Target}>
          {!assets.length?<EmptyMini>No hay activos persistidos.</EmptyMini>:
          <div className="artifact-assets">
            {assets.slice(0,18).map((a,i)=><div key={a.id||i} className="artifact-asset" style={{'--artifact-delay':`${i*45}ms`}}>
              <div className="artifact-asset-icon"><Layers3 size={14}/></div>
              <div className="min-w-0"><b>{a.value||a.name||a.address||'Activo'}</b><span>{a.type||'asset'}{a.owner?` · ${a.owner}`:''}</span></div>
            </div>)}
          </div>}
        </Section>
      </div>

      <Section eyebrow="Riesgo" title="Del riesgo inherente al residual" subtitle="La lectura ejecutiva se apoya en los escenarios registrados, no en inferencias del reporte." icon={Gauge}>
        {!risks.length?<EmptyMini>No hay riesgos empresariales registrados para este proyecto.</EmptyMini>:
        <div className="artifact-risk-grid">
          {risks.slice(0,8).map((r,i)=>{
            const inherent=Number(r.inherent_score||0), residual=Number(r.residual_score||0)
            const reduction=inherent?Math.max(0,Math.round((1-residual/inherent)*100)):0
            return <div key={r.id||i} className="artifact-risk-card" style={{'--artifact-delay':`${i*70}ms`}}>
              <div className="flex items-start justify-between gap-3"><h3>{r.title}</h3><span>{reduction}% ↓</span></div>
              <p>{r.scenario||r.category||'Escenario de riesgo'}</p>
              <div className="artifact-risk-bars">
                <div><label>Inherente <b>{inherent}</b></label><span><i style={{width:`${Math.min(100,inherent*4)}%`}}/></span></div>
                <div className="residual"><label>Residual <b>{residual}</b></label><span><i style={{width:`${Math.min(100,residual*4)}%`}}/></span></div>
              </div>
            </div>
          })}
        </div>}
      </Section>

      <footer className="artifact-footer">
        <div><Sparkles size={14}/> Artifact generado desde datos persistidos de AuditFabric.</div>
        <div>El PDF sigue siendo la copia estática/auditable del mismo expediente.</div>
      </footer>
    </main>
  </div>
}

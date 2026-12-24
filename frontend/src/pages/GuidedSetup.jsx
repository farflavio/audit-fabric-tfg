import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { ai as aiApi, automation, governance, projects as projectsApi } from '../services/api'
import { Empty, PageHeader, Spinner, Toast } from '../components/ui'
import { ArrowRight, Bot, BookOpenCheck, Check, CheckCircle2, Circle, ClipboardCheck, FileSearch, FileText, Flag, FolderPlus, GitBranch, Orbit, PlayCircle, Radar, RefreshCw, Route, ShieldCheck, Sparkles, Target, Wrench } from 'lucide-react'

const JOURNEY = [
  {id:'scope',n:'01',title:'Preparar la auditoría',icon:ShieldCheck,text:'Definir objetivo, alcance, autorización y reglas de compromiso antes de tocar un activo.',route:'/projects',action:'Revisar alcance y autorización',outputs:['Alcance aprobado','RoE y ventana','Contactos y límites']},
  {id:'surface',n:'02',title:'Modelar la superficie',icon:Radar,text:'Descubrir y organizar activos, dominios, servicios, tecnologías y exposición pública.',route:'/tools',action:'Descubrir activos y exposición',outputs:['Inventario vivo','Mapa de exposición','Resultados trazables']},
  {id:'hypotheses',n:'03',title:'Plantear hipótesis',icon:Target,text:'Convertir señales técnicas en escenarios verificables y rutas de ataque con propósito.',route:'/projects',action:'Revisar el expediente',outputs:['Escenarios priorizados','Activos relacionados','Impacto esperado']},
  {id:'execute',source:'execution',n:'04',title:'Ejecutar con autorización',icon:Wrench,text:'Usar la herramienta adecuada dentro del alcance y conservar parámetros y resultados.',route:'/tools',action:'Ejecutar herramientas autorizadas',outputs:['Ejecución trazable','Salida original','Fecha y operador']},
  {id:'validate',source:'validation',n:'05',title:'Validar la evidencia',icon:FileSearch,text:'Confirmar hallazgos, descartar falsos positivos y documentar reproducción e impacto.',route:'/proof',action:'Validar evidencia',outputs:['Prueba reproducible','Impacto comprobado','Cadena de custodia']},
  {id:'attack-path',source:'attack_path',n:'06',title:'Construir rutas de ataque',icon:GitBranch,text:'Conectar debilidades para explicar cómo un atacante alcanzaría un objetivo.',route:'/risk-traceability',action:'Construir trazabilidad',outputs:['Cadena de ataque','Riesgo consolidado','Relaciones técnicas']},
  {id:'risk',source:'risk_controls',n:'07',title:'Alinear riesgo y controles',icon:BookOpenCheck,text:'Traducir evidencia a impacto de negocio y controles del framework seleccionado.',route:'/frameworks',action:'Evaluar controles',outputs:['Riesgo priorizado','Controles relacionados','Brechas del framework']},
  {id:'treatment',n:'08',title:'Remediar y verificar',icon:ClipboardCheck,text:'Asignar responsables, fechas y criterios de cierre; después comprobar la corrección.',route:'/action-plans',action:'Gestionar tratamiento',outputs:['Plan de acción','Responsables y SLA','Retest y riesgo residual']},
  {id:'closure',n:'09',title:'Informar y dar seguimiento',icon:FileText,text:'Generar entregables ejecutivos, técnicos y de cumplimiento desde una única evidencia.',route:'/reports',action:'Generar entregables',outputs:['Informe vivo','Estado de remediación','Cierre verificable']},
]

function Step({phase,active,projectId,index}) {
  const Icon=phase.icon
  const destination=phase.id==='scope'?`/projects/${projectId}?edit=roe&return=setup`:phase.id==='hypotheses'?`/projects/${projectId}`:`${phase.route}?project_id=${projectId}`
  return <article style={{'--journey-delay':`${index*70}ms`}} className={`journey-card rounded-xl border p-4 ${active?'journey-active border-accent bg-accent-glow':phase.ready?'journey-done border-ok/40 bg-ok-glow':'border-bg-700 bg-bg-900'}`}>
    <div className="flex items-start gap-3"><div className={`journey-icon flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border bg-bg-950 ${phase.ready?'border-ok text-ok':active?'border-accent text-accent':'border-bg-600 text-slate-500'}`}>{phase.ready?<Check size={17}/>:<Icon size={17}/>}</div>
      <div className="min-w-0 flex-1"><div className="flex flex-wrap items-center gap-2"><span className="font-mono text-[10px] text-slate-500">FASE {phase.n}</span>{active&&<span className="badge-info">Siguiente acción</span>}{phase.ready&&<span className="badge-low">Con evidencia</span>}</div>
        <h3 className="mt-1 text-sm font-semibold text-slate-100">{phase.title}</h3><p className="mt-1 text-xs leading-relaxed text-slate-400">{phase.text}</p>
        <div className="mt-3 rounded-lg border border-bg-700 bg-bg-950/60 px-3 py-2 text-xs text-slate-400"><b className="text-slate-300">Estado real:</b> {phase.detail||'Aún no hay evidencia suficiente.'}</div>
        <div className="mt-3 flex flex-wrap gap-1">{phase.outputs.map(x=><span key={x} className="rounded-full bg-bg-800 px-2 py-1 text-[10px] text-slate-500">{x}</span>)}</div>
        <Link to={destination} className={`${active?'btn-primary':'btn-ghost'} mt-4 inline-flex items-center gap-2 text-xs`}>{phase.action}<ArrowRight size={13}/></Link>
      </div></div>
  </article>
}

export default function GuidedSetup() {
  const [searchParams] = useSearchParams()
  const [projects,setProjects]=useState([]),[projectId,setProjectId]=useState(()=>searchParams.get('project_id')||localStorage.getItem('sp_active_project')||'')
  const [dossier,setDossier]=useState(null),[loading,setLoading]=useState(true),[refreshing,setRefreshing]=useState(false),[toast,setToast]=useState(null)
  const [pentestMode,setPentestMode]=useState('assisted'),[pentestPlan,setPentestPlan]=useState(null),[planning,setPlanning]=useState(false)
  const [delegatedRunning,setDelegatedRunning]=useState(false),[delegatedResult,setDelegatedResult]=useState(null),[delegatedProgress,setDelegatedProgress]=useState(null)
  const [delegatedToolCatalog,setDelegatedToolCatalog]=useState({}),[delegatedSelectedTools,setDelegatedSelectedTools]=useState([])
  useEffect(()=>{projectsApi.list().then(xs=>{setProjects(xs);setProjectId(id=>xs.some(x=>x.id===id)?id:(xs[0]?.id||''))}).catch(e=>setToast({msg:e.message,type:'error'})).finally(()=>setLoading(false))},[])
  useEffect(()=>{automation.tools().then(data=>setDelegatedToolCatalog(data||{})).catch(()=>setDelegatedToolCatalog({}))},[])
  const load=async id=>{if(!id)return;setRefreshing(true);try{setDossier(await governance.dossier(id));localStorage.setItem('sp_active_project',id)}catch(e){setToast({msg:e.message,type:'error'})}finally{setRefreshing(false)}}
  useEffect(()=>{setPentestPlan(null);setDelegatedResult(null);setDelegatedProgress(null);setDelegatedSelectedTools([]);load(projectId)},[projectId])
  const generatePentestPlan=async()=>{
    if(!projectId)return
    setPlanning(true)
    try{
      const r=await aiApi.pentestPlan({project_id:projectId,mode:pentestMode})
      setPentestPlan(r.plan)
      setDelegatedSelectedTools(r.plan?.execution_draft?.tools||[])
    }catch(e){setToast({msg:e.message||'No se pudo generar el plan de pentest',type:'error'})}
    finally{setPlanning(false)}
  }
  const approveAndRunDelegated=async()=>{
    const draft=pentestPlan?.execution_draft
    if(!draft?.ready||!draft?.target||!delegatedSelectedTools.length){
      setToast({msg:'El plan delegado todavía no está listo para ejecutar. Revisá RoE, objetivo y herramientas.',type:'error'})
      return
    }
    setDelegatedRunning(true);setDelegatedResult(null);setDelegatedProgress(null)
    let stopPolling=false
    try{
      const activeProject=projects.find(p=>p.id===projectId)
      const job=await automation.createJob({
        project_id:projectId,
        name:`Pentest delegado IA · ${activeProject?.name||'AuditFabric'}`,
        description:'Plan preparado por IA y aprobado manualmente desde la Ruta de auditoría.',
        target_type:draft.target_type||'host',
        target_value:draft.target,
        preset:draft.preset||'external_baseline',
        frequency:'once',
        day_of_month:1,
        day_of_week:1,
        time_of_day:'00:00',
        timezone:'UTC',
        selected_tools:delegatedSelectedTools,
        report_type:'full',
        recipient_emails:[],
        cc_emails:[],
        bcc_emails:[],
        enabled:false,
        send_email:false,
        attach_pdf:true,
        subject_template:'AuditFabric | Pentest delegado IA | {status}',
        notes:'Aprobación humana explícita desde Ruta de auditoría. Revalidación de alcance/RoE por herramienta.',
      })

      const runPromise=automation.runJob(job.id)
      const pollPromise=(async()=>{
        while(!stopPolling){
          try{
            const runs=await automation.runs(job.id)
            const current=runs?.[0]
            if(current)setDelegatedProgress(current)
            if(current?.status&&current.status!=='running')break
          }catch{}
          await new Promise(resolve=>setTimeout(resolve,1000))
        }
      })()

      const result=await runPromise
      stopPolling=true
      try{await pollPromise}catch{}
      try{
        const finalRuns=await automation.runs(job.id)
        if(finalRuns?.[0])setDelegatedProgress(finalRuns[0])
      }catch{}
      setDelegatedResult({...result,job_id:job.id})
      await load(projectId)
      setToast({msg:result?.ok?'Plan delegado ejecutado y registrado.':'La ejecución terminó con observaciones. Revisá el detalle.',type:result?.ok?'ok':'error'})
    }catch(e){
      stopPolling=true
      setToast({msg:e.message||'No se pudo ejecutar el plan delegado',type:'error'})
    }finally{setDelegatedRunning(false)}
  }
  const toggleDelegatedTool=(tool)=>{
    if(delegatedRunning)return
    setDelegatedSelectedTools(current=>current.includes(tool)?current.filter(x=>x!==tool):[...current,tool])
  }
  const journey=useMemo(()=>JOURNEY.map(p=>{const s=dossier?.stages?.find(x=>x.id===(p.source||p.id));return{...p,ready:Boolean(s?.ready),detail:s?.detail}}),[dossier])
  const delegatedLive=delegatedProgress?.result_data?.progress||null
  const delegatedResults=delegatedProgress?.tools_executed||delegatedProgress?.result_data?.results||[]
  const delegatedTools=delegatedSelectedTools
  const delegatedPct=delegatedLive?.total?Math.round(((delegatedLive.done||0)/delegatedLive.total)*100):(delegatedResult?.ok?100:0)
  const nextIndex=journey.findIndex(p=>!p.ready),next=journey[nextIndex],counts=dossier?.counts||{},vulns=dossier?.vulnerabilities||{}
  const nextDestination=next?.id==='scope'?`/projects/${projectId}?edit=roe&return=setup`:next?.id==='hypotheses'?`/projects/${projectId}`:`${next?.route}?project_id=${projectId}`
  if(loading)return <div className="flex h-full items-center justify-center"><Spinner size={32}/></div>
  if(!projects.length)return <div className="p-6"><PageHeader title="Ruta de auditoría" subtitle="De la autorización al informe y seguimiento"/><div className="card-glow text-center"><Empty message="Todavía no hay una auditoría" icon={FolderPlus}/><p className="mb-4 text-sm text-slate-500">El asistente te pedirá estrategia, alcance y autorización, y dejará preparado el primer paso.</p><Link to="/projects?new=1" className="btn-primary inline-flex items-center gap-2">Crear primera auditoría<ArrowRight size={15}/></Link></div></div>
  return <div className="space-y-5 p-4 md:p-6 animate-fade-in">
    <PageHeader title="AuditFabric" subtitle="Auditoría ofensiva guiada, evidencia verificable y seguimiento de riesgos en un mismo expediente." action={<button className="btn-ghost flex items-center gap-2 text-xs" onClick={()=>load(projectId)} disabled={refreshing}><RefreshCw size={14} className={refreshing?'animate-spin':''}/>Actualizar estado</button>}/>
    <section className="grid grid-cols-1 gap-3 lg:grid-cols-2">
      <Link to="/projects?new=1" className="group rounded-xl border border-accent bg-accent-glow p-5 hover:bg-bg-800">
        <div className="flex items-start gap-3"><div className="rounded-lg bg-bg-950 p-2 text-accent"><FolderPlus size={20}/></div><div><div className="text-[10px] font-semibold uppercase tracking-[.18em] text-accent">Empezar desde cero</div><h2 className="mt-1 text-lg font-bold text-slate-100">Nueva auditoría</h2><p className="mt-1 text-sm text-slate-400">Crea el expediente, define el tipo de evaluación, alcance, autorización y estrategia inicial.</p><span className="mt-3 inline-flex items-center gap-2 text-xs font-medium text-accent">Configurar auditoría <ArrowRight size={13}/></span></div></div>
      </Link>
      <div className="rounded-xl border border-bg-700 bg-bg-900 p-5">
        <div className="flex items-start gap-3"><div className="rounded-lg bg-bg-950 p-2 text-slate-300"><Route size={20}/></div><div className="min-w-0 flex-1"><div className="text-[10px] font-semibold uppercase tracking-[.18em] text-slate-500">Retomar trabajo existente</div><h2 className="mt-1 text-lg font-bold text-slate-100">Abrir un proyecto</h2><p className="mt-1 text-sm text-slate-400">Selecciona un expediente y AuditFabric calculará dónde estás y qué conviene hacer después.</p><select className="select mt-3" value={projectId} onChange={e=>{setDossier(null);setProjectId(e.target.value)}}>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select><div className="mt-2 flex items-center gap-2 text-xs text-slate-500">{refreshing&&<RefreshCw size={12} className="animate-spin text-accent"/>}{refreshing?'Actualizando expediente…':dossier?.project?.name?`Proyecto activo: ${dossier.project.name}`:'Seleccioná un proyecto para comenzar'}</div></div></div>
      </div>
    </section>
    <section className="card-glow"><div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center"><div><div className="flex items-center gap-2 font-mono text-xs uppercase tracking-wider text-accent"><Route size={14}/>Expediente operativo</div><h2 className="mt-2 text-xl font-bold text-slate-100">{dossier?.project?.name||'Cargando…'}</h2><p className="mt-1 max-w-3xl text-sm text-slate-400">Autorización → activo → herramienta → evidencia → hallazgo → riesgo → control → remediación → informe.</p></div><div className="rounded-lg border border-bg-700 bg-bg-950 px-4 py-3 text-right"><div className="text-[10px] uppercase tracking-wider text-slate-500">Estado del expediente</div><div className="mt-1 text-sm font-medium text-slate-200">{dossier?.project?.status||'Consultando'}</div></div></div>
      <div className="mt-5 grid grid-cols-2 gap-3 lg:grid-cols-5"><Metric accent value={`${dossier?.progress||0}%`} label="avance verificable"/><Metric value={counts.assets||0} label="activos"/><Metric value={counts.scans||0} label="ejecuciones"/><Metric warn value={vulns.open||0} label="hallazgos abiertos"/><Metric value={counts.soa_controls||0} label="controles evaluados"/></div></section>
    <section className="agent-console rounded-2xl border border-accent/40 bg-bg-900 p-5">
      <div className="agent-grid" aria-hidden="true"/>
      <div className="relative z-10">
        <div className="flex flex-col gap-4 xl:flex-row xl:items-start xl:justify-between">
          <div className="flex items-start gap-3">
            <div className="agent-orb flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-accent bg-accent-glow text-accent"><Bot size={21}/></div>
            <div>
              <div className="flex flex-wrap items-center gap-2"><span className="badge-info"><Sparkles size={11}/> Orquestación IA</span><span className="text-[10px] uppercase tracking-[.18em] text-slate-500">supervisada por RoE</span></div>
              <h2 className="mt-2 text-lg font-bold text-slate-100">Pentest asistido o delegado por IA</h2>
              <p className="mt-1 max-w-3xl text-sm leading-relaxed text-slate-400">En modo Asistido, la IA te guía paso a paso y vos ejecutás cada acción. En modo Delegado supervisado, la IA prepara objetivo, herramientas y secuencia completa; queda esperando tu aprobación y recién entonces AuditFabric ejecuta automáticamente lo permitido por el RoE.</p>
            </div>
          </div>
          <div className="flex shrink-0 flex-col gap-2 sm:flex-row">
            <button onClick={()=>setPentestMode('assisted')} className={`${pentestMode==='assisted'?'btn-primary':'btn-ghost'} inline-flex items-center justify-center gap-2 text-xs`}><ShieldCheck size={14}/> Asistido</button>
            <button onClick={()=>setPentestMode('delegated')} className={`${pentestMode==='delegated'?'btn-primary':'btn-ghost'} inline-flex items-center justify-center gap-2 text-xs`}><Orbit size={14}/> Delegado supervisado</button>
          </div>
        </div>
        <div className="mt-4 flex flex-col gap-3 rounded-xl border border-bg-700 bg-bg-950/70 p-4 md:flex-row md:items-center md:justify-between">
          <div><div className="text-xs font-semibold text-slate-200">{pentestMode==='assisted'?'Modo guiado: la IA explica el siguiente paso y vos ejecutás manualmente cada herramienta.':'Modo delegado: la IA arma el plan completo, espera una aprobación única y luego ejecuta automáticamente las herramientas permitidas.'}</div><div className="mt-1 text-[11px] text-slate-500">Nunca amplía alcance ni cambia el RoE. Cada herramienta se revalida contra las políticas antes de ejecutarse.</div></div>
          <button onClick={generatePentestPlan} disabled={planning||!projectId} className="btn-primary inline-flex items-center justify-center gap-2 text-xs">{planning?<Spinner size={13}/>:<PlayCircle size={14}/>} {planning?'Analizando expediente…':'Generar plan IA'}</button>
        </div>
        {pentestPlan&&<div className="mt-4 agent-plan rounded-xl border border-bg-700 bg-bg-950/75 p-4">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-bg-700 pb-3">
            <div><div className="text-sm font-semibold text-slate-100">{pentestPlan.mode_label} · {pentestPlan.provider}</div><div className="mt-1 text-xs text-slate-500">{pentestPlan.narrative||'Plan generado desde activos, scans, hallazgos, Proof Engine y RoE persistidos.'}</div></div>
            <span className={pentestPlan.roe_ready?'badge-low':'badge-high'}>{pentestPlan.roe_ready?'RoE listo':'RoE incompleto'}</span>
          </div>
          {pentestPlan.blockers?.length>0&&<div className="mt-3 rounded-lg border border-warn/40 bg-warn-glow p-3"><div className="text-xs font-semibold text-warn">Bloqueos antes de delegar</div><div className="mt-1 text-[11px] text-slate-400">{pentestPlan.blockers.join(' · ')}</div></div>}
          {pentestMode==='delegated'&&pentestPlan.execution_draft&&<div className="mt-3 rounded-xl border border-accent/30 bg-accent-glow p-4">
            <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
              <div>
                <div className="flex flex-wrap items-center gap-2"><span className="badge-info">Plan delegado preparado</span>{pentestPlan.execution_draft.ready?<span className="badge-low">Listo para aprobación</span>:<span className="badge-high">No ejecutable todavía</span>}</div>
                <div className="mt-2 text-sm font-semibold text-slate-100">{pentestPlan.execution_draft.target||'Sin objetivo disponible'}</div>
                <div className="mt-1 text-xs text-slate-400">Herramientas seleccionadas: {delegatedSelectedTools.join(' → ')||'No hay herramientas seleccionadas'}</div>
                <div className="mt-2 text-[11px] leading-relaxed text-slate-500">{pentestPlan.execution_draft.policy}</div>
                <div className="mt-3 rounded-lg border border-bg-700 bg-bg-950/70 p-3">
                  <div className="text-[10px] font-semibold uppercase tracking-[.16em] text-slate-500">¿En qué se basa la selección inicial?</div>
                  <div className="mt-2 flex flex-wrap gap-1">{(pentestPlan.execution_draft.selection_basis||[]).map(x=><span key={x} className="rounded-full bg-bg-800 px-2 py-1 text-[10px] text-slate-400">{x}</span>)}</div>
                  <div className="mt-3 space-y-1">{Object.entries(pentestPlan.execution_draft.tool_reasons||{}).map(([tool,reason])=><div key={tool} className="text-[11px] leading-relaxed text-slate-500"><span className="font-mono text-accent">{tool}</span>: {reason}</div>)}</div>
                </div>
              </div>
              <button onClick={approveAndRunDelegated} disabled={delegatedRunning||!pentestPlan.execution_draft.ready||!delegatedSelectedTools.length} className="btn-primary inline-flex shrink-0 items-center justify-center gap-2 text-xs">{delegatedRunning?<Spinner size={13}/>:<PlayCircle size={14}/>} {delegatedRunning?'Ejecutando plan…':'Aprobar y ejecutar plan'}</button>
            </div>
            <div className="mt-4 rounded-xl border border-bg-700 bg-bg-950/75 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-slate-200">Editar herramientas antes de aprobar</div>
                  <div className="mt-1 text-[11px] text-slate-500">La IA propone un conjunto inicial, pero podés agregar o quitar herramientas soportadas por el executor. Todas se vuelven a validar contra el RoE al ejecutarse.</div>
                </div>
                <div className="text-[10px] font-mono text-accent">{delegatedSelectedTools.length} seleccionadas</div>
              </div>
              <div className="mt-3 grid gap-2 md:grid-cols-2 xl:grid-cols-3">
                {Object.entries(delegatedToolCatalog).map(([tool,meta])=>{
                  const checked=delegatedSelectedTools.includes(tool)
                  const suggested=(pentestPlan.execution_draft.tools||[]).includes(tool)
                  return <button type="button" key={tool} disabled={!meta.available||delegatedRunning} onClick={()=>toggleDelegatedTool(tool)} className={`text-left rounded-lg border p-3 transition-all ${checked?'border-accent bg-accent-glow':'border-bg-700 bg-bg-900'} ${!meta.available?'opacity-40 cursor-not-allowed':'hover:border-accent/50'}`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-slate-200">{tool}</span>
                      <div className="flex gap-1">{suggested&&<span className="badge-info">IA</span>}{meta.requires_explicit_approval&&<span className="badge-high">sensible</span>}</div>
                    </div>
                    <div className="mt-1 text-[10px] text-slate-500">{meta.desc}</div>
                    <div className="mt-2 flex items-center justify-between text-[10px]"><span className="text-slate-600">{meta.category}</span><span className={checked?'text-accent':'text-slate-600'}>{checked?'incluida':'agregar'}</span></div>
                  </button>
                })}
              </div>
            </div>
            {(delegatedRunning||delegatedProgress)&&<div className="mt-4 rounded-xl border border-bg-700 bg-bg-950/80 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-xs font-semibold text-slate-200">{delegatedLive?.state==='completed'?'Plan finalizado':delegatedLive?.tool?`Ejecutando: ${delegatedLive.tool}`:'Preparando ejecución delegada'}</div>
                  <div className="mt-1 text-[11px] text-slate-500">{delegatedLive?.message||delegatedProgress?.summary||'Creando job y preparando validaciones de alcance/RoE…'}</div>
                </div>
                <div className="font-mono text-xs text-accent">{delegatedLive?.done||0}/{delegatedLive?.total||delegatedTools.length||0} · {delegatedPct}%</div>
              </div>
              <div className="mt-3 h-2 overflow-hidden rounded-full border border-bg-700 bg-bg-900">
                <div className="delegated-progress-fill h-full rounded-full" style={{width:`${delegatedPct}%`}}/>
              </div>
              <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                {delegatedTools.map((tool,idx)=>{
                  const result=delegatedResults.find(x=>x.tool===tool)
                  const isCurrent=delegatedLive?.tool===tool&&delegatedLive?.state==='running'
                  const status=result?.status|| (isCurrent?'running':'pending')
                  const cls=status==='blocked'?'border-warn/40 bg-warn-glow':status==='skipped'?'border-bg-600 bg-bg-900':status==='failed'||status==='error'||status==='timeout'?'border-danger/40 bg-danger-glow':status==='pending'?'border-bg-700 bg-bg-900':'border-ok/40 bg-ok-glow'
                  return <div key={tool+idx} className={`delegated-tool-step rounded-lg border p-3 ${cls}`}>
                    <div className="flex items-center justify-between gap-2"><span className="text-xs font-semibold text-slate-200">{tool}</span><span className="text-[10px] uppercase tracking-wider text-slate-500">{status}</span></div>
                    {result?.summary&&<div className="mt-1 line-clamp-2 text-[10px] leading-relaxed text-slate-500">{result.summary}</div>}
                    {isCurrent&&<div className="mt-2 flex items-center gap-2 text-[10px] text-accent"><Spinner size={11}/> En ejecución</div>}
                  </div>
                })}
              </div>
            </div>}
            {delegatedResult&&<div className={`mt-3 rounded-lg border p-3 text-xs ${delegatedResult.ok?'border-ok/40 bg-ok-glow text-ok':'border-danger/40 bg-danger-glow text-danger'}`}>
              <div className="font-semibold">{delegatedResult.ok?'Ejecución delegada completada':'Ejecución delegada con observaciones'}</div>
              <div className="mt-1 text-slate-400">Job: {delegatedResult.job_id}{delegatedResult.run_id?` · Run: ${delegatedResult.run_id}`:''}</div>
              <Link to="/automation" className="mt-2 inline-flex items-center gap-1 text-accent">Ver ejecución y resultados <ArrowRight size={11}/></Link>
            </div>}
          </div>}
          <div className="mt-3 grid gap-2 lg:grid-cols-2">{pentestPlan.steps?.map((step,i)=><Link key={step.stage+step.title} to={`${step.route}?project_id=${projectId}`} style={{'--agent-step-delay':`${i*75}ms`}} className="agent-step rounded-lg border border-bg-700 bg-bg-900 p-3 hover:border-accent/50">
            <div className="flex items-start gap-3"><div className="agent-step-index">{String(i+1).padStart(2,'0')}</div><div className="min-w-0 flex-1"><div className="flex flex-wrap items-center gap-2"><span className="text-xs font-semibold text-slate-200">{step.title}</span>{step.tool&&<span className="badge-info">{step.tool}</span>}{pentestMode==='delegated'&&step.auto_eligible&&<span className="badge-low">incluido en ejecución</span>}{pentestMode==='assisted'&&<span className="badge-info">guiado</span>}{step.approval_required&&pentestMode==='delegated'&&<span className="badge-high">revisión previa</span>}</div><p className="mt-1 text-[11px] leading-relaxed text-slate-500">{step.reason}</p><div className="mt-2 flex items-center gap-1 text-[10px] text-accent">Abrir etapa <ArrowRight size={11}/></div></div></div>
          </Link>)}</div>
        </div>}
      </div>
    </section>
    {next&&<section className="rounded-xl border border-accent bg-accent-glow p-5">
      <div className="flex flex-col justify-between gap-4 md:flex-row md:items-start"><div className="flex items-start gap-3"><div className="rounded-lg bg-bg-950 p-2 text-accent"><Flag size={18}/></div><div><div className="text-[10px] font-semibold uppercase tracking-[.18em] text-accent">Recomendación para este proyecto</div><h2 className="mt-1 text-lg font-bold text-slate-100">{next.title}</h2></div></div><Link to={nextDestination} className="btn-primary inline-flex shrink-0 items-center justify-center gap-2">{next.action}<ArrowRight size={15}/></Link></div>
      <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-3">
        <Explanation title="¿En qué se basa?" text={next.detail||'AuditFabric no encontró todavía evidencia persistida que complete esta fase.'}/>
        <Explanation title="¿Por qué sigue esto?" text={next.text}/>
        <Explanation title="¿Cómo avanzar?" text={`Pulsa “${next.action}”. El sistema abrirá el proyecto correcto; registra ${next.outputs.join(', ').toLowerCase()} y vuelve aquí.`}/>
      </div>
    </section>}
    <section className="journey-shell"><div className="mb-3 flex flex-col justify-between gap-1 sm:flex-row sm:items-center"><h2 className="section-title"><Route size={17} className="text-accent"/>Recorrido completo</h2><span className="text-xs text-slate-500">El avance se calcula con datos reales, no con marcas manuales.</span></div><div className="journey-progress mb-4"><div className="journey-progress-fill" style={{width:`${dossier?.progress||0}%`}}/><div className="journey-progress-beam"/></div><div className="grid grid-cols-1 gap-3 xl:grid-cols-3">{journey.map((p,i)=><Step key={p.id} phase={p} active={i===nextIndex} projectId={projectId} index={i}/>)}</div></section>
    <section className="grid grid-cols-1 gap-3 md:grid-cols-3"><Legend icon={Circle} title="Pendiente" text="Aún no existe evidencia suficiente para completar la etapa."/><Legend active icon={Flag} title="Acción recomendada" text="Es la siguiente actividad que aporta trazabilidad."/><Legend done icon={CheckCircle2} title="Con evidencia" text="Los datos persistidos respaldan el avance."/></section>{toast&&<Toast msg={toast.msg} type={toast.type} onClose={()=>setToast(null)}/>} 
  </div>
}

function Metric({value,label,accent,warn}){return <div className={`rounded-lg border p-3 ${accent?'border-accent bg-accent-glow':'border-bg-700 bg-bg-950'}`}><div className={`text-xl font-bold font-mono ${accent?'text-accent':warn?'text-warn':'text-slate-100'}`}>{value}</div><div className="text-xs text-slate-500">{label}</div></div>}
function Legend({icon:Icon,title,text,active,done}){return <div className={`rounded-xl border p-4 ${active?'border-accent bg-accent-glow':done?'border-ok/40 bg-ok-glow':'border-bg-700 bg-bg-900'}`}><div className="flex items-center gap-2 text-sm font-semibold text-slate-200"><Icon size={14} className={active?'text-accent':done?'text-ok':'text-slate-500'}/>{title}</div><p className="mt-2 text-xs text-slate-500">{text}</p></div>}
function Explanation({title,text}){return <div className="rounded-lg border border-bg-700 bg-bg-950/70 p-3"><div className="text-xs font-semibold text-slate-200">{title}</div><p className="mt-1 text-xs leading-relaxed text-slate-400">{text}</p></div>}

import { useEffect, useState } from 'react'
import { useParams, useNavigate, useSearchParams } from 'react-router-dom'
import {
  projects as projectsApi, vulns as vulnsApi,
  scans as scansApi, alerts as alertsApi, governance,
  notes as notesApi, assets as assetsApi, evidence as evidenceApi, ai, roe as roeApi, frameworks as frameworksApi
} from '../services/api'
import { SeverityBadge, StatusBadge, StatCard, Spinner, Toast, Modal, Empty } from '../components/ui'
import {
  ArrowLeft, ShieldAlert, Radar, Bell, FileText, Plus,
  Download, Bot, Loader2, Server, Pencil, Trash2, ClipboardCheck, Target, Eye, Shield,
  ArrowRight, CheckCircle2, BookOpenCheck
} from 'lucide-react'
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell
} from 'recharts'
import { SEVERITY_COLOR } from '../components/ui'

const STAGE_ROUTE = {surface:'/tools',execution:'/scans',validation:'/proof',risk_controls:'/frameworks',treatment:'/action-plans'}
const safeJson = value => { try { return JSON.parse(value) } catch { return null } }
const METHODOLOGY_OPTIONS = ['PTES','OWASP WSTG + ASVS','NIST SP 800-115','OSSTMM','MITRE ATT&CK','PTES + OWASP WSTG + ASVS','PTES + NIST SP 800-115 + CIS Controls','PTES + MITRE ATT&CK + CIS Controls','PTES + OWASP WSTG + MITRE ATT&CK']

// Lazy import jsPDF to avoid SSR issues
async function exportPDF(project, vulnsList, scansList, dashData, aiNarrative) {
  const { jsPDF } = await import('jspdf')
  const { default: autoTable } = await import('jspdf-autotable')

  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' })
  const W = doc.internal.pageSize.getWidth()

  // Cover
  doc.setFillColor(7, 11, 18)
  doc.rect(0, 0, W, 297, 'F')

  doc.setTextColor(0, 212, 255)
  doc.setFontSize(28)
  doc.setFont('helvetica', 'bold')
  doc.text('AUDITFABRIC', W / 2, 60, { align: 'center' })

  doc.setTextColor(200, 210, 220)
  doc.setFontSize(16)
  doc.text('Reporte de Pentest', W / 2, 75, { align: 'center' })

  doc.setFontSize(22)
  doc.setTextColor(255, 255, 255)
  doc.text(project.name, W / 2, 100, { align: 'center' })

  doc.setFontSize(12)
  doc.setTextColor(150, 160, 170)
  if (project.client) doc.text(`Cliente: ${project.client}`, W / 2, 115, { align: 'center' })
  doc.text(`Fecha: ${new Date().toLocaleDateString('es-AR')}`, W / 2, 125, { align: 'center' })

  // Severity summary boxes
  const sevs = [
    { label: 'CRÍTICAS', count: dashData?.vulnerabilities_by_severity?.critical || 0, color: [255, 59, 92] },
    { label: 'ALTAS',    count: dashData?.vulnerabilities_by_severity?.high     || 0, color: [255, 179, 0] },
    { label: 'MEDIAS',   count: dashData?.vulnerabilities_by_severity?.medium   || 0, color: [156, 111, 255] },
    { label: 'BAJAS',    count: dashData?.vulnerabilities_by_severity?.low      || 0, color: [0, 230, 118] },
  ]
  sevs.forEach((s, i) => {
    const x = 15 + i * 45
    doc.setFillColor(...s.color)
    doc.roundedRect(x, 150, 40, 30, 3, 3, 'F')
    doc.setTextColor(10, 15, 25)
    doc.setFontSize(20)
    doc.setFont('helvetica', 'bold')
    doc.text(String(s.count), x + 20, 167, { align: 'center' })
    doc.setFontSize(8)
    doc.text(s.label, x + 20, 175, { align: 'center' })
  })

  doc.addPage()
  doc.setFillColor(13, 17, 23)
  doc.rect(0, 0, W, 297, 'F')

  // Executive summary
  doc.setTextColor(0, 212, 255)
  doc.setFontSize(14)
  doc.setFont('helvetica', 'bold')
  doc.text('RESUMEN EJECUTIVO', 15, 20)
  doc.setDrawColor(0, 212, 255)
  doc.line(15, 23, W - 15, 23)

  const narrative = aiNarrative || `Este reporte documenta los hallazgos del pentest realizado sobre ${project.name}. ` +
    `Se identificaron ${vulnsList.length} vulnerabilidades en total, de las cuales ` +
    `${dashData?.vulnerabilities_by_severity?.critical || 0} son críticas y requieren atención inmediata.`

  doc.setTextColor(200, 210, 220)
  doc.setFontSize(10)
  doc.setFont('helvetica', 'normal')
  const lines = doc.splitTextToSize(narrative, W - 30)
  doc.text(lines, 15, 32)

  // Vulnerabilities table
  const yStart = 32 + lines.length * 5 + 10
  doc.setTextColor(0, 212, 255)
  doc.setFontSize(14)
  doc.setFont('helvetica', 'bold')
  doc.text('VULNERABILIDADES', 15, yStart)
  doc.line(15, yStart + 3, W - 15, yStart + 3)

  if (vulnsList.length > 0) {
    autoTable(doc, {
      startY: yStart + 8,
      head: [['Título', 'Severidad', 'CVSS', 'CVE', 'Estado']],
      body: vulnsList.map(v => [
        v.title, v.severity.toUpperCase(), v.cvss_score || '—', v.cve_id || '—', v.status
      ]),
      theme: 'grid',
      styles: { fontSize: 8, textColor: [200, 210, 220], fillColor: [19, 26, 36] },
      headStyles: { fillColor: [0, 100, 130], textColor: [255, 255, 255], fontStyle: 'bold' },
      alternateRowStyles: { fillColor: [13, 17, 23] },
      columnStyles: {
        1: { fontStyle: 'bold', textColor: [255, 59, 92] },
        2: { textColor: [0, 212, 255] },
        3: { textColor: [0, 212, 255] },
      },
      margin: { left: 15, right: 15 },
    })
  }

  // Scans table on new page if needed
  const visibleScans = scansList.filter(s => !(s.status === 'pending' && s.config?.recommended))

  if (visibleScans.length > 0) {
    doc.addPage()
    doc.setFillColor(13, 17, 23)
    doc.rect(0, 0, W, 297, 'F')

    doc.setTextColor(0, 212, 255)
    doc.setFontSize(14)
    doc.setFont('helvetica', 'bold')
    doc.text('SCANS REALIZADOS', 15, 20)
    doc.line(15, 23, W - 15, 23)

    autoTable(doc, {
      startY: 28,
      head: [['Nombre', 'Tipo', 'Target', 'Estado']],
      body: visibleScans.map(s => [s.name, s.type, s.target, s.status]),
      theme: 'grid',
      styles: { fontSize: 8, textColor: [200, 210, 220], fillColor: [19, 26, 36] },
      headStyles: { fillColor: [0, 100, 130], textColor: [255, 255, 255], fontStyle: 'bold' },
      alternateRowStyles: { fillColor: [13, 17, 23] },
      margin: { left: 15, right: 15 },
    })
  }

  // Footer on all pages
  const totalPages = doc.internal.getNumberOfPages()
  for (let i = 1; i <= totalPages; i++) {
    doc.setPage(i)
    doc.setFontSize(8)
    doc.setTextColor(80, 90, 100)
    doc.text(`AuditFabric · Confidencial · Página ${i} de ${totalPages}`, W / 2, 290, { align: 'center' })
  }

  doc.save(`auditfabric_${project.name.replace(/\s+/g, '_')}_${new Date().toISOString().slice(0,10)}.pdf`)
}

function buildDefensivePlan(vulnsList) {
  const actions = []
  const hasWeakCreds = vulnsList.some(v => /credenciales|hydra|brute force/i.test(`${v.title} ${v.description || ''}`))
  const hasWeb = vulnsList.some(v => /\[nuclei\]|\[web\]|xss|sql|owasp|http|https/i.test(`${v.title} ${v.description || ''}`))
  const hasExposure = vulnsList.some(v => /puerto|servicio expuesto|smb|rdp|redis|mongodb|elasticsearch/i.test(`${v.title} ${v.description || ''}`))
  const critical = vulnsList.filter(v => v.severity === 'critical').length
  const high = vulnsList.filter(v => v.severity === 'high').length

  if (critical > 0) {
    actions.push({
      priority: 'P1',
      title: 'Contención inmediata de hallazgos críticos',
      detail: `Hay ${critical} hallazgo(s) crítico(s). Reducir exposición, aplicar mitigación temporal y priorizar retest en la misma ventana operativa.`,
    })
  }
  if (hasWeakCreds) {
    actions.push({
      priority: 'P1',
      title: 'Endurecimiento de autenticación',
      detail: 'Rotar credenciales, habilitar MFA, aplicar lockout y revisar cuentas con acceso remoto expuesto.',
    })
  }
  if (hasExposure) {
    actions.push({
      priority: 'P1',
      title: 'Reducción de superficie de ataque',
      detail: 'Cerrar puertos no esenciales, restringir por ACL/firewall y segmentar activos accesibles desde redes no confiables.',
    })
  }
  if (hasWeb) {
    actions.push({
      priority: 'P2',
      title: 'Cobertura de aplicación y perímetro web',
      detail: 'Corregir configuración insegura, reforzar validación de entrada, revisar WAF/CDN y desplegar detecciones orientadas a explotación web.',
    })
  }
  actions.push({
    priority: 'P2',
    title: 'Detección y logging',
    detail: `Alinear alertas con los ${critical + high} hallazgos de severidad alta/crítica: autenticación, escaneo agresivo, explotación web y movimiento lateral.`,
  })
  actions.push({
    priority: 'P3',
    title: 'Ronda de retest y cierre',
    detail: 'Definir responsables por hallazgo, fecha objetivo y criterio de aceptación para validar cierre técnico y residual.',
  })
  return actions
}

function GuideBox({ title, items = [] }) {
  return <div className="rounded-lg border border-bg-700 bg-bg-950/70 p-3"><div className="text-xs font-semibold text-slate-200">{title}</div><div className="mt-2 space-y-1">{(items||[]).map((item,index)=><div key={`${index}-${item}`} className="flex items-start gap-2 text-xs leading-relaxed text-slate-400"><span className="mt-1 text-accent">•</span><span>{item}</span></div>)}</div></div>
}

export default function ProjectDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  const [project, setProject]   = useState(null)
  const [dash, setDash]         = useState(null)
  const [vulnsList, setVulns]   = useState([])
  const [scansList, setScans]   = useState([])
  const [alertsList, setAlerts] = useState([])
  const [notesList, setNotes]   = useState([])
  const [assetsList, setAssets] = useState([])
  const [evidenceList, setEvidence] = useState([])
  const [retestsList, setRetests] = useState([])
  const [roeReadiness, setRoeReadiness] = useState(null)
  const [attackChain, setAttackChain] = useState(null)
  const [attackChainLoading, setAttackChainLoading] = useState(false)
  const [loading, setLoading]   = useState(true)
  const [tab, setTab]           = useState('dossier')
  const [dossier,setDossier] = useState(null)
  const [toast, setToast]       = useState(null)
  const [pdfLoading, setPdfLoading] = useState(false)
  const [aiLoading, setAiLoading]   = useState(false)
  const [noteModal, setNoteModal]   = useState(false)
  const [retestModal, setRetestModal] = useState(false)
  const [roeModal, setRoeModal] = useState(false)
  const [roeSaving, setRoeSaving] = useState(false)
  const [roeForm, setRoeForm] = useState({ scope:'', start_date:'', end_date:'', testing_hours:'', excluded_ips:'', excluded_paths:'', max_request_rate:100, emergency_contact:'', authorization_letter:'', methodology:'PTES', pentest_type:'blackbox', notes:'', signed_by:'' })
  const [noteForm, setNoteForm]     = useState({ title: '', content: '', note_type: 'general' })
  const [retestForm, setRetestForm] = useState({ vuln_id: '', scheduled_date: '', notes: '' })
  const phaseRoute = stage => stage === 'scope' ? `/projects/${id}?edit=roe` : `${STAGE_ROUTE[stage] || '/setup'}?project_id=${id}`

  const showToast = (msg, type = 'ok') => { setToast({ msg, type }); setTimeout(() => setToast(null), 3000) }

  const load = async () => {
    setLoading(true)
    try {
      const [proj, dashData, vs, ss, as_, ns, asts, evids, retests, readiness, dossierData] = await Promise.all([
        projectsApi.get(id),
        projectsApi.dashboard(id),
        vulnsApi.list({ project_id: id }),
        scansApi.list({ project_id: id }),
        alertsApi.list({ project_id: id }),
        notesApi.list({ project_id: id }),
        assetsApi.list({ project_id: id }),
        evidenceApi.list({ project_id: id }).catch(() => []),
        roeApi.retests({ project_id: id }).catch(() => []),
        roeApi.readiness(id).catch(() => null),
        governance.dossier(id).catch(() => null),
      ])
      setProject(proj); setDash(dashData)
      setVulns(vs); setScans(ss); setAlerts(as_); setNotes(ns); setAssets(asts); setEvidence(evids); setRetests(retests)
      setRoeReadiness(readiness)
      setRoeForm(prev => ({ ...prev, ...(readiness?.roe || {}), scope: proj.scope || '' }))
      setDossier(dossierData)
    } catch(e) { navigate('/projects') }
    finally { setLoading(false) }
  }

  useEffect(() => { load() }, [id])

  useEffect(() => {
    if (searchParams.get('edit') === 'roe') setRoeModal(true)
  }, [searchParams])

  const saveRoe = async () => {
    setRoeSaving(true)
    try {
      await projectsApi.update(id, { scope: roeForm.scope })
      await roeApi.save({
        project_id: id,
        start_date: roeForm.start_date || null,
        end_date: roeForm.end_date || null,
        testing_hours: roeForm.testing_hours || null,
        excluded_ips: roeForm.excluded_ips || null,
        excluded_paths: roeForm.excluded_paths || null,
        max_request_rate: Number(roeForm.max_request_rate || 0),
        emergency_contact: roeForm.emergency_contact || null,
        authorization_letter: roeForm.authorization_letter || null,
        methodology: roeForm.methodology || 'PTES',
        pentest_type: roeForm.pentest_type || 'blackbox',
        notes: roeForm.notes || null,
        signed_by: roeForm.signed_by || null,
      })
      await load()
      setRoeModal(false)
      showToast('Alcance y reglas de engagement actualizados')
      if (searchParams.get('return') === 'tools') navigate('/tools')
      if (searchParams.get('return') === 'setup') navigate('/setup')
    } catch (e) { showToast(e.message, 'error') }
    finally { setRoeSaving(false) }
  }

  useEffect(() => {
    const hasProgress = notesList.some(n => ['audit_progress', 'audit_run'].includes(n.note_type))
    const completed = notesList.some(n => ['audit_complete', 'audit_error'].includes(n.note_type))
    if (!project || !hasProgress || completed) return
    const timer = setInterval(() => load(), 5000)
    return () => clearInterval(timer)
  }, [project, notesList, id])

  const handlePDF = async () => {
    setPdfLoading(true)
    try {
      let narrative = ''
      if (project) {
        try {
          const res = await ai.generateReport({
            type: 'executive',
            project_name: project.name,
            client: project.client,
            period: new Date().toLocaleDateString('es-AR'),
            vulnerabilities_summary: `${vulnsList.length} vulns: ${dash?.vulnerabilities_by_severity?.critical || 0} críticas, ${dash?.vulnerabilities_by_severity?.high || 0} altas`,
          })
          narrative = res.report
        } catch { /* sin IA, igualmente genera PDF */ }
      }
      await exportPDF(project, vulnsList, scansList, dash, narrative)
      showToast('PDF generado correctamente')
    } catch(e) { showToast('Error al generar PDF: ' + e.message, 'error') }
    finally { setPdfLoading(false) }
  }

  const handleSaveNote = async () => {
    try {
      await notesApi.create({ ...noteForm, project_id: id })
      showToast('Nota guardada')
      setNoteModal(false)
      setNoteForm({ title: '', content: '', note_type: 'general' })
      load()
    } catch(e) { showToast(e.message, 'error') }
  }

  const handleDeleteNote = async (noteId) => {
    try { await notesApi.delete(noteId); showToast('Nota eliminada'); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const handleDeleteAsset = async (assetId) => {
    try { await assetsApi.delete(assetId); showToast('Activo eliminado'); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const handleDeleteEvidence = async (evidenceId) => {
    try { await evidenceApi.delete(evidenceId); showToast('Evidencia eliminada'); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const handleCreateRetest = async () => {
    try {
      await roeApi.createRetest({ ...retestForm, project_id: id })
      showToast('Retest programado')
      setRetestModal(false)
      setRetestForm({ vuln_id: '', scheduled_date: '', notes: '' })
      load()
    } catch (e) {
      showToast(e.message, 'error')
    }
  }

  const handleUpdateRetest = async (retestId, status) => {
    const notes = window.prompt('Resumen del retest / evidencia observada:')
    if (notes === null) return
    try {
      await roeApi.updateRetest(retestId, { status, notes })
      showToast('Retest actualizado')
      load()
    } catch (e) {
      showToast(e.message, 'error')
    }
  }

  const handleGenerateAttackChain = async () => {
    setAttackChainLoading(true)
    try {
      const findings = vulnsList.slice(0, 25).map(v => ({
        title: v.title,
        severity: v.severity,
        description: v.description,
        cve_id: v.cve_id,
        proof: v.proof,
        status: v.status,
      }))
      const res = await frameworksApi.attackChain({
        findings,
        target: project.scope || project.name,
        context: `Proyecto ${project.name}. Cliente: ${project.client || 'N/A'}. Alcance: ${project.scope || 'no definido'}.`,
      })
      setAttackChain(res.chain)
      showToast('Cadena de ataque generada')
    } catch (e) {
      showToast(e.message, 'error')
    } finally {
      setAttackChainLoading(false)
    }
  }

  if (loading) return <div className="flex items-center justify-center h-full"><Spinner size={32} /></div>
  if (!project) return null

  const barData = dash ? Object.entries(dash.vulnerabilities_by_severity).map(([k, v]) => ({
    name: k.charAt(0).toUpperCase() + k.slice(1), value: v, fill: SEVERITY_COLOR[k]
  })) : []
  const visibleScans = scansList.filter(s => !(s.status === 'pending' && s.config?.recommended))
  const auditProgressEntries = notesList
    .filter(n => ['audit_progress', 'audit_run', 'audit_complete', 'audit_error'].includes(n.note_type))
    .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
  const latestAuditProgress = auditProgressEntries.find(n => n.note_type === 'audit_progress')
  const latestAuditState = auditProgressEntries[0]
  let parsedAuditProgress = null
  if (latestAuditProgress?.content) {
    try { parsedAuditProgress = JSON.parse(latestAuditProgress.content) } catch { parsedAuditProgress = null }
  }
  const methodologyNote = notesList.find(n => n.note_type === 'audit_plan')
  const methodologyEnvelope = methodologyNote ? safeJson(methodologyNote.content) : null
  const methodology = methodologyEnvelope?.profile_name ? methodologyEnvelope : methodologyEnvelope?.plan
  const methodPhases = methodology?.phases || []
  const guidedPhases = methodPhases.map(phase => {
    const stage = dossier?.stages?.find(item => item.id === phase.stage)
    return {...phase, ready:Boolean(stage?.ready), stateDetail:stage?.detail}
  })
  const nextMethodPhase = guidedPhases.find(phase => !phase.ready)
  const artifactInventory = [
    ...scansList.map(s => ({kind:'scan', label:s.name || s.type, detail:s.target, tone:'blue'})),
    ...assetsList.map(a => ({kind:'asset', label:a.value, detail:a.type, tone:'cyan'})),
    ...evidenceList.map(e => ({kind:'evidence', label:e.title || e.name || 'Evidencia', detail:e.evidence_type || e.source || 'verificable', tone:'green'})),
    ...vulnsList.map(v => ({kind:'finding', label:v.title, detail:`${v.severity} · hallazgo`, tone:'red'})),
  ]

  const TABS = [
    { key: 'dossier', label: 'Expediente', count: 0 },
    { key: 'vulns',  label: 'Vulnerabilidades', count: vulnsList.length },
    { key: 'scans',  label: 'Scans',             count: visibleScans.length },
    { key: 'assets', label: 'Activos',            count: assetsList.length },
    { key: 'evidence', label: 'Evidencias',       count: evidenceList.length },
    { key: 'alerts', label: 'Alertas',            count: alertsList.filter(a=>a.status==='open').length },
    { key: 'retests', label: 'Retests',           count: retestsList.length },
    { key: 'notes',  label: 'Notas',              count: notesList.length },
  ]
  const defensivePlan = buildDefensivePlan(vulnsList)

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-center gap-3">
          <button onClick={() => navigate('/projects')} className="text-slate-500 hover:text-accent transition-colors">
            <ArrowLeft size={18}/>
          </button>
          <div>
            <h1 className="text-xl font-bold text-slate-100">{project.name}</h1>
            <div className="flex items-center gap-3 mt-1">
              {project.client && <span className="text-sm text-slate-400">{project.client}</span>}
              <StatusBadge status={project.status} />
            </div>
          </div>
        </div>
        <button className="btn-primary flex items-center gap-2" onClick={handlePDF} disabled={pdfLoading}>
          {pdfLoading ? <><Loader2 size={14} className="animate-spin"/> Generando...</> : <><Download size={14}/> Exportar PDF</>}
        </button>
      </div>

      {methodology && <section className="space-y-4">
        <div className="card-glow">
          <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
            <div className="flex items-start gap-3"><div className="rounded-xl border border-accent bg-accent-glow p-3 text-accent"><BookOpenCheck size={20}/></div><div><div className="text-[10px] font-semibold uppercase tracking-[.18em] text-accent">Modelo de auditoría seleccionado</div><h2 className="mt-1 text-lg font-bold text-slate-100">{methodology.profile_name||methodology.audit_type}</h2><p className="mt-1 max-w-3xl text-sm text-slate-400">{methodology.objective||'Plan metodológico del proyecto'}</p><div className="mt-2 text-xs text-slate-500"><b className="text-slate-300">Base metodológica:</b> {methodology.framework||'PTES'}</div></div></div>
            <div className="rounded-lg border border-bg-700 bg-bg-950 px-4 py-3 text-right"><div className="text-[10px] uppercase tracking-wider text-slate-500">Progreso del playbook</div><div className="mt-1 text-xl font-bold font-mono text-accent">{guidedPhases.filter(x=>x.ready).length}/{guidedPhases.length}</div></div>
          </div>
        </div>

        {nextMethodPhase && <div className="rounded-xl border border-accent bg-accent-glow p-5">
          <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start"><div><div className="text-[10px] font-semibold uppercase tracking-[.18em] text-accent">Empieza o continúa aquí · fase {nextMethodPhase.position}</div><h2 className="mt-1 text-lg font-bold text-slate-100">{nextMethodPhase.name}</h2><p className="mt-2 text-sm text-slate-300">{nextMethodPhase.why}</p></div><button className="btn-primary flex shrink-0 items-center justify-center gap-2" onClick={()=>navigate(phaseRoute(nextMethodPhase.stage))}>Abrir espacio de trabajo <ArrowRight size={14}/></button></div>
          <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-3"><GuideBox title="Qué hacer ahora" items={nextMethodPhase.activities}/><GuideBox title="Qué evidencia guardar" items={nextMethodPhase.evidence}/><GuideBox title="Cuándo está completa" items={[nextMethodPhase.exit,`Alimenta: ${nextMethodPhase.deliverable}`]}/></div>
        </div>}

        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">{guidedPhases.map(phase=><details key={`${phase.position}-${phase.name}`} open={phase===nextMethodPhase} className={`rounded-xl border p-4 ${phase.ready?'border-ok/40 bg-ok-glow':'border-bg-700 bg-bg-900'}`}><summary className="flex cursor-pointer list-none items-start gap-3"><div className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-xs font-mono ${phase.ready?'bg-ok text-bg-950':'bg-bg-700 text-slate-300'}`}>{phase.ready?<CheckCircle2 size={14}/>:phase.position}</div><div className="min-w-0 flex-1"><div className="text-sm font-semibold text-slate-100">{phase.name}</div><div className="mt-1 text-xs text-slate-500">{phase.stateDetail||phase.why}</div></div><span className={phase.ready?'badge-low':'badge-accepted'}>{phase.ready?'evidenciada':'pendiente'}</span></summary><div className="mt-4 grid grid-cols-1 gap-3 border-t border-bg-700 pt-4 md:grid-cols-2"><GuideBox title="Por qué se realiza" items={[phase.why]}/><GuideBox title="Actividades" items={phase.activities}/><GuideBox title="Herramientas sugeridas" items={phase.tools}/><GuideBox title="Evidencia mínima" items={phase.evidence}/></div><div className="mt-3 flex flex-col justify-between gap-3 rounded-lg bg-bg-950 p-3 sm:flex-row sm:items-center"><div className="text-xs text-slate-400"><b className="text-slate-200">Criterio de salida:</b> {phase.exit}<br/><b className="text-slate-200">Entregable:</b> {phase.deliverable}</div><button className="btn-ghost flex items-center justify-center gap-2 text-xs" onClick={()=>navigate(phaseRoute(phase.stage))}>Ir a la fase <ArrowRight size={12}/></button></div></details>)}</div>
      </section>}

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Críticas" value={dash?.vulnerabilities_by_severity?.critical || 0} icon={ShieldAlert} color="danger" />
        <StatCard label="Total vulns" value={vulnsList.length} icon={ShieldAlert} color="warn" />
        <StatCard label="Scans" value={visibleScans.length} icon={Radar} color="purple" />
        <StatCard label="Alertas abiertas" value={alertsList.filter(a=>a.status==='open').length} icon={Bell} color="accent" />
      </div>

      {/* Chart + scope */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card-glow">
          <h3 className="section-title mb-4">Vulnerabilidades por severidad</h3>
          {barData.every(d => d.value === 0) ? (
            <div className="flex items-center justify-center h-32 text-slate-600 text-sm">Sin vulnerabilidades</div>
          ) : (
            <ResponsiveContainer width="100%" height={160}>
              <BarChart data={barData} barSize={24}>
                <XAxis dataKey="name" tick={{ fill: '#64748b', fontSize: 11 }} axisLine={false} tickLine={false}/>
                <YAxis tick={{ fill: '#64748b', fontSize: 11 }} axisLine={false} tickLine={false}/>
                <Tooltip contentStyle={{ background:'#131a24', border:'1px solid #1f2d42', borderRadius:8, fontSize:12 }}/>
                <Bar dataKey="value" radius={[4,4,0,0]}>
                  {barData.map((d,i) => <Cell key={i} fill={d.fill}/>)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
        <div className="card-glow">
          <h3 className="section-title mb-3">Scope del proyecto</h3>
          {project.scope ? (
            <pre className="font-mono text-xs text-slate-300 bg-bg-950 rounded-lg p-3 overflow-x-auto whitespace-pre-wrap">{project.scope}</pre>
          ) : (
            <p className="text-sm text-slate-600">Sin scope definido</p>
          )}
          {project.description && (
            <p className="text-sm text-slate-400 mt-3">{project.description}</p>
          )}
        </div>
      </div>

      <div className="card-glow">
        <div className="flex items-center justify-between gap-4 mb-3">
          <h3 className="section-title">
            <ClipboardCheck size={15} className="text-accent" />
            Preparación del engagement
          </h3>
          <div className="flex items-center gap-2">
            <span className={`badge ${roeReadiness?.readiness?.ready ? 'badge-low' : 'badge-high'}`}>
              {roeReadiness?.readiness?.ready ? 'listo para ejecutar' : 'requiere revisión'}
            </span>
            <button className="btn-primary flex items-center gap-2 text-xs" onClick={() => setRoeModal(true)}><Pencil size={13}/> Editar alcance y RoE</button>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-bg-950 rounded-xl p-4">
            <div className="text-xs text-slate-500 mb-1">Readiness</div>
            <div className="text-2xl font-mono font-bold text-accent">
              {roeReadiness?.readiness?.score ?? 0}%
            </div>
          </div>
          <div className="bg-bg-950 rounded-xl p-4 md:col-span-2">
            <div className="text-xs text-slate-500 mb-2">Controles verificados</div>
            <div className="flex flex-wrap gap-2">
              {Object.entries(roeReadiness?.readiness?.checks || {}).map(([key, ok]) => (
                <span key={key} className={`badge ${ok ? 'badge-low' : 'badge-accepted'}`}>
                  {ok ? '✓' : '✗'} {key}
                </span>
              ))}
            </div>
          </div>
        </div>
        {roeReadiness?.readiness?.missing?.length > 0 && (
          <div className="mt-4 bg-warn-glow border border-warn rounded-xl p-4">
            <div className="text-sm font-semibold text-warn mb-2">Pendientes antes de profundizar el assessment</div>
            <div className="flex flex-wrap gap-2">
              {roeReadiness.readiness.missing.map(item => (
                <span key={item} className="badge-high">{item}</span>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="card-glow">
        <div className="flex items-center justify-between gap-4 mb-4">
          <h3 className="section-title">
            <Target size={15} className="text-danger" />
            Escenario de ataque consolidado
          </h3>
          <button className="btn-primary flex items-center gap-2" onClick={handleGenerateAttackChain} disabled={attackChainLoading || vulnsList.length === 0}>
            {attackChainLoading ? <><Loader2 size={14} className="animate-spin" /> Generando...</> : <><Bot size={14} /> Generar cadena</>}
          </button>
        </div>
        {!attackChain ? (
          <p className="text-sm text-slate-500">Genera una cadena de ataque basada en los hallazgos actuales para priorizar explotación, detección e impacto de negocio.</p>
        ) : (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <div className="bg-bg-950 rounded-xl p-3">
                <div className="text-xs text-slate-500">Escenario</div>
                <div className="text-sm text-slate-200 mt-1">{attackChain.scenario_name}</div>
              </div>
              <div className="bg-bg-950 rounded-xl p-3">
                <div className="text-xs text-slate-500">Objetivo</div>
                <div className="text-sm text-slate-200 mt-1">{attackChain.objective}</div>
              </div>
              <div className="bg-bg-950 rounded-xl p-3">
                <div className="text-xs text-slate-500">Tiempo estimado</div>
                <div className="text-sm text-slate-200 mt-1">{attackChain.estimated_time}</div>
              </div>
              <div className="bg-bg-950 rounded-xl p-3">
                <div className="text-xs text-slate-500">Probabilidad</div>
                <div className="text-sm text-slate-200 mt-1">{attackChain.success_probability}</div>
              </div>
            </div>
            <div className="space-y-2">
              {(attackChain.chain || []).map((step, i) => {
                const artifacts = step.artifacts || step.evidence || (step.tool ? [`Salida de ${step.tool}`] : [])
                return <div key={i} className="attack-chain-step bg-bg-950 rounded-xl p-4 border border-bg-700" style={{'--step-delay': `${i * 90}ms`}}>
                  <div className="flex items-center gap-3 mb-2 flex-wrap">
                    <span className="badge-critical">{step.step}. {step.phase}</span>
                    {step.mitre_technique && <span className="badge-info font-mono">{step.mitre_technique}</span>}
                    {step.tool && <span className="badge-accepted">{step.tool}</span>}
                  </div>
                  <div className="text-sm text-slate-200">{step.action}</div>
                  {step.detection_opportunity && (
                    <div className="text-xs text-ok mt-2 flex items-start gap-2">
                      <Eye size={12} className="mt-0.5 flex-shrink-0" />
                      <span>{step.detection_opportunity}</span>
                    </div>
                  )}
                  <div className="mt-3 border-t border-bg-700 pt-3">
                    <div className="text-[10px] uppercase tracking-wide text-slate-500">Artefacto que hace avanzar la cadena</div>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {(Array.isArray(artifacts) ? artifacts : [artifacts]).map((artifact, artifactIndex) => <span key={artifactIndex} className="artifact-chip"><CheckCircle2 size={11}/>{typeof artifact === 'string' ? artifact : artifact.name || artifact.type || 'Evidencia verificable'}</span>)}
                    </div>
                  </div>
                </div>
              })}
            </div>
          </div>
        )}
      </div>

      <div className="card-glow">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div><h3 className="section-title"><FileText size={15} className="text-accent"/> Evidencias recolectadas</h3><p className="mt-1 text-xs text-slate-500">Elementos que respaldan el análisis y permiten justificar cada decisión del informe.</p></div>
          <span className="badge-info">{artifactInventory.length} registrados</span>
        </div>
        {artifactInventory.length === 0 ? <div className="mt-4 rounded-lg border border-bg-700 bg-bg-950 p-4 text-sm text-slate-500">Todavía no hay evidencias. Ejecutá una herramienta o cargá una prueba para comenzar.</div> : <div className="mt-4 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">{artifactInventory.slice(0,30).map((a,i)=><div key={`${a.kind}-${i}`} className="artifact-inventory-card evidence-card" style={{'--artifact-delay':`${i*35}ms`}}><span className={`evidence-marker ${a.tone}`} aria-hidden="true"/><div className="min-w-0"><div className="text-xs font-medium text-slate-200 break-words">{a.label}</div><div className="mt-1 text-[11px] text-slate-500 break-words">{a.detail || 'Sin detalle adicional'}</div><span className="evidence-kind">{a.kind === 'finding' ? 'hallazgo' : a.kind === 'scan' ? 'recolección' : a.kind}</span></div></div>)}</div>}
        {artifactInventory.length > 30 && <div className="mt-3 text-xs text-slate-500">Mostrando 30 de {artifactInventory.length}; el detalle completo está en las pestañas del expediente.</div>}
      </div>

      {latestAuditState && (
        <div className="card-glow">
          <div className="flex items-center justify-between gap-4 mb-3">
            <h3 className="section-title">Auditoría automática</h3>
            <span className={`badge ${latestAuditState.note_type === 'audit_complete' ? 'badge-low' : latestAuditState.note_type === 'audit_error' ? 'badge-high' : 'badge-info'}`}>
              {latestAuditState.note_type === 'audit_complete' ? 'completada' : latestAuditState.note_type === 'audit_error' ? 'error' : 'en curso'}
            </span>
          </div>
          {parsedAuditProgress ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold text-slate-200">{parsedAuditProgress.phase}</div>
                  <div className="text-xs text-slate-500 mt-1">{parsedAuditProgress.message}</div>
                </div>
                <div className="text-right">
                  <div className="text-2xl font-mono font-bold text-accent">{parsedAuditProgress.percent}%</div>
                  <div className="text-xs text-slate-500">Paso {parsedAuditProgress.step} de {parsedAuditProgress.total}</div>
                </div>
              </div>
              <div className="w-full h-2 rounded-full bg-bg-950 overflow-hidden">
                <div className="h-2 bg-accent" style={{ width: `${parsedAuditProgress.percent}%` }} />
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                <div className="bg-bg-950 rounded-xl p-3">
                  <div className="text-slate-500 mb-1">Tarea</div>
                  <div className="text-slate-200 font-medium">{parsedAuditProgress.task}</div>
                </div>
                <div className="bg-bg-950 rounded-xl p-3">
                  <div className="text-slate-500 mb-1">Target</div>
                  <div className="text-slate-200 font-mono break-all">{parsedAuditProgress.target}</div>
                </div>
                <div className="bg-bg-950 rounded-xl p-3">
                  <div className="text-slate-500 mb-1">Estado</div>
                  <div className="text-slate-200 font-medium">{parsedAuditProgress.status || latestAuditState.note_type}</div>
                </div>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-500">La auditoría se está ejecutando en segundo plano. El progreso aparecerá aquí en cuanto se registren los primeros pasos.</p>
          )}
        </div>
      )}

      <div className="card-glow">
        <div className="flex items-center gap-2 mb-4">
          <Shield size={15} className="text-ok" />
          <h3 className="section-title">Plan defensivo priorizado</h3>
        </div>
        <div className="space-y-3">
          {defensivePlan.map((item, i) => (
            <div key={i} className="bg-bg-950 rounded-xl p-4 border border-bg-700">
              <div className="flex items-center gap-3 mb-2">
                <span className={item.priority === 'P1' ? 'badge-critical' : item.priority === 'P2' ? 'badge-high' : 'badge-low'}>
                  {item.priority}
                </span>
                <div className="text-sm font-medium text-slate-200">{item.title}</div>
              </div>
              <div className="text-sm text-slate-400">{item.detail}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Tabs */}
      <div>
        <div className="flex gap-1 border-b border-bg-700 mb-4">
          {TABS.map(t => (
            <button key={t.key} onClick={() => setTab(t.key)}
              className={`px-4 py-2.5 text-sm font-medium transition-colors border-b-2 -mb-px ${
                tab === t.key ? 'border-accent text-accent' : 'border-transparent text-slate-500 hover:text-slate-300'
              }`}>
              {t.label}
              {t.count > 0 && (
                <span className={`ml-2 px-1.5 py-0.5 rounded-full text-xs font-mono ${
                  tab === t.key ? 'bg-accent text-bg-950' : 'bg-bg-700 text-slate-400'
                }`}>{t.count}</span>
              )}
            </button>
          ))}
        </div>

        {tab === 'dossier' && <div className="space-y-4">
          <div className="card-glow"><div className="flex flex-wrap items-center justify-between gap-4"><div><div className="text-xs uppercase tracking-[.16em] text-accent">Expediente único del proyecto</div><h3 className="text-lg font-semibold text-slate-100 mt-1">Estado integral y trazabilidad</h3><p className="text-xs text-slate-500 mt-1">Desde la autorización hasta la validación y cierre.</p></div><div className="text-right"><div className="text-3xl font-mono font-bold text-accent">{dossier?.progress||0}%</div><div className="text-xs text-slate-500">completitud documental</div></div></div><div className="h-2 rounded-full bg-bg-950 mt-4 overflow-hidden"><div className="h-full bg-accent" style={{width:`${dossier?.progress||0}%`}}/></div></div>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">{(dossier?.stages||[]).map((stage,index)=><div key={stage.id} className={`rounded-xl border p-4 ${stage.ready?'border-ok/40 bg-ok-glow':'border-bg-700 bg-bg-900'}`}><div className="flex items-start gap-3"><div className={`w-7 h-7 rounded-full flex items-center justify-center text-xs font-mono ${stage.ready?'bg-ok text-bg-950':'bg-bg-700 text-slate-400'}`}>{stage.ready?'✓':index+1}</div><div><div className="text-sm font-semibold text-slate-200">{stage.label}</div><div className="text-xs text-slate-500 mt-1">{stage.detail}</div></div></div></div>)}</div>
          <div className="grid gap-3 md:grid-cols-4"><div className="card"><div className="text-2xl font-mono text-danger">{dossier?.vulnerabilities?.open||0}</div><div className="text-xs text-slate-500">hallazgos abiertos</div></div><div className="card"><div className="text-2xl font-mono text-accent">{dossier?.counts?.evidence||0}</div><div className="text-xs text-slate-500">evidencias</div></div><div className="card"><div className="text-2xl font-mono text-warn">{dossier?.counts?.plan_actions_open||0}</div><div className="text-xs text-slate-500">acciones pendientes</div></div><div className="card"><div className="text-2xl font-mono text-purple">{dossier?.counts?.soa_gaps||0}</div><div className="text-xs text-slate-500">brechas SoA</div></div></div>
        </div>}

        {/* Vulns tab */}
        {tab === 'vulns' && (
          vulnsList.length === 0 ? <Empty message="Sin vulnerabilidades registradas" icon={ShieldAlert}/> : (
            <div className="card-glow overflow-x-auto p-0 rounded-xl">
              <table className="w-full">
                <thead><tr className="border-b border-bg-700">
                  <th className="th">Severidad</th><th className="th">Título</th>
                  <th className="th">CVSS</th><th className="th">CVE</th><th className="th">Estado</th>
                </tr></thead>
                <tbody>
                  {vulnsList.map(v => (
                    <tr key={v.id} className="table-row">
                      <td className="td"><SeverityBadge severity={v.severity}/></td>
                      <td className="td max-w-xl">
                        <div className="font-medium text-slate-200">{v.title}</div>
                        {v.description && <div className="text-xs text-slate-500 mt-1 max-h-10 overflow-hidden">{v.description}</div>}
                        {v.remediation && <div className="text-xs text-ok mt-2 whitespace-pre-wrap max-h-20 overflow-hidden">{v.remediation}</div>}
                      </td>
                      <td className="td font-mono text-xs text-accent">{v.cvss_score || '—'}</td>
                      <td className="td font-mono text-xs text-slate-400">{v.cve_id || '—'}</td>
                      <td className="td"><StatusBadge status={v.status}/></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        )}

        {/* Scans tab */}
        {tab === 'scans' && (
            visibleScans.length === 0 ? <Empty message="Sin scans registrados" icon={Radar}/> : (
            <div className="space-y-3">
              {visibleScans.map(s => (
                <div key={s.id} className="card-glow flex items-start gap-4">
                  <div className="flex-1">
                    <div className="text-sm font-medium text-slate-200">{s.name}</div>
                    <div className="text-xs text-slate-500 font-mono mt-0.5">{s.type} · {s.target}</div>
                    {s.summary && <div className="text-xs text-slate-400 mt-2 whitespace-pre-wrap">{s.summary}</div>}
                  </div>
                  <StatusBadge status={s.status}/>
                </div>
              ))}
            </div>
          )
        )}

        {/* Assets tab */}
        {tab === 'assets' && (
          <div className="space-y-2">
            {assetsList.length === 0 ? <Empty message="Sin activos registrados" icon={Server}/> : (
              assetsList.map(a => (
                <div key={a.id} className="card-glow flex items-center gap-3 group">
                  <span className="badge-info">{a.type}</span>
                  <span className="text-sm font-mono text-slate-300 flex-1">{a.value}</span>
                  {a.tags?.map(t => <span key={t} className="badge-accepted">{t}</span>)}
                  <button className="opacity-0 group-hover:opacity-100 transition-opacity text-slate-500 hover:text-danger"
                    onClick={() => handleDeleteAsset(a.id)}><Trash2 size={13}/></button>
                </div>
              ))
            )}
          </div>
        )}

        {/* Evidence tab */}
        {tab === 'evidence' && (
          <div className="space-y-2">
            {evidenceList.length === 0 ? <Empty message="Sin evidencias registradas" icon={FileText}/> : (
              evidenceList.map(ev => (
                <div key={ev.id} className="card-glow flex items-start gap-3 group">
                  <span className="badge-info">{ev.evidence_type}</span>
                  <div className="flex-1 min-w-0">
                    <div className="text-sm font-medium text-slate-200">{ev.filename}</div>
                    {ev.description && <div className="text-sm text-slate-400 mt-1">{ev.description}</div>}
                    <div className="text-xs text-slate-500 mt-2">
                      Tamaño: {ev.size_bytes || 0} bytes · {ev.created_at ? new Date(ev.created_at).toLocaleString('es-AR') : 'sin fecha'}
                    </div>
                    {ev.vuln_id && <div className="text-xs font-mono text-accent mt-1">Vuln ID: {ev.vuln_id}</div>}
                  </div>
                  <button className="opacity-0 group-hover:opacity-100 transition-opacity text-slate-500 hover:text-danger"
                    onClick={() => handleDeleteEvidence(ev.id)}><Trash2 size={13}/></button>
                </div>
              ))
            )}
          </div>
        )}

        {/* Alerts tab */}
        {tab === 'alerts' && (
          alertsList.length === 0 ? <Empty message="Sin alertas" icon={Bell}/> : (
            <div className="space-y-3">
              {alertsList.map(a => (
                <div key={a.id} className="card-glow flex items-center gap-3">
                  <SeverityBadge severity={a.severity}/>
                  <div className="flex-1">
                    <div className="text-sm text-slate-200">{a.title}</div>
                    {a.message && <div className="text-xs text-slate-500 mt-0.5">{a.message}</div>}
                  </div>
                  <StatusBadge status={a.status}/>
                </div>
              ))}
            </div>
          )
        )}

        {/* Retests tab */}
        {tab === 'retests' && (
          <div className="space-y-3">
            <div className="flex justify-end">
              <button className="btn-primary flex items-center gap-2 text-sm" onClick={() => setRetestModal(true)}>
                <Plus size={14}/> Programar retest
              </button>
            </div>
            {retestsList.length === 0 ? <Empty message="Sin retests programados" icon={Target}/> : (
              retestsList.map(r => (
                <div key={r.id} className="card-glow">
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <div className="text-sm font-semibold text-slate-200">{r.vuln_title || 'Vulnerabilidad sin título'}</div>
                      <div className="text-xs text-slate-500 mt-1">
                        Programado: {r.scheduled_date || '—'} · Severidad: {r.vuln_severity || '—'}
                      </div>
                      {r.notes && <p className="text-sm text-slate-400 mt-3 whitespace-pre-wrap">{r.notes}</p>}
                    </div>
                    <StatusBadge status={r.status} />
                  </div>
                  <div className="flex flex-wrap gap-2 mt-4">
                    <button className="btn-ghost text-xs" onClick={() => handleUpdateRetest(r.id, 'in_progress')}>Marcar en curso</button>
                    <button className="btn-ok text-xs" onClick={() => handleUpdateRetest(r.id, 'fixed')}>Marcar fixed</button>
                    <button className="btn-danger text-xs" onClick={() => handleUpdateRetest(r.id, 'not_fixed')}>Marcar no fixed</button>
                    <button className="btn-ghost text-xs" onClick={() => handleUpdateRetest(r.id, 'partial')}>Marcar parcial</button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* Notes tab */}
        {tab === 'notes' && (
          <div className="space-y-3">
            <div className="flex justify-end">
              <button className="btn-primary flex items-center gap-2 text-sm" onClick={() => setNoteModal(true)}>
                <Plus size={14}/> Nueva nota
              </button>
            </div>
            {notesList.length === 0 ? <Empty message="Sin notas" icon={FileText}/> : (
              notesList.map(n => (
                <div key={n.id} className="card-glow group">
                  <div className="flex items-start justify-between">
                    <div>
                      {n.title && <div className="text-sm font-semibold text-slate-200 mb-1">{n.title}</div>}
                      <span className="badge-info text-xs">{n.note_type}</span>
                    </div>
                    <button className="opacity-0 group-hover:opacity-100 transition-opacity text-slate-500 hover:text-danger"
                      onClick={() => handleDeleteNote(n.id)}><Trash2 size={13}/></button>
                  </div>
                  <p className="text-sm text-slate-400 mt-2 whitespace-pre-wrap">{n.content}</p>
                  <div className="text-xs text-slate-600 mt-2">{new Date(n.created_at).toLocaleString('es-AR')}</div>
                </div>
              ))
            )}
          </div>
        )}
      </div>

      {/* Note modal */}
      {roeModal && (
        <Modal title="Corregir alcance y reglas de engagement" onClose={() => setRoeModal(false)} wide>
          <div className="space-y-4">
            <div className="rounded-lg border border-accent/30 bg-accent-glow p-3 text-xs text-slate-300">
              Estos valores gobiernan qué herramientas pueden ejecutarse. Los cambios quedan asociados al proyecto y se revalidan antes de cada prueba.
            </div>
            <div>
              <label className="label">Activos autorizados *</label>
              <textarea className="input h-24 resize-none font-mono" value={roeForm.scope || ''} onChange={e=>setRoeForm(f=>({...f,scope:e.target.value}))} placeholder={'192.0.2.0/24\napp.ejemplo.com'} />
              <p className="mt-1 text-xs text-slate-500">Una IP, red CIDR, dominio o URL por línea. Nmap solo aceptará objetivos que coincidan.</p>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div><label className="label">Inicio autorizado</label><input className="input" type="date" value={roeForm.start_date || ''} onChange={e=>setRoeForm(f=>({...f,start_date:e.target.value}))}/></div>
              <div><label className="label">Fin autorizado</label><input className="input" type="date" value={roeForm.end_date || ''} onChange={e=>setRoeForm(f=>({...f,end_date:e.target.value}))}/></div>
              <div><label className="label">Franja horaria (UTC) *</label><input className="input font-mono" value={roeForm.testing_hours || ''} onChange={e=>setRoeForm(f=>({...f,testing_hours:e.target.value}))} placeholder="09:00-18:00"/><p className="mt-1 text-xs text-slate-500">Admite ventanas nocturnas, por ejemplo 22:00-04:00.</p></div>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div><label className="label">IPs o redes excluidas</label><textarea className="input h-20 resize-none font-mono" value={roeForm.excluded_ips || ''} onChange={e=>setRoeForm(f=>({...f,excluded_ips:e.target.value}))}/></div>
              <div><label className="label">Rutas excluidas</label><textarea className="input h-20 resize-none font-mono" value={roeForm.excluded_paths || ''} onChange={e=>setRoeForm(f=>({...f,excluded_paths:e.target.value}))}/></div>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div><label className="label">Máximo requests/seg.</label><input className="input" type="number" min="0" value={roeForm.max_request_rate ?? 100} onChange={e=>setRoeForm(f=>({...f,max_request_rate:e.target.value}))}/></div>
              <div><label className="label">Metodología</label><select className="select" value={roeForm.methodology || 'PTES'} onChange={e=>setRoeForm(f=>({...f,methodology:e.target.value}))}>{!METHODOLOGY_OPTIONS.includes(roeForm.methodology)&&roeForm.methodology&&<option value={roeForm.methodology}>{roeForm.methodology}</option>}{METHODOLOGY_OPTIONS.map(m=><option key={m} value={m}>{m}</option>)}</select></div>
              <div><label className="label">Tipo de prueba</label><select className="select" value={roeForm.pentest_type || 'blackbox'} onChange={e=>setRoeForm(f=>({...f,pentest_type:e.target.value}))}><option value="blackbox">Black box</option><option value="greybox">Grey box</option><option value="whitebox">White box</option></select></div>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div><label className="label">Referencia de autorización</label><input className="input" value={roeForm.authorization_letter || ''} onChange={e=>setRoeForm(f=>({...f,authorization_letter:e.target.value}))} placeholder="Carta, contrato o ticket"/></div>
              <div><label className="label">Responsable firmante</label><input className="input" value={roeForm.signed_by || ''} onChange={e=>setRoeForm(f=>({...f,signed_by:e.target.value}))}/></div>
              <div><label className="label">Contacto de emergencia</label><input className="input" value={roeForm.emergency_contact || ''} onChange={e=>setRoeForm(f=>({...f,emergency_contact:e.target.value}))}/></div>
              <div><label className="label">Notas operativas</label><input className="input" value={roeForm.notes || ''} onChange={e=>setRoeForm(f=>({...f,notes:e.target.value}))}/></div>
            </div>
            <div className="flex gap-3 justify-end">
              <button className="btn-ghost" onClick={() => setRoeModal(false)}>Cancelar</button>
              <button className="btn-primary" onClick={saveRoe} disabled={roeSaving || !roeForm.scope?.trim()}>{roeSaving ? 'Guardando y revalidando…' : searchParams.get('return') === 'tools' ? 'Guardar y volver a herramientas' : 'Guardar y revalidar'}</button>
            </div>
          </div>
        </Modal>
      )}

      {noteModal && (
        <Modal title="Nueva nota" onClose={() => setNoteModal(false)}>
          <div className="space-y-3">
            <div>
              <label className="label">Título</label>
              <input className="input" value={noteForm.title} onChange={e => setNoteForm(f=>({...f,title:e.target.value}))} />
            </div>
            <div>
              <label className="label">Tipo</label>
              <select className="select" value={noteForm.note_type} onChange={e => setNoteForm(f=>({...f,note_type:e.target.value}))}>
                {['general','finding','remediation','executive'].map(t => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
            <div>
              <label className="label">Contenido *</label>
              <textarea className="input h-28 resize-none" value={noteForm.content}
                onChange={e => setNoteForm(f=>({...f,content:e.target.value}))} />
            </div>
            <div className="flex gap-3 justify-end">
              <button className="btn-ghost" onClick={() => setNoteModal(false)}>Cancelar</button>
              <button className="btn-primary" onClick={handleSaveNote} disabled={!noteForm.content}>Guardar</button>
            </div>
          </div>
        </Modal>
      )}

      {retestModal && (
        <Modal title="Programar retest" onClose={() => setRetestModal(false)}>
          <div className="space-y-3">
            <div>
              <label className="label">Vulnerabilidad *</label>
              <select className="select" value={retestForm.vuln_id} onChange={e => setRetestForm(f => ({ ...f, vuln_id: e.target.value }))}>
                <option value="">Seleccioná una vulnerabilidad</option>
                {vulnsList.filter(v => v.status !== 'resolved').map(v => (
                  <option key={v.id} value={v.id}>{v.severity.toUpperCase()} · {v.title}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="label">Fecha objetivo *</label>
              <input className="input" type="date" value={retestForm.scheduled_date} onChange={e => setRetestForm(f => ({ ...f, scheduled_date: e.target.value }))} />
            </div>
            <div>
              <label className="label">Criterio / notas iniciales *</label>
              <textarea className="input h-28 resize-none" value={retestForm.notes}
                onChange={e => setRetestForm(f => ({ ...f, notes: e.target.value }))}
                placeholder="Qué se va a validar, alcance del retest y evidencia esperada." />
            </div>
            <div className="bg-bg-900 rounded-lg p-3 text-xs text-slate-400 border border-bg-700">
              Para cerrar un retest como <span className="text-ok font-medium">fixed</span>, el backend exigirá evidencia asociada al hallazgo.
            </div>
            <div className="flex gap-3 justify-end">
              <button className="btn-ghost" onClick={() => setRetestModal(false)}>Cancelar</button>
              <button className="btn-primary" onClick={handleCreateRetest}
                disabled={!retestForm.vuln_id || !retestForm.scheduled_date || retestForm.notes.trim().length < 12}>
                Guardar
              </button>
            </div>
          </div>
        </Modal>
      )}

      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  )
}

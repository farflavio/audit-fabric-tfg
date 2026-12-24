import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { projects as projectsApi } from '../services/api'
import { PageHeader, Spinner, Toast, SeverityBadge, StatCard } from '../components/ui'
import { FileText, Download, ShieldAlert, Radar, Server, Loader2, FileJson, FileSpreadsheet, Braces, ClipboardList, Sparkles, MonitorPlay, ArrowRight } from 'lucide-react'

function getToken() { return localStorage.getItem('sp_token') }

async function getSummary(projectId) {
  const r = await fetch(`/api/reports/project/${projectId}/summary`, {
    headers: { Authorization: `Bearer ${getToken()}` }
  })
  return r.json()
}

async function downloadReport(projectId, reportType, classification, frameworkId, options) {
  const r = await fetch('/api/reports/generate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
    body: JSON.stringify({
      project_id: projectId,
      report_type: reportType,
      classification,
      framework_id: frameworkId || null,
      ...options,
    })
  })
  if (!r.ok) throw new Error('Error generando informe')
  const blob = await r.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  const cd = r.headers.get('Content-Disposition') || ''
  a.download = cd.match(/filename="([^"]+)"/)?.[1] || `report_${reportType}.pdf`
  a.click()
  URL.revokeObjectURL(url)
}

async function downloadFindingsExport(projectId, format) {
  const r = await fetch(`/api/reports/project/${projectId}/findings/export?format=${format}`, {
    headers: { Authorization: `Bearer ${getToken()}` }
  })
  if (!r.ok) throw new Error('Error exportando hallazgos')
  const blob = await r.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  const cd = r.headers.get('Content-Disposition') || ''
  a.download = cd.match(/filename="([^"]+)"/)?.[1] || `auditfabric_findings.${format}`
  a.click()
  URL.revokeObjectURL(url)
}

const REPORT_TYPES = [
  {
    value: 'executive',
    label: 'Informe Ejecutivo',
    Icon: ShieldAlert,
    desc: 'Resumen de riesgos para la dirección. Sin tecnicismos, enfocado en impacto de negocio y recomendaciones priorizadas.',
    color: 'accent',
  },
  {
    value: 'technical',
    label: 'Informe Técnico',
    Icon: Radar,
    desc: 'Detalle completo: metodología, vulnerabilidades con evidencia, activos descubiertos, scans realizados.',
    color: 'purple',
  },
  {
    value: 'compliance',
    label: 'Informe de Cumplimiento',
    Icon: ClipboardList,
    desc: 'Mapeo a frameworks: NIST CSF, CIS Controls, ISO 27001, OWASP Top 10, PCI DSS.',
    color: 'ok',
  },
  {
    value: 'full',
    label: 'Informe Completo',
    Icon: FileText,
    desc: 'Todo en uno: ejecutivo + técnico + cumplimiento. Ideal para entrega final al cliente.',
    color: 'warn',
  },
  {
    value: 'audit',
    label: 'Informe de Auditoría',
    Icon: Server,
    desc: 'Plan, pasos, entregables y trazabilidad del engagement.',
    color: 'accent',
  },
]

const CLASSIFICATIONS = ['CONFIDENCIAL', 'RESTRINGIDO', 'USO INTERNO', 'PÚBLICO', 'SECRETO']
const FRAMEWORKS = [
  { value: '', label: 'Todos / resumen general' },
  { value: 'cis', label: 'CIS Controls v8' },
  { value: 'nist_csf', label: 'NIST CSF 2.0' },
  { value: 'iso27001', label: 'ISO 27001:2022' },
  { value: 'owasp', label: 'OWASP Top 10' },
  { value: 'pci_dss', label: 'PCI DSS v4.0' },
  { value: 'mitre', label: 'MITRE ATT&CK' },
]

export default function Reports() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const [projects, setProjects]   = useState([])
  const [selected, setSelected]   = useState(()=>searchParams.get('project_id')||localStorage.getItem('sp_active_project')||'')
  const [summary, setSummary]     = useState(null)
  const [loadSum, setLoadSum]     = useState(false)
  const [loading, setLoading]     = useState(true)
  const [generating, setGenerating] = useState(null)
  const [exporting, setExporting] = useState(null)
  const [classif, setClassif]     = useState('CONFIDENCIAL')
  const [frameworkId, setFrameworkId] = useState('cis')
  const [custom, setCustom] = useState({
    report_title: '',
    prepared_for: '',
    prepared_by: '',
    document_version: '1.0',
    executive_message: '',
    include_evidence: true,
    include_frameworks: true,
    include_assets: true,
    include_methodology: true,
    include_recommendations: true,
    methodology: 'cyber_kill_chain',
    custom_notes: '',
  })
  const [toast, setToast]         = useState(null)

  const showToast = (msg, type='ok') => { setToast({msg,type}); setTimeout(()=>setToast(null),3500) }

  useEffect(() => {
    projectsApi.list().then(ps => { setProjects(ps); setLoading(false); const id=searchParams.get('project_id')||localStorage.getItem('sp_active_project'); if(id&&ps.some(p=>p.id===id))handleProject(id) })
  }, [])

  const handleProject = async (id) => {
    setSelected(id); setSummary(null)
    if (!id) return
    setLoadSum(true)
    try { setSummary(await getSummary(id)) } catch(e) { console.error(e) }
    finally { setLoadSum(false) }
  }

  const handleGenerate = async (reportType) => {
    if (!selected) { showToast('Seleccioná un proyecto', 'warn'); return }
    setGenerating(reportType)
    try {
      await downloadReport(selected, reportType, classif, ['compliance', 'full'].includes(reportType) ? frameworkId : '', custom)
      showToast(`Informe ${reportType} descargado`)
    } catch(e) { showToast(e.message, 'error') }
    finally { setGenerating(null) }
  }

  const handleExport = async (format) => {
    if (!selected) { showToast('Seleccioná un proyecto', 'warn'); return }
    setExporting(format)
    try {
      await downloadFindingsExport(selected, format)
      showToast(`Hallazgos exportados en ${format.toUpperCase()}`)
    } catch(e) { showToast(e.message, 'error') }
    finally { setExporting(null) }
  }

  if (loading) return <div className="flex items-center justify-center h-full"><Spinner size={32}/></div>

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <PageHeader title="Generación de Informes" subtitle="Informes PDF ejecutivo, técnico, de auditoría y de cumplimiento" />

      {/* Configuración */}
      <div className="card-glow space-y-4">
        <h3 className="section-title"><FileText size={15} className="text-accent"/> Configurar informe</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="label">Proyecto</label>
            <select className="select" value={selected} onChange={e => handleProject(e.target.value)}>
              <option value="">— Seleccioná proyecto —</option>
              {projects.map(p => (
                <option key={p.id} value={p.id}>{p.name} {p.client ? `(${p.client})` : ''}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="label">Clasificación</label>
            <select className="select" value={classif} onChange={e => setClassif(e.target.value)}>
              {CLASSIFICATIONS.map(c => <option key={c} value={c}>{c}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Framework para cumplimiento</label>
            <select className="select" value={frameworkId} onChange={e => setFrameworkId(e.target.value)}>
              {FRAMEWORKS.map(f => <option key={f.value || 'all'} value={f.value}>{f.label}</option>)}
            </select>
          </div>
        </div>

        <div className="border-t border-bg-700 pt-4">
          <h4 className="text-sm font-semibold text-slate-100 mb-3">Personalización del documento</h4>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="md:col-span-2">
              <label className="label">Título del informe</label>
              <input className="input" value={custom.report_title}
                onChange={e => setCustom(c => ({...c, report_title: e.target.value}))}
                placeholder="Evaluación de Seguridad Aplicativa - Q2" />
            </div>
            <div>
              <label className="label">Preparado para</label>
              <input className="input" value={custom.prepared_for}
                onChange={e => setCustom(c => ({...c, prepared_for: e.target.value}))}
                placeholder="Cliente / área" />
            </div>
            <div>
              <label className="label">Versión</label>
              <input className="input font-mono" value={custom.document_version}
                onChange={e => setCustom(c => ({...c, document_version: e.target.value}))}
                placeholder="1.0" />
            </div>
            <div>
              <label className="label">Preparado por</label>
              <input className="input" value={custom.prepared_by}
                onChange={e => setCustom(c => ({...c, prepared_by: e.target.value}))}
                placeholder="Equipo auditor" />
            </div>
            <div>
              <label className="label">Metodología base</label>
              <select className="select" value={custom.methodology}
                onChange={e => setCustom(c => ({...c, methodology: e.target.value}))}>
                <option value="cyber_kill_chain">Cyber Kill Chain</option>
                <option value="ptes">PTES / OWASP</option>
                <option value="hybrid">Híbrida CKC + MITRE ATT&CK</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <label className="label">Mensaje ejecutivo</label>
              <input className="input" value={custom.executive_message}
                onChange={e => setCustom(c => ({...c, executive_message: e.target.value}))}
                placeholder="Contexto, restricción o conclusión que debe aparecer en el resumen" />
            </div>
            <div className="md:col-span-4">
              <label className="label">Notas adicionales</label>
              <textarea className="input h-20 resize-none" value={custom.custom_notes}
                onChange={e => setCustom(c => ({...c, custom_notes: e.target.value}))}
                placeholder="Supuestos, exclusiones, ventanas de prueba, limitaciones de alcance o criterios de severidad" />
            </div>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-2 mt-4">
            {[
              ['include_methodology', 'Metodología'],
              ['include_evidence', 'Evidencia'],
              ['include_assets', 'Activos'],
              ['include_frameworks', 'Frameworks'],
              ['include_recommendations', 'Recomendaciones'],
            ].map(([key, label]) => (
              <label key={key} className="rounded-lg border border-bg-700 bg-bg-950 px-3 py-2 flex items-center gap-2 text-xs text-slate-300">
                <input type="checkbox" checked={custom[key]} onChange={e => setCustom(c => ({...c, [key]: e.target.checked}))} />
                {label}
              </label>
            ))}
          </div>
        </div>

        {/* Summary del proyecto */}
        {loadSum && <div className="flex items-center gap-2 text-sm text-slate-400"><Spinner size={16}/> Cargando datos...</div>}
        {summary && (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 pt-2 border-t border-bg-700">
            <div className="bg-bg-900 rounded-xl p-3 text-center">
              <div className="text-2xl font-bold text-danger font-mono">{summary.sev_counts?.critical || 0}</div>
              <div className="text-xs text-slate-500">Críticas</div>
            </div>
            <div className="bg-bg-900 rounded-xl p-3 text-center">
              <div className="text-2xl font-bold text-purple font-mono">{summary.total_vulns || 0}</div>
              <div className="text-xs text-slate-500">Total vulns</div>
            </div>
            <div className="bg-bg-900 rounded-xl p-3 text-center">
              <div className="text-2xl font-bold text-accent font-mono">{summary.total_scans || 0}</div>
              <div className="text-xs text-slate-500">Scans</div>
            </div>
            <div className="bg-bg-900 rounded-xl p-3 text-center">
              <div className="text-2xl font-bold text-ok font-mono">{summary.total_assets || 0}</div>
              <div className="text-xs text-slate-500">Activos</div>
            </div>
          </div>
        )}
      </div>

      {/* Artifact interactivo */}
      <div className="artifact-launch-card">
        <div className="artifact-launch-orb"><Sparkles size={22}/></div>
        <div className="flex-1 min-w-0">
          <div className="text-[10px] font-mono uppercase tracking-[0.18em] text-accent">Nuevo · lectura dinámica</div>
          <h3 className="text-lg font-bold text-slate-100 mt-1">Artifact interactivo del informe</h3>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl leading-relaxed">
            Convierte el expediente en una historia visual: KPIs, severidades, Proof Engine V0–V4,
            línea de tiempo, activos, riesgo inherente→residual y recorrido de auditoría. Usa datos reales
            persistidos; el PDF sigue siendo la copia formal y auditable.
          </p>
          <div className="flex flex-wrap gap-2 mt-3">
            <span className="artifact-chip"><MonitorPlay size={12}/> Modo presentación</span>
            <span className="artifact-chip"><Radar size={12}/> Scans reales</span>
            <span className="artifact-chip"><ShieldAlert size={12}/> Hallazgos filtrables</span>
            <span className="artifact-chip"><Sparkles size={12}/> Motion suave</span>
          </div>
        </div>
        <button
          className="btn-primary flex items-center gap-2 shrink-0"
          disabled={!selected}
          onClick={()=>navigate(`/reports/artifact?project_id=${selected}`)}>
          Abrir Artifact <ArrowRight size={14}/>
        </button>
      </div>

      {/* Tipos de informe */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {REPORT_TYPES.map(rt => (
          <div key={rt.value} className="card-glow flex flex-col gap-3">
            <div className="flex items-start gap-3">
              <div className={`w-9 h-9 rounded-lg bg-${rt.color}-glow border border-${rt.color} flex items-center justify-center shrink-0`}>
                <rt.Icon size={17} className={`text-${rt.color}`} />
              </div>
              <div className="flex-1">
                <h3 className="text-sm font-bold text-slate-100">{rt.label}</h3>
                <p className="text-xs text-slate-500 mt-1 leading-relaxed">{rt.desc}</p>
              </div>
            </div>
            <button
              className={`btn-primary flex items-center justify-center gap-2 w-full ${
                generating && generating !== rt.value ? 'opacity-50' : ''
              }`}
              disabled={!selected || !!generating}
              onClick={() => handleGenerate(rt.value)}>
              {generating === rt.value
                ? <><Loader2 size={14} className="animate-spin"/> Generando PDF...</>
                : <><Download size={14}/> Generar {rt.label}</>
              }
            </button>
          </div>
        ))}
      </div>

      <div className="card-glow">
        <h3 className="section-title mb-3"><Download size={15} className="text-accent"/> Exportar hallazgos</h3>
        <p className="text-xs text-slate-500 mb-4">
          Exportación de hallazgos para bug bounty, trackers, pipelines SAST y anexos técnicos.
        </p>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {[
            ['json', 'JSON', FileJson],
            ['csv', 'CSV', FileSpreadsheet],
            ['sarif', 'SARIF', Braces],
            ['markdown', 'Markdown', FileText],
          ].map(([format, label, Icon]) => (
            <button key={format}
              className="btn-ghost flex items-center justify-center gap-2"
              disabled={!selected || !!exporting}
              onClick={() => handleExport(format)}>
              {exporting === format ? <Loader2 size={14} className="animate-spin"/> : <Icon size={14}/>}
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="card-glow">
        <h3 className="section-title mb-3"><FileText size={15} className="text-accent"/> Sobre los informes</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs text-slate-400">
          <div className="space-y-1">
            <p>• Los informes se generan en PDF con presentación corporativa y portada formal</p>
            <p>• Incluyen branding, clasificación, métricas y datos del proyecto</p>
            <p>• Las vulnerabilidades se ordenan por severidad</p>
          </div>
          <div className="space-y-1">
            <p>• El informe completo incluye todos los módulos y un resumen ejecutivo</p>
            <p>• Configurá el nombre de empresa en Configuración → Informes</p>
            <p>• Los informes se descargan directamente al navegador</p>
          </div>
        </div>
      </div>

      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)}/>}
    </div>
  )
}

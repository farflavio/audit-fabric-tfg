import { Fragment, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { vulns as api, projects as projectsApi, ai, tools as toolsApi } from '../services/api'
import { PageHeader, SeverityBadge, StatusBadge, Modal, Confirm, Empty, Spinner, Toast } from '../components/ui'
import { Plus, Trash2, Edit2, Bot, ChevronDown, ChevronUp, Search, Zap, ExternalLink, Flame, UserCheck, CalendarClock, Target, Gauge, AlertTriangle, CheckCircle2 } from 'lucide-react'

const SEVERITIES = ['critical','high','medium','low','info']
const STATUSES   = ['open','in_progress','resolved','accepted']
const EXPOSURES  = ['internet','external','partner','internal','isolated']
const RISK_COLOR = { critical: 'text-danger', high: 'text-warn', medium: 'text-purple', low: 'text-ok', info: 'text-slate-400' }

function RiskBadge({ level }) {
  return <span className={`badge ${level === 'critical' ? 'badge-critical' : level === 'high' ? 'badge-high' : level === 'medium' ? 'badge-medium' : level === 'low' ? 'badge-low' : 'badge-info'}`}>{level || 'info'}</span>
}

function RiskMetric({ label, value, icon: Icon, tone = 'accent', sub }) {
  const cls = {
    accent: 'border-accent bg-accent-glow text-accent',
    danger: 'border-danger bg-danger-glow text-danger',
    warn: 'border-warn bg-warn-glow text-warn',
    ok: 'border-ok bg-ok-glow text-ok',
    purple: 'border-purple bg-purple-glow text-purple',
  }[tone] || 'border-accent bg-accent-glow text-accent'
  return (
    <div className="bg-bg-900 border border-bg-700 rounded-lg p-3 flex items-center gap-3">
      <div className={`w-9 h-9 rounded-lg border flex items-center justify-center ${cls}`}><Icon size={17} /></div>
      <div className="min-w-0">
        <div className="text-xl font-bold font-mono text-slate-100">{value}</div>
        <div className="text-xs text-slate-500">{label}</div>
        {sub && <div className="text-xs text-slate-600 truncate">{sub}</div>}
      </div>
    </div>
  )
}

function Heatmap({ items, title = 'Mapa de calor riesgo' }) {
  const cells = {}
  items.forEach(v => {
    const key = `${v.risk_likelihood || 3}:${v.risk_impact || 3}`
    cells[key] = (cells[key] || 0) + 1
  })
  const color = (l, i, count) => {
    if (!count) return 'bg-bg-950 border-bg-800 text-slate-700'
    const score = l * i
    if (score >= 20) return 'bg-danger-glow border-danger text-danger'
    if (score >= 12) return 'bg-warn-glow border-warn text-warn'
    if (score >= 6) return 'bg-purple-glow border-purple text-purple'
    return 'bg-ok-glow border-ok text-ok'
  }
  const label = n => ({1:'Muy bajo',2:'Bajo',3:'Medio',4:'Alto',5:'Muy alto'}[n])
  const zone = score => score >= 20 ? 'Crítico' : score >= 12 ? 'Alto' : score >= 6 ? 'Medio' : 'Bajo'
  return (
    <div className="card-glow">
      <div className="flex items-start justify-between gap-3 mb-3">
        <div>
          <h3 className="section-title"><Flame size={15} className="text-warn"/> {title}</h3>
          <p className="text-xs text-slate-500 mt-1">Cada celda agrupa hallazgos por probabilidad e impacto. El número dentro es la cantidad de riesgos.</p>
        </div>
      </div>
      <div className="grid grid-cols-[78px_repeat(5,minmax(34px,1fr))] gap-1 text-xs">
        <div className="text-slate-600 flex items-end">Impacto</div>
        {[1,2,3,4,5].map(i => <div key={i} className="text-center text-slate-500" title={`Impacto ${i}: ${label(i)}`}>I{i}</div>)}
        {[5,4,3,2,1].map(l => (
          <Fragment key={l}>
            <div className="text-slate-500 flex items-center" title={`Probabilidad ${l}: ${label(l)}`}>P{l} · {label(l)}</div>
            {[1,2,3,4,5].map(i => {
              const count = cells[`${l}:${i}`] || 0
              const score = l * i
              return <div key={`${l}:${i}`} title={`Probabilidad ${l} (${label(l)}) x Impacto ${i} (${label(i)}) = ${score} · Zona ${zone(score)} · ${count} hallazgo(s)`} className={`h-10 rounded border flex flex-col items-center justify-center font-mono ${color(l, i, count)}`}><span>{count || ''}</span><span className="text-[9px] opacity-60">{count ? zone(score) : ''}</span></div>
            })}
          </Fragment>
        ))}
      </div>
      <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
        <div className="bg-bg-950 rounded p-2 text-slate-400"><span className="text-slate-500">P</span> Probabilidad: facilidad de ocurrencia o explotación.</div>
        <div className="bg-bg-950 rounded p-2 text-slate-400"><span className="text-slate-500">I</span> Impacto: daño técnico/negocio si ocurre.</div>
        <div className="bg-bg-950 rounded p-2 text-slate-400"><span className="text-slate-500">A</span> Criticidad activo: peso adicional usado en el score.</div>
        <div className="bg-bg-950 rounded p-2 text-slate-400"><span className="text-slate-500">Score</span> Combina severidad, P, I, A y exposición.</div>
      </div>
      <div className="mt-3 flex flex-wrap gap-2 text-xs">
        <span className="badge-low">Bajo 1-5</span>
        <span className="badge-medium">Medio 6-11</span>
        <span className="badge-high">Alto 12-19</span>
        <span className="badge-critical">Crítico 20-25</span>
      </div>
    </div>
  )
}

function VulnForm({ initial = {}, projects, onSave, onCancel }) {
  const [form, setForm] = useState({
    project_id: '', title: '', description: '', severity: 'high',
    cvss_score: '', cve_id: '', status: 'open', proof: '', remediation: '',
    risk_likelihood: 3, risk_impact: 3, asset_criticality: 3, exposure_level: 'external',
    remediation_owner: '', due_date: '', business_impact: '', accepted_reason: '', ...initial
  })
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }))
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3">
        <div className="col-span-2">
          <label className="label">Proyecto *</label>
          <select className="select" value={form.project_id} onChange={e => set('project_id', e.target.value)}>
            <option value="">— Seleccioná proyecto —</option>
            {projects.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
        </div>
        <div className="col-span-2">
          <label className="label">Título *</label>
          <input className="input" value={form.title} onChange={e => set('title', e.target.value)} placeholder="SQL Injection en /api/login" />
        </div>
        <div>
          <label className="label">Severidad</label>
          <select className="select" value={form.severity} onChange={e => set('severity', e.target.value)}>
            {SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div>
          <label className="label">Estado</label>
          <select className="select" value={form.status} onChange={e => set('status', e.target.value)}>
            {STATUSES.map(s => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
          </select>
        </div>
        <div>
          <label className="label">CVSS Score</label>
          <input className="input" type="number" min="0" max="10" step="0.1" value={form.cvss_score || ''} onChange={e => set('cvss_score', e.target.value)} placeholder="9.8" />
        </div>
        <div>
          <label className="label">CVE ID</label>
          <input className="input font-mono" value={form.cve_id || ''} onChange={e => set('cve_id', e.target.value)} placeholder="CVE-2024-12345" />
        </div>
        <div>
          <label className="label">Probabilidad (1-5)</label>
          <input className="input" type="number" min="1" max="5" value={form.risk_likelihood || 3} onChange={e => set('risk_likelihood', parseInt(e.target.value || '3'))} />
        </div>
        <div>
          <label className="label">Impacto (1-5)</label>
          <input className="input" type="number" min="1" max="5" value={form.risk_impact || 3} onChange={e => set('risk_impact', parseInt(e.target.value || '3'))} />
        </div>
        <div>
          <label className="label">Criticidad activo (1-5)</label>
          <input className="input" type="number" min="1" max="5" value={form.asset_criticality || 3} onChange={e => set('asset_criticality', parseInt(e.target.value || '3'))} />
        </div>
        <div>
          <label className="label">Exposición</label>
          <select className="select" value={form.exposure_level || 'external'} onChange={e => set('exposure_level', e.target.value)}>
            {EXPOSURES.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div>
          <label className="label">Responsable</label>
          <input className="input" value={form.remediation_owner || ''} onChange={e => set('remediation_owner', e.target.value)} placeholder="Equipo / persona owner" />
        </div>
        <div>
          <label className="label">Vencimiento</label>
          <input className="input" type="date" value={form.due_date || ''} onChange={e => set('due_date', e.target.value)} />
        </div>
        <div className="col-span-2">
          <label className="label">Descripción</label>
          <textarea className="input h-20 resize-none" value={form.description} onChange={e => set('description', e.target.value)} />
        </div>
        <div className="col-span-2">
          <label className="label">Evidencia / PoC</label>
          <textarea className="input h-20 resize-none font-mono text-xs" value={form.proof} onChange={e => set('proof', e.target.value)} placeholder="curl -X POST ..." />
        </div>
        <div className="col-span-2">
          <label className="label">Impacto de negocio</label>
          <textarea className="input h-16 resize-none" value={form.business_impact || ''} onChange={e => set('business_impact', e.target.value)} placeholder="Qué proceso, dato o servicio queda afectado" />
        </div>
        <div className="col-span-2">
          <label className="label">Remediación</label>
          <textarea className="input h-16 resize-none" value={form.remediation || ''} onChange={e => set('remediation', e.target.value)} />
        </div>
        {form.status === 'accepted' && (
          <div className="col-span-2">
            <label className="label">Justificación de aceptación de riesgo</label>
            <textarea className="input h-16 resize-none" value={form.accepted_reason || ''} onChange={e => set('accepted_reason', e.target.value)} />
          </div>
        )}
      </div>
      <div className="flex gap-3 justify-end pt-2">
        <button className="btn-ghost" onClick={onCancel}>Cancelar</button>
        <button className="btn-primary" onClick={() => onSave(form)} disabled={!form.title || !form.project_id}>
          {initial.id ? 'Guardar' : 'Registrar'}
        </button>
      </div>
    </div>
  )
}

function VulnRow({ v, onEdit, onDelete, onAI }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <tr className="table-row" onClick={() => setOpen(o => !o)}>
        <td className="td"><SeverityBadge severity={v.severity} /></td>
        <td className="td font-medium text-slate-200 max-w-xs truncate">{v.title}</td>
        <td className="td"><RiskBadge level={v.risk_level} /> <span className="font-mono text-xs text-slate-500 ml-1">{v.risk_score || '—'}</span></td>
        <td className="td text-xs text-slate-300">{v.remediation_owner || 'Sin responsable'}</td>
        <td className="td font-mono text-xs text-slate-400">{v.due_date || '—'}</td>
        <td className="td"><StatusBadge status={v.status} /></td>
        <td className="td">
          <div className="flex items-center gap-1" onClick={e => e.stopPropagation()}>
            <button className="btn-ghost p-1.5" onClick={() => onAI(v)} title="Analizar con IA"><Bot size={13} className="text-accent" /></button>
            <button className="btn-ghost p-1.5" onClick={() => onAI(v, true)} title="Validación guiada"><Zap size={13} className="text-warn" /></button>
            <button className="btn-ghost p-1.5" onClick={() => onEdit(v)}><Edit2 size={13} /></button>
            <button className="btn-ghost p-1.5 text-danger" onClick={() => onDelete(v)}><Trash2 size={13} /></button>
          </div>
        </td>
        <td className="td text-slate-600">{open ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}</td>
      </tr>
      {open && (
        <tr className="bg-bg-900">
          <td colSpan={8} className="px-4 py-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs text-slate-400">
              {v.description && <div><span className="text-slate-500 font-medium block mb-1">Descripción</span>{v.description}</div>}
              <div>
                <span className="text-slate-500 font-medium block mb-1">CVE / CVSS</span>
                <div className="flex flex-wrap gap-2">
                  <span className="badge-info font-mono">{v.cve_id || 'Sin CVE registrado'}</span>
                  <span className="badge-accepted font-mono">CVSS {v.cvss_score || '—'}</span>
                  <span className="badge-info font-mono">P{v.risk_likelihood}/I{v.risk_impact}/A{v.asset_criticality}</span>
                  <span className="badge-info font-mono">{v.exposure_level}</span>
                  <span className="badge-info font-mono">{v.priority}</span>
                </div>
              </div>
              {v.proof && <div><span className="text-slate-500 font-medium block mb-1">Evidencia</span><pre className="font-mono bg-bg-950 rounded p-2 overflow-x-auto">{v.proof}</pre></div>}
              {v.business_impact && <div><span className="text-slate-500 font-medium block mb-1">Impacto de negocio</span>{v.business_impact}</div>}
              {v.accepted_reason && <div><span className="text-slate-500 font-medium block mb-1">Aceptación de riesgo</span>{v.accepted_reason}</div>}
              {v.remediation && <div className="col-span-2"><span className="text-slate-500 font-medium block mb-1">Remediación</span>{v.remediation}</div>}
            </div>
          </td>
        </tr>
      )}
    </>
  )
}

export default function Vulnerabilities() {
  const [searchParams] = useSearchParams()
  const [data, setData]     = useState([])
  const [projs, setProjs]   = useState([])
  const [loading, setLoading] = useState(true)
  const [modal, setModal]   = useState(null)
  const [toDelete, setToDelete] = useState(null)
  const [toast, setToast]   = useState(null)
  const [detailModal, setDetailModal] = useState(null)
  const [detailText, setDetailText] = useState('')
  const [detailPlaybook, setDetailPlaybook] = useState(null)
  const [detailExploit, setDetailExploit] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [filters, setFilters] = useState(() => ({ project_id: searchParams.get('project_id') || '', severity: '', status: '', search: '', view: 'open' }))

  const load = async () => {
    setLoading(true)
    try {
      const [vs, ps] = await Promise.all([api.list(), projectsApi.list()])
      setData(vs); setProjs(ps); setFilters(f => ({ ...f, project_id: f.project_id || ps[0]?.id || '' }))
    } catch(e) { console.error(e) } finally { setLoading(false) }
  }
  useEffect(() => { load() }, [])

  const showToast = (msg, type = 'ok') => { setToast({ msg, type }); setTimeout(() => setToast(null), 3000) }

  const handleSave = async (form) => {
    try {
      const payload = { ...form, cvss_score: form.cvss_score ? parseFloat(form.cvss_score) : null, risk_likelihood: parseInt(form.risk_likelihood || 3), risk_impact: parseInt(form.risk_impact || 3), asset_criticality: parseInt(form.asset_criticality || 3), due_date: form.due_date || null }
      if (form.id) await api.update(form.id, payload)
      else await api.create(payload)
      showToast(form.id ? 'Actualizado' : 'Registrado')
      setModal(null); load()
    } catch(e) { showToast(e.message, 'error') }
  }

  const handleDelete = async () => {
    try { await api.delete(toDelete.id); showToast('Eliminado'); setToDelete(null); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const buildExploitQuery = (vuln) => {
    const parts = [vuln.cve_id, vuln.title, vuln.description]
      .map(v => (v || '').trim())
      .filter(Boolean)
    return parts.length > 0 ? parts.join(' ') : vuln.title
  }

  const handleAI = async (vuln, guided = false) => {
    setDetailModal(vuln)
    setDetailText('')
    setDetailPlaybook(null)
    setDetailExploit(null)
    setDetailLoading(true)
    try {
      const tasks = [ai.analyzeVuln(vuln)]
      if (guided) tasks.push(toolsApi.exploitSuggest({ query: buildExploitQuery(vuln) }))
      const [aiRes, exploitRes] = await Promise.all(tasks)
      setDetailText(aiRes.analysis || '')
      setDetailPlaybook(aiRes.playbook || null)
      setDetailExploit(exploitRes || null)
    } catch(e) { setDetailText('Error al conectar con IA: ' + e.message) }
    finally { setDetailLoading(false) }
  }

  const projectItems = data.filter(v => !filters.project_id || v.project_id === filters.project_id)
  const filtered = projectItems.filter(v => {
    if (filters.view === 'open' && ['resolved','accepted'].includes(v.status)) return false
    if (filters.view === 'overdue' && (!v.due_date || ['resolved','accepted'].includes(v.status) || v.due_date >= new Date().toISOString().slice(0,10))) return false
    if (filters.view === 'unassigned' && v.remediation_owner) return false
    if (filters.severity && v.severity !== filters.severity) return false
    if (filters.status && v.status !== filters.status) return false
    if (filters.search && !`${v.title} ${v.description || ''} ${v.remediation_owner || ''}`.toLowerCase().includes(filters.search.toLowerCase())) return false
    return true
  })
  const selectedProject = projs.find(p => p.id === filters.project_id)
  const openItems = projectItems.filter(v => !['resolved','accepted'].includes(v.status))
  const overdueItems = openItems.filter(v => v.due_date && v.due_date < new Date().toISOString().slice(0,10))
  const unassignedItems = openItems.filter(v => !v.remediation_owner)
  const topRisk = [...projectItems].sort((a,b) => (b.risk_score || 0) - (a.risk_score || 0))[0]
  const avgRisk = projectItems.length ? (projectItems.reduce((sum, v) => sum + (Number(v.risk_score) || 0), 0) / projectItems.length).toFixed(1) : '0.0'

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <div className="bg-bg-900 border border-bg-700 rounded-lg p-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs text-accent font-mono uppercase"><Target size={14}/> Risk Command Center</div>
            <h1 className="text-xl font-bold text-slate-100 mt-1">Gestión de riesgo por proyecto</h1>
            <p className="text-sm text-slate-500 mt-1">Priorización operativa, responsables, vencimientos, aceptación de riesgo y cola de remediación.</p>
          </div>
          <div className="flex flex-col sm:flex-row gap-3">
            <select className="select min-w-72" value={filters.project_id} onChange={e => setFilters(f => ({ ...f, project_id: e.target.value }))}>
              {projs.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <button className="btn-primary flex items-center justify-center gap-2" onClick={() => setModal({ project_id: filters.project_id })}><Plus size={15}/> Registrar riesgo</button>
          </div>
        </div>
        {selectedProject && (
          <div className="mt-4 grid grid-cols-2 lg:grid-cols-5 gap-3">
            <RiskMetric label="Riesgos abiertos" value={openItems.length} icon={AlertTriangle} tone={openItems.length ? 'warn' : 'ok'} sub={selectedProject.client || selectedProject.name} />
            <RiskMetric label="Score promedio" value={avgRisk} icon={Gauge} tone="purple" sub="ponderado por exposición" />
            <RiskMetric label="Sin responsable" value={unassignedItems.length} icon={UserCheck} tone={unassignedItems.length ? 'danger' : 'ok'} sub="requiere owner" />
            <RiskMetric label="Vencidos" value={overdueItems.length} icon={CalendarClock} tone={overdueItems.length ? 'danger' : 'ok'} sub="SLA incumplido" />
            <RiskMetric label="Top riesgo" value={topRisk?.risk_score || '—'} icon={Flame} tone={topRisk?.risk_level === 'critical' ? 'danger' : 'warn'} sub={topRisk?.title || 'sin hallazgos'} />
          </div>
        )}
      </div>

      <div className="flex flex-wrap gap-2">
        {[['open','Abiertos'], ['all','Todos'], ['overdue','Vencidos'], ['unassigned','Sin responsable']].map(([key, label]) => (
          <button key={key} className={`btn text-xs ${filters.view === key ? 'btn-primary' : 'btn-ghost'}`} onClick={() => setFilters(f => ({ ...f, view: key }))}>{label}</button>
        ))}
        <div className="relative flex-1 min-w-56">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input className="input pl-9" placeholder="Buscar título, descripción u owner..." value={filters.search}
            onChange={e => setFilters(f => ({ ...f, search: e.target.value }))} />
        </div>
        <select className="select w-36" value={filters.severity} onChange={e => setFilters(f => ({ ...f, severity: e.target.value }))}>
          <option value="">Severidad</option>
          {SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className="select w-36" value={filters.status} onChange={e => setFilters(f => ({ ...f, status: e.target.value }))}>
          <option value="">Estado</option>
          {STATUSES.map(s => <option key={s} value={s}>{s.replace('_',' ')}</option>)}
        </select>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[1.1fr_0.9fr_1fr] gap-4">
        <Heatmap items={projectItems} title={`Mapa de calor · ${selectedProject?.name || 'Proyecto'}`} />
        <div className="card-glow">
          <h3 className="section-title mb-3"><UserCheck size={15} className="text-accent"/> Responsables</h3>
          <div className="space-y-2 max-h-48 overflow-y-auto">
            {Object.entries(filtered.reduce((acc, v) => { const k = v.remediation_owner || 'Sin responsable'; acc[k] = (acc[k] || 0) + 1; return acc }, {})).map(([owner, count]) => (
              <div key={owner} className="flex justify-between gap-3 text-xs bg-bg-900 rounded px-3 py-2"><span className="text-slate-300 truncate">{owner}</span><span className="font-mono text-accent">{count}</span></div>
            ))}
          </div>
        </div>
        <div className="card-glow">
          <h3 className="section-title mb-3"><CalendarClock size={15} className="text-warn"/> Cola priorizada</h3>
          <div className="space-y-2 max-h-48 overflow-y-auto">
            {[...filtered].filter(v => !['resolved','accepted'].includes(v.status)).sort((a,b) => (b.risk_score || 0) - (a.risk_score || 0)).slice(0,6).map(v => (
              <div key={v.id} className="bg-bg-900 rounded px-3 py-2 text-xs">
                <div className="flex justify-between gap-2"><span className="text-slate-200 truncate">{v.title}</span><span className={`font-mono ${RISK_COLOR[v.risk_level] || 'text-slate-400'}`}>{v.risk_score}</span></div>
                <div className="text-slate-500 mt-1">{v.remediation_owner || 'Sin responsable'} · {v.due_date || 'sin vencimiento'}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="flex items-center justify-between">
        <div className="text-sm text-slate-400">Mostrando <span className="font-mono text-accent">{filtered.length}</span> de <span className="font-mono">{projectItems.length}</span> riesgos del proyecto</div>
        {overdueItems.length === 0 ? <div className="text-xs text-ok flex items-center gap-1"><CheckCircle2 size={13}/> Sin vencidos</div> : <div className="text-xs text-danger">{overdueItems.length} riesgo(s) vencidos</div>}
      </div>

      {/* Table */}
      <div className="card-glow overflow-x-auto p-0 rounded-lg">
        {loading ? (
          <div className="flex justify-center py-16"><Spinner size={24} /></div>
        ) : filtered.length === 0 ? (
          <Empty message="Sin vulnerabilidades" />
        ) : (
          <table className="w-full">
            <thead>
              <tr className="border-b border-bg-700">
                <th className="th">Severidad</th><th className="th">Título</th>
                <th className="th">Riesgo</th><th className="th">Owner</th>
                <th className="th">Vence</th><th className="th">Estado</th><th className="th">Acciones</th><th className="th" />
              </tr>
            </thead>
            <tbody>
              {filtered.map(v => (
                <VulnRow key={v.id} v={v}
                  onEdit={setModal} onDelete={setToDelete} onAI={handleAI} />
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Forms / Modals */}
      {modal !== null && (
        <Modal title={modal.id ? 'Editar vulnerabilidad' : 'Registrar vulnerabilidad'} onClose={() => setModal(null)} wide>
          <VulnForm initial={modal} projects={projs} onSave={handleSave} onCancel={() => setModal(null)} />
        </Modal>
      )}

      {toDelete && (
        <Confirm message={`¿Eliminar "${toDelete.title}"?`} onConfirm={handleDelete} onCancel={() => setToDelete(null)} />
      )}

      {detailModal && (
        <Modal title={`Análisis de vulnerabilidad: ${detailModal.title}`} onClose={() => setDetailModal(null)} wide>
          {detailLoading ? (
            <div className="flex items-center gap-3 py-8 text-slate-400"><Spinner /> Analizando vulnerabilidad...</div>
          ) : (
            <div className="space-y-5">
              {detailPlaybook && (
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="card border border-bg-700">
                    <div className="text-xs uppercase tracking-wide text-slate-500 mb-2">Base del análisis</div>
                    <div className="text-sm text-slate-200 font-medium">{detailPlaybook.basis?.title}</div>
                    <div className="text-xs text-slate-400 mt-2">{detailPlaybook.basis?.summary}</div>
                    <div className="mt-3 space-y-1 text-xs text-slate-400">
                      <div><span className="text-slate-500">Severidad:</span> {detailPlaybook.basis?.severity}</div>
                      <div><span className="text-slate-500">CVSS:</span> {detailPlaybook.basis?.cvss}</div>
                      <div><span className="text-slate-500">Señales:</span> {(detailPlaybook.basis?.signals || []).join(', ') || 'título y descripción'}</div>
                    </div>
                  </div>
                  <div className="card border border-bg-700">
                    <div className="text-xs uppercase tracking-wide text-slate-500 mb-2">Automatización posible</div>
                    <div className="text-sm text-slate-200">
                      {detailPlaybook.automation?.possible || 'parcial'}
                    </div>
                    <div className="text-xs text-slate-400 mt-2">Consulta: {detailPlaybook.automation?.query || 'sin consulta automática'}</div>
                    <div className="flex flex-wrap gap-2 mt-3">
                      {(detailPlaybook.automation?.tools || []).map(tool => (
                        <span key={tool} className="badge-info">{tool}</span>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              <div className="grid gap-3 md:grid-cols-2">
                <div className="card border border-bg-700">
                  <div className="text-xs uppercase tracking-wide text-slate-500 mb-2">Cómo validar</div>
                  {detailPlaybook ? (
                    <div className="space-y-2 text-sm text-slate-300">
                      <div>{detailPlaybook.validation?.primary}</div>
                      <div>{detailPlaybook.validation?.secondary}</div>
                      <div className="text-xs text-slate-500">{detailPlaybook.validation?.manual_fallback}</div>
                    </div>
                  ) : (
                    <div className="text-sm text-slate-400 whitespace-pre-wrap">{detailText}</div>
                  )}
                </div>
                <div className="card border border-bg-700">
                  <div className="text-xs uppercase tracking-wide text-slate-500 mb-2">Evidencias a capturar</div>
                  <ul className="space-y-2 text-sm text-slate-300">
                    {(detailPlaybook?.evidence?.items || []).map((item, idx) => (
                      <li key={idx} className="flex gap-2">
                        <span className="text-accent">•</span>
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              {detailExploit && (
                <div className="card border border-bg-700">
                  <div className="flex items-center justify-between gap-3 mb-3">
                    <div className="text-xs uppercase tracking-wide text-slate-500">Sugerencias de explotación / validación</div>
                    {detailExploit.query && <span className="text-xs text-slate-500 font-mono">{detailExploit.query}</span>}
                  </div>
                  {detailExploit.exploits?.length > 0 && (
                    <div className="space-y-2 mb-4">
                      {detailExploit.exploits.map((exp, i) => (
                        <div key={i} className="bg-bg-950 rounded-lg px-3 py-2 text-xs">
                          <div className="text-slate-200 font-medium">{exp.title}</div>
                          <div className="text-slate-500 mt-1 flex flex-wrap gap-3">
                            {exp.edb_id && <span className="font-mono text-accent">EDB {exp.edb_id}</span>}
                            {exp.type && <span>{exp.type}</span>}
                            {exp.platform && <span>{exp.platform}</span>}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                  {detailExploit.tools_suggested?.length > 0 && (
                    <div className="space-y-2">
                      {detailExploit.tools_suggested.map((item, i) => (
                        <div key={i} className="flex items-start justify-between gap-3 bg-bg-950 rounded-lg px-3 py-2 text-xs">
                          <div>
                            <div className="text-slate-200">{item.tool}</div>
                            <div className="text-slate-500">Categoría: {item.category}</div>
                          </div>
                          <button className="text-accent text-xs flex items-center gap-1" onClick={() => navigator.clipboard.writeText(item.tool)}>
                            <ExternalLink size={12} /> Copiar
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                  {detailExploit.attack_vectors?.length > 0 && (
                    <div className="mt-4 text-xs text-slate-400">
                      <div className="text-slate-500 mb-2">Vectores de ataque sugeridos</div>
                      <ul className="space-y-1">
                        {detailExploit.attack_vectors.map((line, i) => (
                          <li key={i}>• {line}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}

              {!detailExploit && detailText && (
                <pre className="whitespace-pre-wrap text-sm text-slate-300 font-sans bg-bg-950 rounded-xl p-4">{detailText}</pre>
              )}
            </div>
          )}
        </Modal>
      )}

      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  )
}

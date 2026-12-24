import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { automation as automationApi, projects as projectsApi } from '../services/api'
import { Modal, PageHeader, Spinner, Toast } from '../components/ui'
import AIReviewArtifact from './AIReviewArtifact'
import {
  CalendarClock, Mail, Play, Save, Plus, Trash2, RefreshCw,
  CheckCircle2, Circle, Layers3, ArrowRight, Settings2, Eye, History, FileText, Bot, ShieldCheck
} from 'lucide-react'

const DEFAULT_JOB = {
  project_id: '',
  name: '',
  description: '',
  target_type: 'domain',
  target_value: '',
  preset: 'external_baseline',
  frequency: 'monthly',
  day_of_month: 1,
  day_of_week: 1,
  time_of_day: '08:00',
  timezone: 'UTC',
  selected_tools: [],
  tool_profiles: { nmap: 'quick', enum4linux: 'quick' },
  report_type: 'full',
  recipient_emails: [],
  cc_emails: [],
  bcc_emails: [],
  enabled: true,
  send_email: true,
  attach_pdf: true,
  subject_template: 'AuditFabric | {name} | {status}',
  notes: '',
}

const DEFAULT_MAIL = {
  enabled: false,
  host: '',
  port: 587,
  security: 'starttls',
  username: '',
  password: '',
  from_name: 'AuditFabric',
  from_email: '',
  reply_to: '',
  default_to: '',
  default_cc: '',
  default_bcc: '',
}

function csvToArray(value) {
  return (value || '').split(',').map(v => v.trim()).filter(Boolean)
}

function arrayToCsv(value) {
  return (value || []).join(', ')
}

function ToolCheckboxes({ tools, selected, onChange }) {
  return (
    <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3 max-h-72 overflow-y-auto pr-1">
      {Object.entries(tools || {}).map(([key, meta]) => {
        const checked = selected.includes(key)
        return (
          <label key={key} className={`rounded-lg border p-3 text-xs cursor-pointer ${checked ? 'border-accent bg-accent/10 text-slate-100' : 'border-bg-700 text-slate-500'}`}>
            <input
              type="checkbox"
              className="mr-2"
              checked={checked}
              onChange={e => onChange(key, e.target.checked)}
            />
            <span className="font-mono text-accent">{key}</span>
            <div className="mt-1 text-slate-400 leading-snug">{meta.desc}</div>
          </label>
        )
      })}
    </div>
  )
}

function executiveTitle(name = '') {
  if (/pentest delegado ia/i.test(name)) return name.replace(/pentest delegado ia/i, 'Evaluación de Seguridad Asistida por Inteligencia Artificial')
  return name
}

function JobCard({ job, presets, onEdit, onRun, onDelete, onOpen, launching }) {
  const preset = presets?.[job.preset]
  const delegated = (job.name || '').toLowerCase().includes('pentest delegado ia') || (job.notes || '').toLowerCase().includes('aprobación humana')
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={() => onOpen(job)}
      onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') onOpen(job) }}
      className="bg-bg-900 border border-bg-700 rounded-lg p-4 space-y-3 cursor-pointer transition-all hover:border-accent/50 hover:-translate-y-0.5 hover:shadow-lg"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <div className="text-sm font-semibold text-slate-100">{executiveTitle(job.name)}</div>
            {delegated && <span className="badge-info"><Bot size={10}/> IA delegado</span>}
          </div>
          <div className="text-xs text-slate-500 mt-1">{job.target_value} · {preset?.label || job.preset}</div>
        </div>
        <span className={job.active_run ? 'badge-info' : job.enabled ? 'badge-low' : 'badge-critical'}>
          {job.active_run ? 'Ejecutando ahora' : job.enabled ? 'programado' : 'sin programación activa'}
        </span>
      </div>
      <div className="grid grid-cols-2 gap-2 text-xs text-slate-400">
        <div className="bg-bg-950 rounded-lg p-2">Frecuencia: <span className="text-slate-200">{job.frequency}</span></div>
        <div className="bg-bg-950 rounded-lg p-2">Próxima: <span className="text-slate-200">{job.next_run_at || 'sin fecha'}</span></div>
        <div className="bg-bg-950 rounded-lg p-2">Última: <span className="text-slate-200">{job.last_run_at || 'nunca'}</span></div>
        <div className="bg-bg-950 rounded-lg p-2">PDF: <span className="text-slate-200">{job.attach_pdf ? 'sí' : 'no'}</span></div>
      </div>
      <div className="flex flex-wrap gap-2">
        <button type="button" className="btn-ghost text-xs flex items-center gap-2" onClick={e => { e.stopPropagation(); onOpen(job) }}>
          <Eye size={13}/> Ver detalle
        </button>
        <button type="button" className="btn-ghost text-xs flex items-center gap-2" onClick={e => { e.stopPropagation(); onEdit(job) }}>
          <Settings2 size={13}/> Editar
        </button>
        <button type="button" className="btn-primary text-xs flex items-center gap-2" disabled={launching || job.active_run} onClick={e => { e.stopPropagation(); onRun(job.id, job.last_run_at ? 'retest' : 'manual') }}>
          {launching || job.active_run ? <Spinner size={13}/> : <Play size={13}/>} {launching ? 'Iniciando...' : job.active_run ? 'En ejecución' : job.last_run_at ? 'Iniciar retest' : 'Ejecutar evaluación'}
        </button>
        <button type="button" className="btn-ghost text-xs flex items-center gap-2" onClick={e => { e.stopPropagation(); onDelete(job.id) }}>
          <Trash2 size={13}/> Eliminar
        </button>
      </div>
    </div>
  )
}

export default function Automation() {
  const navigate = useNavigate()
  const [projects, setProjects] = useState([])
  const [presets, setPresets] = useState({})
  const [tools, setTools] = useState({})
  const [jobs, setJobs] = useState([])
  const [mail, setMail] = useState(DEFAULT_MAIL)
  const [tab, setTab] = useState('jobs')
  const [form, setForm] = useState(DEFAULT_JOB)
  const [editingId, setEditingId] = useState(null)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [mailSaving, setMailSaving] = useState(false)
  const [testingMail, setTestingMail] = useState(false)
  const [toast, setToast] = useState(null)
  const [detailJob, setDetailJob] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [launchingJobId, setLaunchingJobId] = useState(null)
  const [analyzingRunId, setAnalyzingRunId] = useState(null)
  const [publishingPlanRunId, setPublishingPlanRunId] = useState(null)
  const [presentationRunId, setPresentationRunId] = useState(null)

  const showToast = (msg, type = 'ok') => {
    setToast({ msg, type })
    setTimeout(() => setToast(null), 3000)
  }

  useEffect(() => {
    const load = async () => {
      setLoading(true)
      try {
        const [ps, pr, tl, js, mc] = await Promise.all([
          projectsApi.list(),
          automationApi.presets(),
          automationApi.tools(),
          automationApi.listJobs(),
          automationApi.mailConfig(),
        ])
        setProjects(ps)
        setPresets(pr)
        setTools(tl)
        setJobs(js)
        setMail(mc)
      } catch (e) {
        showToast(e.message || 'No se pudo cargar automatización', 'error')
      } finally {
        setLoading(false)
      }
    }
    load()
  }, [])

  const activePresetTools = useMemo(() => {
    return presets?.[form.preset]?.tools || []
  }, [presets, form.preset])

  const refreshJobs = async () => setJobs(await automationApi.listJobs())
  const openJobDetail = async (job) => {
    setDetailJob({ ...job, runs: [] })
    setDetailLoading(true)
    try {
      const full = await automationApi.getJob(job.id)
      setDetailJob(full)
    } catch (e) {
      showToast(e.message || 'No se pudo cargar el detalle de la tarea', 'error')
    } finally {
      setDetailLoading(false)
    }
  }


  const toggleTool = (tool, checked) => {
    setForm(current => {
      const next = new Set(current.selected_tools)
      if (checked) next.add(tool)
      else next.delete(tool)
      return { ...current, selected_tools: [...next] }
    })
  }

  const editJob = (job) => {
    setEditingId(job.id)
    setForm({
      project_id: job.project_id || '',
      name: job.name || '',
      description: job.description || '',
      target_type: job.target_type || 'domain',
      target_value: job.target_value || '',
      preset: job.preset || 'external_baseline',
      frequency: job.frequency || 'monthly',
      day_of_month: job.day_of_month || 1,
      day_of_week: job.day_of_week || 1,
      time_of_day: job.time_of_day || '08:00',
      timezone: job.timezone || 'UTC',
      selected_tools: job.selected_tools || [],
      tool_profiles: { nmap: 'quick', enum4linux: 'quick', ...(job.tool_profiles || {}) },
      report_type: job.report_type || 'full',
      recipient_emails: job.recipient_emails || [],
      cc_emails: job.cc_emails || [],
      bcc_emails: job.bcc_emails || [],
      enabled: job.enabled ?? true,
      send_email: job.send_email ?? true,
      attach_pdf: job.attach_pdf ?? true,
      subject_template: job.subject_template || DEFAULT_JOB.subject_template,
      notes: job.notes || '',
    })
    setTab('jobs')
  }

  const resetForm = () => {
    setEditingId(null)
    setForm(DEFAULT_JOB)
  }

  const saveJob = async () => {
    if (!form.name.trim() || !form.target_value.trim() || !form.project_id) {
      showToast('Seleccioná un proyecto y completá nombre y objetivo', 'warn')
      return
    }
    setSaving(true)
    try {
      const payload = {
        ...form,
        recipient_emails: Array.isArray(form.recipient_emails) ? form.recipient_emails : csvToArray(form.recipient_emails),
        cc_emails: Array.isArray(form.cc_emails) ? form.cc_emails : csvToArray(form.cc_emails),
        bcc_emails: Array.isArray(form.bcc_emails) ? form.bcc_emails : csvToArray(form.bcc_emails),
        selected_tools: form.selected_tools || [],
        tool_profiles: form.tool_profiles || {},
      }
      if (editingId) await automationApi.updateJob(editingId, payload)
      else await automationApi.createJob(payload)
      await refreshJobs()
      showToast('Tarea guardada')
      resetForm()
    } catch (e) {
      showToast(e.message || 'No se pudo guardar la tarea', 'error')
    } finally {
      setSaving(false)
    }
  }

  const runJob = async (id, mode = 'manual') => {
    if (launchingJobId) return
    setLaunchingJobId(id)
    try {
      const outcome = mode === 'retest'
        ? await automationApi.retestJob(id)
        : await automationApi.runJob(id)
      if (outcome?.ok === false) throw new Error(outcome.error || 'No se pudo iniciar la auditoría')
      showToast(outcome?.message || 'Solicitud aceptada. Seguí el progreso en pantalla.')
      await refreshJobs()
      const detail = await automationApi.getJob(id)
      setDetailJob(detail)
    } catch (e) {
      showToast(e.message || 'No se pudo iniciar la ejecución.', 'error')
      try {
        setDetailJob(await automationApi.getJob(id))
      } catch (_) { /* Se conserva el error original. */ }
    } finally {
      setLaunchingJobId(null)
    }
  }

  const analyzeRun = async (jobId, runId) => {
    if (analyzingRunId) return
    setAnalyzingRunId(runId)
    showToast('Enviando evidencias resumidas al proveedor de IA configurado...')
    try {
      const review = await automationApi.analyzeRun(jobId, runId)
      setDetailJob(current => {
        if (!current || current.id !== jobId) return current
        return {
          ...current,
          runs: (current.runs || []).map(run => run.id === runId
            ? {...run, result_data: {...(run.result_data || {}), ai_review: review}}
            : run),
        }
      })
      setPresentationRunId(runId)
      showToast('Informe interactivo generado. Revisá las recomendaciones antes de aplicarlas.')
    } catch (error) {
      showToast(error.message || 'No se pudo generar el análisis con IA.', 'error')
    } finally {
      setAnalyzingRunId(null)
    }
  }

  const publishAIPlan = async (jobId, runId) => {
    if (publishingPlanRunId) return
    if (!window.confirm('¿Crear un borrador de plan de acción con recomendaciones IA? Requerirá revisión y aprobación humana.')) return
    setPublishingPlanRunId(runId)
    try {
      const response = await automationApi.createAIActionPlan(jobId, runId)
      const id = response.plan_id
      if (!id) throw new Error('El servidor no devolvió el identificador del plan.')
      setDetailJob(current => {
        if (!current || current.id !== jobId) return current
        return {
          ...current,
          runs: (current.runs || []).map(run => run.id === runId
            ? {...run, result_data: {...run.result_data, ai_action_plan_id: id}}
            : run),
        }
      })
      showToast('Borrador creado. Validá las recomendaciones en Planes de acción.')
      navigate(`/action-plans?project_id=${encodeURIComponent(detailJob?.project_id || '')}`)
    } catch (error) {
      showToast(error.message || 'No se pudo preparar el plan de mitigación.', 'error')
    } finally {
      setPublishingPlanRunId(null)
    }
  }

  const downloadReport = async (jobId, runId, snapshot = false) => {
    try {
      showToast(snapshot ? 'Descargando copia histórica de ejecución...' : 'Generando el informe consolidado con los datos del expediente...')
      const blob = await automationApi.downloadPDF(jobId, runId, snapshot)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = snapshot ? `auditfabric-ejecucion-original-${runId}.pdf` : `AuditFabric-informe-consolidado-${runId}.pdf`
      document.body.appendChild(link)
      link.click()
      link.remove()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (error) {
      showToast(error.message || 'El PDF no está disponible', 'error')
    }
  }

  useEffect(() => {
    if (!detailJob?.id) return undefined
    const id = detailJob.id
    const timer = setInterval(async () => {
      try {
        const updated = await automationApi.getJob(id)
        setDetailJob(current => current?.id === id ? updated : current)
      } catch (_) { /* Fallos transitorios no cierran el detalle. */ }
    }, 4000)
    return () => clearInterval(timer)
  }, [detailJob?.id])

  useEffect(() => {
    if (tab !== 'jobs') return undefined
    const timer = setInterval(() => {
      refreshJobs().catch(() => {})
    }, 5000)
    return () => clearInterval(timer)
  }, [tab])

  const deleteJob = async (id) => {
    try {
      await automationApi.deleteJob(id)
      await refreshJobs()
      showToast('Tarea eliminada')
    } catch (e) {
      showToast(e.message || 'No se pudo eliminar', 'error')
    }
  }

  const saveMail = async () => {
    setMailSaving(true)
    try {
      await automationApi.saveMailConfig(mail)
      showToast('Correo guardado')
    } catch (e) {
      showToast(e.message || 'No se pudo guardar el correo', 'error')
    } finally {
      setMailSaving(false)
    }
  }

  const testMail = async () => {
    setTestingMail(true)
    try {
      await automationApi.testMail(mail)
      showToast('Correo de prueba enviado')
    } catch (e) {
      showToast(e.message || 'No se pudo probar el correo', 'error')
    } finally {
      setTestingMail(false)
    }
  }

  if (loading) return <div className="flex items-center justify-center h-full"><Spinner size={32} /></div>

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <PageHeader title="Evaluaciones de Seguridad" subtitle="Auditorías asistidas por inteligencia artificial, revalidaciones y seguimiento ejecutivo" />

      <div className="flex flex-wrap gap-2">
        {[['jobs', 'Tareas programadas'], ['mail', 'Correo']].map(([id, label]) => (
          <button key={id} type="button" className={`btn text-xs ${tab === id ? 'btn-primary' : 'btn-ghost'}`} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </div>

      {tab === 'jobs' && (
        <div className="grid gap-6 xl:grid-cols-[420px_1fr]">
          <div className="card-glow space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h3 className="section-title"><CalendarClock size={15} className="text-accent"/> Configurar evaluación</h3>
              {editingId && <button type="button" className="btn-ghost text-xs" onClick={resetForm}>Cancelar edición</button>}
            </div>
            <div className="grid gap-3">
              <div>
                <label className="label">Proyecto</label>
                <select className="select" value={form.project_id} onChange={e => setForm(f => ({ ...f, project_id: e.target.value }))}>
                  <option value="">Seleccioná un proyecto autorizado</option>
                  {projects.map(p => <option key={p.id} value={p.id}>{p.name}{p.client ? ` (${p.client})` : ''}</option>)}
                </select>
              </div>
              <div>
                <label className="label">Nombre</label>
                <input className="input" value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} placeholder="Análisis mensual de exposición externa" />
              </div>
              <div>
                <label className="label">Objetivo</label>
                <input className="input" value={form.target_value} onChange={e => setForm(f => ({ ...f, target_value: e.target.value }))} placeholder="dominio.com o 1.2.3.4" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">Tipo de objetivo</label>
                  <select className="select" value={form.target_type} onChange={e => setForm(f => ({ ...f, target_type: e.target.value }))}>
                    <option value="domain">Dominio</option>
                    <option value="ip">IP</option>
                    <option value="url">URL</option>
                    <option value="range">Rango</option>
                  </select>
                </div>
                <div>
                  <label className="label">Preset</label>
                  <select className="select" value={form.preset} onChange={e => setForm(f => ({ ...f, preset: e.target.value }))}>
                    {Object.entries(presets).map(([key, meta]) => <option key={key} value={key}>{meta.label}</option>)}
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">Frecuencia</label>
                  <select className="select" value={form.frequency} onChange={e => setForm(f => ({ ...f, frequency: e.target.value }))}>
                    <option value="once">Una vez</option>
                    <option value="daily">Diaria</option>
                    <option value="weekly">Semanal</option>
                    <option value="monthly">Mensual</option>
                  </select>
                </div>
                <div>
                  <label className="label">Hora</label>
                  <input className="input font-mono" value={form.time_of_day} onChange={e => setForm(f => ({ ...f, time_of_day: e.target.value }))} placeholder="08:00" />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">Día del mes</label>
                  <input className="input" type="number" min="1" max="28" value={form.day_of_month} onChange={e => setForm(f => ({ ...f, day_of_month: Number(e.target.value) }))} />
                </div>
                <div>
                  <label className="label">Día de la semana</label>
                  <input className="input" type="number" min="0" max="6" value={form.day_of_week} onChange={e => setForm(f => ({ ...f, day_of_week: Number(e.target.value) }))} />
                </div>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="label">Reporte</label>
                  <select className="select" value={form.report_type} onChange={e => setForm(f => ({ ...f, report_type: e.target.value }))}>
                    <option value="executive">Ejecutivo</option>
                    <option value="technical">Técnico</option>
                    <option value="compliance">Cumplimiento</option>
                    <option value="full">Completo</option>
                  </select>
                </div>
                <div>
                  <label className="label">Timezone</label>
                  <input className="input font-mono" value={form.timezone} onChange={e => setForm(f => ({ ...f, timezone: e.target.value }))} />
                </div>
                <div>
                  <label className="label">Asunto</label>
                  <input className="input" value={form.subject_template} onChange={e => setForm(f => ({ ...f, subject_template: e.target.value }))} />
                </div>
              </div>
              <div>
                <label className="label">Destinatarios</label>
                <input className="input" value={arrayToCsv(form.recipient_emails)} onChange={e => setForm(f => ({ ...f, recipient_emails: csvToArray(e.target.value) }))} placeholder="ops@empresa.com, ciso@empresa.com" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">CC</label>
                  <input className="input" value={arrayToCsv(form.cc_emails)} onChange={e => setForm(f => ({ ...f, cc_emails: csvToArray(e.target.value) }))} />
                </div>
                <div>
                  <label className="label">BCC</label>
                  <input className="input" value={arrayToCsv(form.bcc_emails)} onChange={e => setForm(f => ({ ...f, bcc_emails: csvToArray(e.target.value) }))} />
                </div>
              </div>
              <div>
                <label className="label">Descripción</label>
                <textarea className="input h-20 resize-none" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
              </div>
              <div>
                <label className="label">Notas</label>
                <textarea className="input h-20 resize-none" value={form.notes} onChange={e => setForm(f => ({ ...f, notes: e.target.value }))} />
              </div>
              <div className="grid grid-cols-3 gap-3 text-xs">
                <label className="flex items-center gap-2 text-slate-300"><input type="checkbox" checked={form.enabled} onChange={e => setForm(f => ({ ...f, enabled: e.target.checked }))} /> Activa</label>
                <label className="flex items-center gap-2 text-slate-300"><input type="checkbox" checked={form.send_email} onChange={e => setForm(f => ({ ...f, send_email: e.target.checked }))} /> Enviar mail</label>
                <label className="flex items-center gap-2 text-slate-300"><input type="checkbox" checked={form.attach_pdf} onChange={e => setForm(f => ({ ...f, attach_pdf: e.target.checked }))} /> Adjuntar PDF</label>
              </div>

              <div className="bg-bg-950 border border-bg-700 rounded-lg p-3">
                <div className="text-xs text-slate-500 mb-2">Herramientas del preset</div>
                <div className="text-xs text-slate-300 mb-3">{presets?.[form.preset]?.description}</div>
                <ToolCheckboxes tools={tools} selected={form.selected_tools.length ? form.selected_tools : activePresetTools} onChange={toggleTool} />
              </div>

              <div className="bg-bg-950 border border-bg-700 rounded-lg p-3 space-y-3">
                <div className="text-xs text-slate-300 font-medium">Perfiles de herramientas · manual y delegado compatibles</div>
                <p className="text-[11px] text-slate-500">Estos perfiles se guardan con la tarea y se aplican en cada ejecución, también en el retest.</p>
                {(form.selected_tools.length ? form.selected_tools : activePresetTools).includes('nmap') && <div>
                  <label className="label">Nmap</label>
                  <select className="select" value={form.tool_profiles?.nmap || 'quick'}
                    onChange={e => setForm(f => ({ ...f, tool_profiles: { ...f.tool_profiles, nmap: e.target.value } }))}>
                    <option value="quick">Quick · 420 s</option>
                    <option value="full">Full · 900 s</option>
                    <option value="stealth">Stealth · 600 s</option>
                    <option value="vuln">Vuln · 900 s</option>
                    <option value="udp">UDP · 600 s</option>
                  </select>
                </div>}
                {(form.selected_tools.length ? form.selected_tools : activePresetTools).includes('enum4linux') && <div>
                  <label className="label">SMB</label>
                  <select className="select" value={form.tool_profiles?.enum4linux || 'quick'}
                    onChange={e => setForm(f => ({ ...f, tool_profiles: { ...f.tool_profiles, enum4linux: e.target.value } }))}>
                    <option value="quick">Quick · 60 s</option>
                    <option value="shares">Shares · 135 s</option>
                    <option value="users">Users · 135 s</option>
                    <option value="full">Full · 255 s</option>
                  </select>
                </div>}
              </div>
              <div className="flex gap-2">
                <button type="button" className="btn-primary flex items-center gap-2" onClick={saveJob} disabled={saving}>
                  {saving ? <Spinner size={14} /> : <Save size={14} />} {editingId ? 'Guardar cambios' : 'Crear tarea'}
                </button>
                <button type="button" className="btn-ghost flex items-center gap-2" onClick={() => { setForm(f => ({ ...f, selected_tools: activePresetTools })) }}>
                  <Layers3 size={14} /> Cargar preset
                </button>
              </div>
            </div>
          </div>

          <div className="space-y-4">
            <div className="card-glow space-y-4">
              <div className="flex items-center justify-between gap-3">
                <h3 className="section-title"><Mail size={15} className="text-accent"/> Correo actual</h3>
                <button type="button" className="btn-ghost text-xs flex items-center gap-2" onClick={() => setTab('mail')}>
                  <ArrowRight size={13}/> Configurar
                </button>
              </div>
              <div className="grid grid-cols-2 gap-3 text-xs text-slate-400">
                <div className="bg-bg-950 rounded-lg p-3">SMTP: <span className="text-slate-200">{mail.host || 'sin configurar'}</span></div>
                <div className="bg-bg-950 rounded-lg p-3">Puerto: <span className="text-slate-200">{mail.port}</span></div>
                <div className="bg-bg-950 rounded-lg p-3">Remitente: <span className="text-slate-200">{mail.from_email || 'sin configurar'}</span></div>
                <div className="bg-bg-950 rounded-lg p-3">Estado: <span className="text-slate-200">{mail.enabled ? 'activo' : 'inactivo'}</span></div>
              </div>
            </div>

            <div className="space-y-3">
              {jobs.length ? jobs.map(job => (
                <JobCard key={job.id} job={job} presets={presets} onEdit={editJob} onRun={runJob} onDelete={deleteJob} onOpen={openJobDetail} launching={launchingJobId === job.id} />
              )) : (
                <div className="card-glow text-sm text-slate-500">Todavía no hay tareas programadas.</div>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === 'mail' && (
        <div className="grid gap-6 xl:grid-cols-[420px_1fr]">
          <div className="card-glow space-y-4">
            <h3 className="section-title"><Mail size={15} className="text-accent"/> Configuración SMTP</h3>
            <div className="grid gap-3">
              <div>
                <label className="label">Habilitar correo</label>
                <select className="select" value={String(mail.enabled)} onChange={e => setMail(m => ({ ...m, enabled: e.target.value === 'true' }))}>
                  <option value="false">No</option>
                  <option value="true">Sí</option>
                </select>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">SMTP host</label>
                  <input className="input" value={mail.host} onChange={e => setMail(m => ({ ...m, host: e.target.value }))} />
                </div>
                <div>
                  <label className="label">Puerto</label>
                  <input className="input" type="number" value={mail.port} onChange={e => setMail(m => ({ ...m, port: Number(e.target.value) }))} />
                </div>
              </div>
              <div>
                <label className="label">Seguridad</label>
                <select className="select" value={mail.security} onChange={e => setMail(m => ({ ...m, security: e.target.value }))}>
                  <option value="none">Sin TLS</option>
                  <option value="starttls">STARTTLS</option>
                  <option value="ssl">SSL / SMTPS</option>
                </select>
              </div>
              <div>
                <label className="label">Usuario</label>
                <input className="input" value={mail.username} onChange={e => setMail(m => ({ ...m, username: e.target.value }))} />
              </div>
              <div>
                <label className="label">Contraseña</label>
                <input className="input" type="password" value={mail.password} onChange={e => setMail(m => ({ ...m, password: e.target.value }))} />
              </div>
              <div>
                <label className="label">Nombre remitente</label>
                <input className="input" value={mail.from_name} onChange={e => setMail(m => ({ ...m, from_name: e.target.value }))} />
              </div>
              <div>
                <label className="label">Email remitente</label>
                <input className="input" value={mail.from_email} onChange={e => setMail(m => ({ ...m, from_email: e.target.value }))} />
              </div>
              <div>
                <label className="label">Reply-To</label>
                <input className="input" value={mail.reply_to} onChange={e => setMail(m => ({ ...m, reply_to: e.target.value }))} />
              </div>
              <div>
                <label className="label">Destinatarios por defecto</label>
                <input className="input" value={mail.default_to} onChange={e => setMail(m => ({ ...m, default_to: e.target.value }))} />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="label">CC por defecto</label>
                  <input className="input" value={mail.default_cc} onChange={e => setMail(m => ({ ...m, default_cc: e.target.value }))} />
                </div>
                <div>
                  <label className="label">BCC por defecto</label>
                  <input className="input" value={mail.default_bcc} onChange={e => setMail(m => ({ ...m, default_bcc: e.target.value }))} />
                </div>
              </div>
            </div>
            <div className="flex gap-2">
              <button type="button" className="btn-primary flex items-center gap-2" onClick={saveMail} disabled={mailSaving}>
                {mailSaving ? <Spinner size={14} /> : <Save size={14} />} Guardar
              </button>
              <button type="button" className="btn-ghost flex items-center gap-2" onClick={testMail} disabled={testingMail}>
                {testingMail ? <Spinner size={14} /> : <RefreshCw size={14} />} Probar envío
              </button>
            </div>
          </div>

          <div className="space-y-4">
            <div className="card-glow">
              <h3 className="section-title"><CheckCircle2 size={15} className="text-accent"/> Recomendación de uso</h3>
              <div className="space-y-2 text-xs text-slate-400">
                <div>• Guardá primero el perfil SMTP y probá el envío con un destinatario controlado.</div>
                <div>• Después creá una tarea con preset, objetivo y frecuencia.</div>
                <div>• Los jobs programados generan PDF y, si el correo está activo, lo envían automáticamente.</div>
              </div>
            </div>
            <div className="card-glow">
              <h3 className="section-title"><Layers3 size={15} className="text-accent"/> Presets</h3>
              <div className="grid gap-3">
                {Object.entries(presets).map(([key, meta]) => (
                  <div key={key} className="bg-bg-900 border border-bg-700 rounded-lg p-3">
                    <div className="text-sm text-slate-100 font-semibold">{meta.label}</div>
                    <div className="text-xs text-slate-500 mt-1">{meta.description}</div>
                    <div className="flex flex-wrap gap-1 mt-2">
                      {(meta.tools || []).map(tool => <span key={tool} className="badge-info">{tool}</span>)}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {detailJob && <Modal title={executiveTitle(detailJob.name) || 'Seguimiento de la Evaluación de Seguridad'} onClose={() => setDetailJob(null)} wide>
        {detailLoading ? <div className="py-12 flex items-center justify-center"><Spinner size={28}/></div> : <div className="space-y-4">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded-xl border border-bg-700 bg-bg-950 p-4">
              <div className="text-[10px] uppercase tracking-[.16em] text-slate-500">Objetivo</div>
              <div className="mt-1 font-mono text-sm text-slate-100 break-all">{detailJob.target_value}</div>
              <div className="mt-2 text-xs text-slate-500">{detailJob.target_type} · {presets?.[detailJob.preset]?.label || detailJob.preset}</div>
            </div>
            <div className="rounded-xl border border-bg-700 bg-bg-950 p-4">
              <div className="text-[10px] uppercase tracking-[.16em] text-slate-500">Estado del plan</div>
              <div className="mt-1 flex items-center gap-2 text-sm text-slate-100"><ShieldCheck size={14} className="text-accent"/> {detailJob.runs?.some(run => run.status === 'running') ? 'Ejecución en curso' : detailJob.enabled ? 'Programación activa' : 'Programación desactivada'}</div>
              <div className="mt-1 text-xs text-slate-400">El estado de programación es independiente del resultado de cada ejecución. Un retest conserva los informes históricos y vuelve a verificar las reglas de autorización.</div>
              <div className="mt-2 text-xs text-slate-500">Frecuencia: {detailJob.frequency} · última: {detailJob.last_run_at || 'sin ejecución'}</div>
            </div>
          </div>

          {(detailJob.description || detailJob.notes) && <div className="rounded-xl border border-bg-700 bg-bg-900 p-4">
            {detailJob.description && <><div className="text-[10px] uppercase tracking-[.16em] text-slate-500">Descripción</div><p className="mt-1 text-xs leading-relaxed text-slate-300">{detailJob.description}</p></>}
            {detailJob.notes && <><div className="mt-3 text-[10px] uppercase tracking-[.16em] text-slate-500">Notas / aprobación</div><p className="mt-1 text-xs leading-relaxed text-slate-400 whitespace-pre-wrap">{detailJob.notes}</p></>}
          </div>}

          <div>
            <div className="mb-2 text-xs font-semibold text-slate-200">Herramientas del plan</div>
            <div className="flex flex-wrap gap-2">
              {(detailJob.selected_tools || []).length ? detailJob.selected_tools.map(tool => <span key={tool} className="badge-info font-mono">{tool}</span>) : <span className="text-xs text-slate-500">Usa herramientas del preset.</span>}
            </div>
          </div>

          {detailJob.project_id && <div className="rounded-xl border border-accent/40 bg-bg-900 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="font-semibold text-slate-100 text-sm flex items-center gap-2"><ShieldCheck size={14} className="text-accent"/> Expediente único de seguridad</div>
                <p className="text-xs text-slate-400 mt-1">Las evaluaciones manuales y asistidas por IA trabajan con los mismos activos, hallazgos, pruebas, tratamiento y retests. La IA propone; la aprobación y el cierre quedan bajo control humano.</p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button type="button" className="btn-primary text-xs" onClick={() => navigate(`/reports/artifact?project_id=${encodeURIComponent(detailJob.project_id)}`)}>Abrir Artifact del proyecto</button>
              <button type="button" className="btn-ghost text-xs" onClick={() => navigate(`/vulnerabilities?project_id=${encodeURIComponent(detailJob.project_id)}`)}>Gestionar hallazgos</button>
              <button type="button" className="btn-ghost text-xs" onClick={() => navigate(`/proof?project_id=${encodeURIComponent(detailJob.project_id)}`)}>Validar evidencias</button>
              <button type="button" className="btn-ghost text-xs" onClick={() => navigate(`/action-plans?project_id=${encodeURIComponent(detailJob.project_id)}`)}>Planes de mitigación</button>
              <button type="button" className="btn-ghost text-xs" onClick={() => navigate(`/reports?project_id=${encodeURIComponent(detailJob.project_id)}`)}>Informes formales</button>
            </div>
          </div>}

          <div className="rounded-xl border border-accent/40 bg-bg-900 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-sm font-semibold text-slate-100 flex items-center gap-2"><Bot size={15} className="text-accent"/> Análisis de resultados y mitigación con IA</div>
                <p className="text-xs text-slate-400 mt-1">Análisis de la última ejecución terminada con evidencias. No inicia un nuevo escaneo.</p>
              </div>
              <button type="button" className="btn-primary text-xs flex items-center gap-2"
                disabled={Boolean(analyzingRunId) || !detailJob.runs?.some(run => run.status !== 'running' && (run.tools_executed || []).length > 0)}
                onClick={() => {
                  const latest = detailJob.runs?.find(run => run.status !== 'running' && (run.tools_executed || []).length > 0)
                  if (latest) analyzeRun(detailJob.id, latest.id)
                }}>
                {analyzingRunId ? <Spinner size={13}/> : <Bot size={13}/>}
                {analyzingRunId ? 'Analizando resultados...' : 'Analizar resultados con IA'}
              </button>
            </div>
            {!detailJob.runs?.some(run => run.status !== 'running' && (run.tools_executed || []).length > 0) &&
              <p className="text-xs text-warn">No hay una ejecución finalizada con resultados. Al finalizar una evaluación, se habilitará este botón.</p>}
            {detailJob.runs?.find(run => run.result_data?.ai_review) && <button type="button"
              className="btn-ghost text-xs flex items-center gap-2"
              onClick={() => setPresentationRunId(detailJob.runs.find(run => run.result_data?.ai_review).id)}>
              <FileText size={13}/> Ver último informe interactivo de IA
            </button>}
          </div>

          <div>
            <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-slate-200"><History size={13}/> Historial de evaluaciones y retests</div>
            <p className="text-[11px] text-slate-400 mb-3">Al finalizar cada evaluación podés generar un análisis de mitigación con el proveedor IA configurado. Se envían resúmenes técnicos, no salidas crudas. El resultado queda asociado a esta ejecución y requiere revisión humana.</p>
            <div className="space-y-2">
              {(detailJob.runs || []).length ? detailJob.runs.map(run => {
                const progress = run.result_data?.progress || {}
                const items = Array.isArray(run.tools_executed) ? run.tools_executed : []
                const processed = items.filter(x => x?.treatment_status === 'processed').length
                const pending = items.filter(x => x?.treatment_status === 'pending_review').length
                const requested = Array.isArray(run.tools_requested) ? run.tools_requested : []
                const percent = requested.length ? Math.min(100, Math.round((progress.done ?? items.length) * 100 / requested.length)) : 0
                const statusLabels = { running: 'En ejecución', completed: 'Finalizada', partial: 'Finalizada con advertencias', failed: 'Fallida', pending: 'Pendiente' }
                const timeline = Array.isArray(run.result_data?.timeline) ? run.result_data.timeline : []
                return <div key={run.id} className="rounded-xl border border-bg-700 bg-bg-950 p-4">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="text-xs font-semibold text-slate-200">{statusLabels[run.status] || run.status} · {run.triggered_by === 'retest' ? 'revalidación de seguridad (retest)' : run.triggered_by === 'manual' ? 'evaluación inicial' : 'programada'}</div>
                      <div className="mt-1 text-[10px] text-slate-500">{run.started_at || run.created_at}{run.completed_at ? ` → ${run.completed_at}` : ''}</div>
                    </div>
                    <span className={run.status === 'completed' ? 'badge-low' : run.status === 'running' ? 'badge-info' : 'badge-high'}>{progress.done ?? items.length}/{progress.total ?? run.tools_requested?.length ?? 0}</span>
                  </div>
                  <div className="mt-3" role="progressbar" aria-label="Progreso de herramientas" aria-valuenow={progress.done ?? items.length} aria-valuemin={0} aria-valuemax={requested.length || 1}>
                    <div className="flex justify-between text-[11px] text-slate-400 mb-1">
                      <span>{run.status === 'running' ? 'Procesando auditoría' : 'Resultado de la auditoría'}</span>
                      <span>{progress.done ?? items.length}/{requested.length} herramientas · {percent}%</span>
                    </div>
                    <div className="h-2 rounded-full bg-bg-700 overflow-hidden"><div className="h-full bg-accent transition-all duration-500" style={{width: `${percent}%`}} /></div>
                    {run.status === 'running' && <div className="mt-2 flex items-center gap-2 text-xs text-accent"><Spinner size={12}/> {progress.message || 'Preparando herramientas…'} — no vuelvas a pulsar Ejecutar</div>}
                  </div>
                  <div className="mt-3 grid gap-2 sm:grid-cols-3 text-[11px]">
                    <div className="rounded-lg bg-bg-900 p-2">Procesadas: <span className="text-ok">{processed}</span></div>
                    <div className="rounded-lg bg-bg-900 p-2">Revisión: <span className="text-warn">{pending}</span></div>
                    <div className="rounded-lg bg-bg-900 p-2">PDF: <span className="text-slate-200">{run.pdf_path ? 'generado' : 'no'}</span><div className="mt-1">Correo: {run.email_status === 'sent' ? 'enviado' : 'no enviado'}</div></div>
                  </div>
                  {requested.length > 0 && <div className="mt-3 space-y-1">
                    <div className="text-[11px] font-semibold text-slate-300 mb-2">Estado por herramienta</div>
                    {requested.map((tool, idx) => {
                      const item = items.find(x => x.tool === tool)
                      const active = run.status === 'running' && progress.tool === tool && !item
                      const state = item?.status || (active ? 'running' : 'pending')
                      const textState = state === 'running' ? 'Ejecutando' : state === 'pending' ? 'Pendiente' : state === 'blocked' ? 'Bloqueada por alcance' : state === 'skipped' ? 'No disponible' : state === 'ok' || state === 'completed' ? 'Completada' : state
                      return <div key={tool+idx} className="rounded-lg border border-bg-800 bg-bg-900 px-3 py-2 text-[11px]">
                        <div className="flex items-center justify-between gap-3">
                          <span className="font-mono text-slate-200">{idx+1}. {tool}</span>
                          <span className={active ? 'text-accent' : item ? 'text-slate-300' : 'text-slate-500'}>{textState}</span>
                        </div>
                        {item?.summary && <p className="mt-1 text-slate-400 break-words">{String(item.summary).slice(0,220)}</p>}
                        {item?.treatment_status && <p className="mt-1 text-slate-500">Evidencia: {item.treatment_status === 'processed' ? 'incorporada' : 'requiere revisión'}</p>}
                      </div>
                    })}
                  </div>}
                  {timeline.length > 0 && <div className="mt-3">
                    <div className="text-[11px] font-semibold text-slate-300 mb-2">Bitácora de ejecución</div>
                    <div className="max-h-52 overflow-y-auto space-y-1">
                      {timeline.map((entry, index) => <div key={index} className="flex items-start gap-2 text-[11px] text-slate-400">
                        <span className="font-mono text-slate-500 whitespace-nowrap">{entry.at ? new Date(entry.at).toLocaleTimeString() : '—'}</span>
                        <span className="break-words">{entry.tool ? `${entry.tool} · ` : ''}{entry.message || entry.state}</span>
                      </div>)}
                    </div>
                  </div>}
                  <div className="flex flex-wrap gap-2 mt-3">
                    {run.status !== 'running' && detailJob.project_id && <button type="button" onClick={() => downloadReport(detailJob.id, run.id)} className="btn-primary text-xs flex items-center gap-2"><FileText size={13}/> PDF consolidado + evidencias{run.result_data?.ai_review ? ' + IA' : ''}</button>}
                    {run.pdf_path && <button type="button" onClick={() => downloadReport(detailJob.id, run.id, true)} className="btn-ghost text-xs flex items-center gap-2"><FileText size={13}/> Copia histórica</button>}
                    <button type="button" className="btn-primary text-xs flex items-center gap-2"
                      disabled={Boolean(analyzingRunId) || run.status === 'running' || items.length === 0}
                      title={run.status === 'running' ? 'Esperá a que finalice la ejecución' : items.length === 0 ? 'Esta ejecución no tiene resultados para analizar' : 'Generar o actualizar recomendaciones para esta ejecución'}
                      onClick={() => analyzeRun(detailJob.id, run.id)}>
                      {analyzingRunId === run.id ? <Spinner size={13}/> : <Bot size={13}/>}
                      {analyzingRunId === run.id ? 'Analizando resultados...' : 'Analizar resultados con IA'}
                    </button>
                  </div>
                  {(run.status === 'running' || items.length === 0) &&
                    <p className="text-[11px] text-slate-500 mt-1">
                      {run.status === 'running'
                        ? 'El análisis IA estará disponible al completar esta ejecución.'
                        : 'Esta ejecución no tiene resultados técnicos almacenados para un análisis IA.'}
                    </p>}
                  {run.result_data?.ai_review && <div className="rounded-xl border border-accent/40 bg-bg-900 p-4 mt-3 space-y-2">
                    <div className="font-semibold text-sm text-accent flex items-center gap-2"><Bot size={14}/> Evaluación IA y plan de mitigación</div>
                    <div className="text-[11px] text-slate-400">Proveedor: {run.result_data.ai_review.provider} · Generado: {run.result_data.ai_review.generated_at ? new Date(run.result_data.ai_review.generated_at).toLocaleString() : '—'} · Estado: borrador para revisión</div>
                    <p className="text-xs text-slate-300">Informe visual disponible: resumen ejecutivo, cobertura de herramientas, evidencias, mitigaciones y retest. Los gráficos reflejan los estados registrados, no vulnerabilidades confirmadas.</p>
                    <div className="flex flex-wrap gap-2">
                      <button type="button" className="btn-primary text-xs flex items-center gap-2" onClick={() => setPresentationRunId(run.id)}><Bot size={13}/> Abrir informe interactivo</button>
                      {run.result_data.ai_review.document?.recommendations?.length > 0 && detailJob.project_id && <button type="button"
                        className="btn-ghost text-xs flex items-center gap-2"
                        disabled={Boolean(publishingPlanRunId)}
                        onClick={() => publishAIPlan(detailJob.id, run.id)}>
                        {publishingPlanRunId === run.id ? <Spinner size={13}/> : <ShieldCheck size={13}/>}
                        {run.result_data.ai_action_plan_id ? 'Abrir plan de mitigación existente' : 'Crear borrador en Planes de acción'}
                      </button>}
                    </div>
                    <div className="text-xs text-warn">{run.result_data.ai_review.disclaimer}</div>
                    <button type="button" className="btn-ghost text-xs flex items-center gap-2" onClick={() => navigator.clipboard.writeText(run.result_data.ai_review.analysis).then(() => showToast('Análisis copiado')).catch(() => showToast('No se pudo copiar', 'error'))}><FileText size={13}/> Copiar recomendaciones</button>
                  </div>}
                  {run.result_data?.progress?.message && <div className="mt-2 text-[11px] text-slate-300">Progreso: {run.result_data.progress.message}</div>}
                  {run.error && <div className="mt-2 text-[11px] text-danger">{run.error}</div>}
                </div>
              }) : <div className="rounded-xl border border-dashed border-bg-700 p-6 text-center text-xs text-slate-500">Todavía no hay ejecuciones registradas.</div>}
            </div>
          </div>

          <div className="flex flex-wrap justify-end gap-2 border-t border-bg-700 pt-4">
            <button className="btn-ghost text-xs flex items-center gap-2" onClick={() => { setDetailJob(null); editJob(detailJob) }}><Settings2 size={13}/> Editar plan</button>
            <button className="btn-primary text-xs flex items-center gap-2" disabled={Boolean(launchingJobId) || detailJob.runs?.some(run => run.status === 'running')} onClick={() => runJob(detailJob.id, detailJob.runs?.length ? 'retest' : 'manual')}>{launchingJobId === detailJob.id ? <Spinner size={13}/> : <Play size={13}/>} {launchingJobId === detailJob.id ? 'Iniciando...' : detailJob.runs?.some(run => run.status === 'running') ? 'Evaluación en curso' : detailJob.runs?.length ? 'Iniciar retest' : 'Ejecutar evaluación'}</button>
          </div>
        </div>}
      </Modal>}

      {presentationRunId && detailJob?.runs?.find(run => run.id === presentationRunId)?.result_data?.ai_review && <AIReviewArtifact
        run={detailJob.runs.find(run => run.id === presentationRunId)}
        job={detailJob}
        onClose={() => setPresentationRunId(null)}
        regenerating={analyzingRunId === presentationRunId}
        onRegenerate={() => analyzeRun(detailJob.id, presentationRunId)}
        onCopy={() => navigator.clipboard.writeText(detailJob.runs.find(run => run.id === presentationRunId)?.result_data?.ai_review?.analysis || '').then(() => showToast('Análisis copiado')).catch(() => showToast('No se pudo copiar', 'error'))}
      />}
      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  )
}

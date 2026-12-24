import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { scans as api, projects as projectsApi } from '../services/api'
import { PageHeader, StatusBadge, Modal, Confirm, Empty, Spinner, Toast } from '../components/ui'
import { Plus, Trash2, Radar, ChevronRight, CheckCircle2 } from 'lucide-react'

const SCAN_TYPES = [
  { value: 'recon',      label: 'Reconocimiento',     icon: '🔍', desc: 'OSINT, DNS, subdominios, whois' },
  { value: 'port_scan',  label: 'Escaneo de Puertos',  icon: '📡', desc: 'Detección de servicios y versiones' },
  { value: 'web',        label: 'Aplicación Web',      icon: '🌐', desc: 'OWASP Top 10, SQLi, XSS, SSRF' },
  { value: 'password',   label: 'Auditoría de Credenciales', icon: '🔑', desc: 'Contraseñas débiles, hashes' },
  { value: 'breach',     label: 'Inteligencia de Brechas',   icon: '💥', desc: 'Datos expuestos, dark web' },
  { value: 'infra',      label: 'Infraestructura',     icon: '🏗️', desc: 'Cloud config, contenedores, redes' },
]

// Wizard steps
const STEPS = ['Tipo', 'Target', 'Configuración', 'Confirmar']

function ScanWizard({ projects, projectId, onSave, onCancel }) {
  const [step, setStep]   = useState(0)
  const [form, setForm]   = useState({ project_id: projectId || '', type: '', name: '', target: '', config: {} })
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }))

  const canNext = () => {
    if (step === 0) return !!form.type
    if (step === 1) return !!form.target && !!form.project_id
    if (step === 2) return !!form.name
    return true
  }

  return (
    <div className="space-y-6">
      {/* Stepper */}
      <div className="flex items-center gap-2">
        {STEPS.map((s, i) => (
          <div key={s} className="flex items-center gap-2 flex-1">
            <div className={`w-7 h-7 rounded-full flex items-center justify-center text-xs font-bold flex-shrink-0 transition-all
              ${i < step ? 'bg-ok text-bg-950' : i === step ? 'bg-accent text-bg-950' : 'bg-bg-700 text-slate-500'}`}>
              {i < step ? <CheckCircle2 size={14}/> : i + 1}
            </div>
            <span className={`text-xs flex-1 ${i === step ? 'text-accent font-medium' : 'text-slate-500'}`}>{s}</span>
            {i < STEPS.length - 1 && <ChevronRight size={12} className="text-bg-600 flex-shrink-0" />}
          </div>
        ))}
      </div>

      {/* Step content */}
      <div className="min-h-48">
        {step === 0 && (
          <div className="grid grid-cols-2 gap-3">
            {SCAN_TYPES.map(t => (
              <button key={t.value} onClick={() => set('type', t.value)}
                className={`text-left p-4 rounded-xl border transition-all ${form.type === t.value ? 'border-accent bg-accent-glow' : 'border-bg-600 hover:border-accent/40'}`}>
                <div className="text-xl mb-1">{t.icon}</div>
                <div className={`text-sm font-medium ${form.type === t.value ? 'text-accent' : 'text-slate-200'}`}>{t.label}</div>
                <div className="text-xs text-slate-500 mt-1">{t.desc}</div>
              </button>
            ))}
          </div>
        )}

        {step === 1 && (
          <div className="space-y-4">
            <div>
              <label className="label">Proyecto</label>
              <select className="select" value={form.project_id} onChange={e => set('project_id', e.target.value)}>
                <option value="">— Seleccioná proyecto —</option>
                {projects.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            </div>
            <div>
              <label className="label">Target *</label>
              <textarea className="input h-20 resize-none font-mono text-xs" value={form.target}
                onChange={e => set('target', e.target.value)}
                placeholder="192.0.2.0/24&#10;example.com&#10;https://app.example.com" />
              <p className="text-xs text-slate-600 mt-1">Podés ingresar IPs, rangos CIDR, dominios o URLs</p>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="space-y-4">
            <div>
              <label className="label">Nombre del scan *</label>
              <input className="input" value={form.name} onChange={e => set('name', e.target.value)}
                placeholder={`${SCAN_TYPES.find(t=>t.value===form.type)?.label || 'Scan'} — ${new Date().toLocaleDateString('es-AR')}`} />
            </div>
            <div>
              <label className="label">Notas / Configuración adicional</label>
              <textarea className="input h-24 resize-none" value={form.config.notes || ''}
                onChange={e => set('config', { ...form.config, notes: e.target.value })}
                placeholder="Parámetros, exclusiones, credenciales de prueba..." />
            </div>
          </div>
        )}

        {step === 3 && (
          <div className="space-y-3 bg-bg-900 rounded-xl p-4 border border-bg-700">
            <h4 className="text-sm font-semibold text-slate-200">Resumen del scan</h4>
            <div className="grid grid-cols-2 gap-3 text-sm">
              <div><span className="text-slate-500">Tipo: </span><span className="text-accent">{form.type}</span></div>
              <div><span className="text-slate-500">Proyecto: </span><span className="text-slate-300">{projects.find(p=>p.id===form.project_id)?.name}</span></div>
              <div className="col-span-2"><span className="text-slate-500">Nombre: </span><span className="text-slate-300">{form.name}</span></div>
              <div className="col-span-2"><span className="text-slate-500">Target: </span><pre className="font-mono text-xs text-slate-300 mt-1">{form.target}</pre></div>
            </div>
            <div className="mt-3 p-3 bg-warn-glow border border-warn rounded-lg text-xs text-warn">
              ⚠️ AuditFabric registra el scan. La ejecución real debe realizarse con las herramientas correspondientes (nmap, burpsuite, etc.) y los resultados cargarse manualmente o vía API.
            </div>
          </div>
        )}
      </div>

      {/* Navigation */}
      <div className="flex gap-3 justify-between pt-2">
        <button className="btn-ghost" onClick={step === 0 ? onCancel : () => setStep(s => s - 1)}>
          {step === 0 ? 'Cancelar' : '← Anterior'}
        </button>
        {step < STEPS.length - 1 ? (
          <button className="btn-primary" disabled={!canNext()} onClick={() => setStep(s => s + 1)}>Siguiente →</button>
        ) : (
          <button className="btn-primary" onClick={() => onSave(form)}>Crear scan</button>
        )}
      </div>
    </div>
  )
}

export default function Scans() {
  const [searchParams] = useSearchParams()
  const projectId = searchParams.get('project_id') || ''
  const [data, setData]     = useState([])
  const [projs, setProjs]   = useState([])
  const [loading, setLoading] = useState(true)
  const [wizard, setWizard] = useState(false)
  const [toDelete, setToDelete] = useState(null)
  const [toast, setToast]   = useState(null)

  const showToast = (msg, type='ok') => { setToast({ msg, type }); setTimeout(() => setToast(null), 3000) }

  const load = async () => {
    setLoading(true)
    try {
      const [ss, ps] = await Promise.all([api.list(projectId ? { project_id: projectId } : {}), projectsApi.list()])
      setData(ss); setProjs(ps)
    } catch(e) { console.error(e) } finally { setLoading(false) }
  }
  useEffect(() => { load() }, [projectId])

  const handleSave = async (form) => {
    try {
      const name = form.name || `${form.type} — ${new Date().toLocaleDateString('es-AR')}`
      await api.create({ ...form, name })
      showToast('Scan registrado')
      setWizard(false); load()
    } catch(e) { showToast(e.message, 'error') }
  }

  const handleStatus = async (scan, status) => {
    try { await api.update(scan.id, { status }); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const handleDelete = async () => {
    try { await api.delete(toDelete.id); showToast('Eliminado'); setToDelete(null); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const typeInfo = (type) => SCAN_TYPES.find(t => t.value === type) || { icon: '🔍', label: type }

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <PageHeader
        title="Scans / Pentest"
        subtitle={`${data.length} scan(s) registrado(s)`}
        action={<button className="btn-primary flex items-center gap-2" onClick={() => setWizard(true)}><Plus size={15}/> Nuevo scan</button>}
      />

      {loading ? (
        <div className="flex justify-center py-16"><Spinner size={28}/></div>
      ) : data.length === 0 ? (
        <Empty message="Sin scans. Usá el wizard para crear uno." icon={Radar} />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {data.map(s => {
            const ti = typeInfo(s.type)
            return (
              <div key={s.id} className="card-glow group flex flex-col gap-3">
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-3">
                    <span className="text-2xl">{ti.icon}</span>
                    <div>
                      <div className="text-sm font-semibold text-slate-100">{s.name}</div>
                      <div className="text-xs text-slate-500 font-mono">{ti.label}</div>
                    </div>
                  </div>
                  <StatusBadge status={s.status} />
                </div>

                <div className="text-xs font-mono text-slate-400 bg-bg-950 rounded px-2 py-1 truncate">{s.target}</div>

                <div className="flex items-center gap-2 pt-1 border-t border-bg-700">
                  {s.status === 'pending' && (
                    <button className="btn-primary py-1 px-3 text-xs" onClick={() => handleStatus(s, 'running')}>Iniciar</button>
                  )}
                  {s.status === 'running' && (
                    <button className="btn-ok py-1 px-3 text-xs" onClick={() => handleStatus(s, 'completed')}>Completar</button>
                  )}
                  <div className="flex-1" />
                  <button className="opacity-0 group-hover:opacity-100 transition-opacity text-slate-500 hover:text-danger"
                    onClick={() => setToDelete(s)}><Trash2 size={13}/></button>
                </div>
              </div>
            )
          })}
        </div>
      )}

      {wizard && (
        <Modal title="Wizard — Nuevo scan" onClose={() => setWizard(false)} wide>
          <ScanWizard projectId={projectId} projects={projs} onSave={handleSave} onCancel={() => setWizard(false)} />
        </Modal>
      )}

      {toDelete && (
        <Confirm message={`¿Eliminar scan "${toDelete.name}"?`} onConfirm={handleDelete} onCancel={() => setToDelete(null)} />
      )}
      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  )
}

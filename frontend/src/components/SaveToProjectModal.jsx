// src/components/SaveToProjectModal.jsx
// Modal para guardar resultados de herramientas en un proyecto

import { useState, useEffect } from 'react'
import { projects as projectsApi, roe as roeApi } from '../services/api'
import { Modal, Spinner, Toast } from './ui'
import { FolderOpen, ShieldAlert, Server, Bell, CheckCircle, ClipboardCheck, AlertTriangle } from 'lucide-react'

async function saveResults(projectId, tool, target, results, options, token) {
  const res = await fetch('/api/results/save-to-project', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ project_id: projectId, tool, target, results, ...options }),
  })
  if (!res.ok) {
    const text = await res.text()
    let detail = text
    try {
      const parsed = JSON.parse(text)
      detail = parsed.detail || parsed.message || text
    } catch {}
    throw new Error(detail || `HTTP ${res.status}`)
  }
  return res.json()
}

export function SaveToProjectModal({ tool, target, results, onClose, projectId = '' }) {
  const [projects, setProjects]   = useState([])
  const [selected, setSelected]   = useState(projectId || localStorage.getItem('sp_active_project') || '')
  const [loading, setLoading]     = useState(false)
  const [saved, setSaved]         = useState(null)
  const [toast, setToast]         = useState(null)
  const [readiness, setReadiness] = useState(null)
  const [options, setOptions]     = useState({
    save_as_assets: true,
    save_as_vulnerabilities: true,
    create_alert_if_critical: true,
    scan_name: '',
  })

  const showToast = (msg, type='ok') => { setToast({msg,type}); setTimeout(()=>setToast(null),3000) }

  useEffect(() => {
    projectsApi.list().then(setProjects).catch(console.error)
  }, [])

  useEffect(() => {
    if (!selected) {
      setReadiness(null)
      return
    }
    roeApi.readiness(selected).then(setReadiness).catch(() => setReadiness(null))
  }, [selected])

  const handleSave = async () => {
    if (!selected) { showToast('Seleccioná un proyecto', 'warn'); return }
    setLoading(true)
    try {
      const token = localStorage.getItem('sp_token')
      const res = await saveResults(selected, tool, target, results, options, token)
      setSaved(res)
    } catch(e) {
      showToast('Error al guardar: ' + e.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  if (saved) {
    return (
      <Modal title="Resultados guardados" onClose={onClose}>
        <div className="space-y-4">
          <div className="flex items-center gap-3 text-ok">
            <CheckCircle size={24} />
            <div>
              <div className="font-semibold text-slate-200">Guardado en: {saved.project_name}</div>
              <div className="text-xs text-slate-400 mt-0.5">Scan ID: {saved.created?.scan_id?.slice(0,8)}...</div>
            </div>
          </div>

          {tool === 'nmap' && saved.observed && (
            <div className="bg-bg-900 border border-bg-700 rounded-lg p-3 text-xs text-slate-300 space-y-1">
              <div className="font-semibold text-slate-200">Observaciones del escaneo Nmap</div>
              <div>{saved.observed.hosts} host(s) observado(s) · {saved.observed.open_ports} puerto(s) abierto(s)</div>
              <div className="text-slate-400">Los contadores inferiores muestran únicamente registros NUEVOS. Un activo o evidencia ya existente no se vuelve a contar.</div>
              <div className="text-warn">Un puerto abierto no demuestra una vulnerabilidad. En dominios con CDN, proxy o WAF, el resultado puede corresponder al servidor intermediario y no al origen.</div>
            </div>
          )}

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="bg-bg-900 rounded-xl p-3 text-center">
              <Server size={16} className="text-accent mx-auto mb-1" />
              <div className="text-xl font-bold font-mono text-accent">{saved.created?.assets || 0}</div>
              <div className="text-xs text-slate-500">Activos nuevos</div>
            </div>
            <div className="bg-bg-900 rounded-xl p-3 text-center">
              <ShieldAlert size={16} className="text-danger mx-auto mb-1" />
              <div className="text-xl font-bold font-mono text-danger">{saved.created?.vulnerabilities || 0}</div>
              <div className="text-xs text-slate-500">Vulns nuevas</div>
            </div>
            <div className="bg-bg-900 rounded-xl p-3 text-center">
              <ClipboardCheck size={16} className="text-purple-300 mx-auto mb-1" />
              <div className="text-xl font-bold font-mono text-purple-300">{saved.created?.validations || 0}</div>
              <div className="text-xs text-slate-500">Validaciones nuevas</div>
            </div>
            <div className="bg-bg-900 rounded-xl p-3 text-center">
              <Bell size={16} className="text-warn mx-auto mb-1" />
              <div className="text-xl font-bold font-mono text-warn">{saved.created?.alerts || 0}</div>
              <div className="text-xs text-slate-500">Alertas nuevas</div>
            </div>
          </div>

          <button className="btn-primary w-full" onClick={onClose}>Cerrar</button>
        </div>
      </Modal>
    )
  }

  return (
    <Modal title="Guardar en proyecto" onClose={onClose}>
      <div className="space-y-4">
        <div>
          <label className="label">Proyecto destino *</label>
          <select className="select" value={selected} onChange={e => setSelected(e.target.value)}>
            <option value="">— Seleccioná proyecto —</option>
            {projects.map(p => (
              <option key={p.id} value={p.id}>{p.name} {p.client ? `(${p.client})` : ''}</option>
            ))}
          </select>
        </div>

        <div>
          <label className="label">Nombre del scan (opcional)</label>
          <input className="input" value={options.scan_name}
            onChange={e => setOptions(o => ({...o, scan_name: e.target.value}))}
            placeholder={`${tool} — ${target}`} />
        </div>

        {tool === 'nmap' && (
          <div className="text-xs text-slate-400 bg-bg-900 border border-bg-700 rounded-lg p-3">
            Nmap registra puertos observados, no fallas comprobadas. Los resultados de esta pantalla ya se guardan automáticamente si se ejecutaron con un proyecto activo: este botón genera una copia adicional del escaneo.
          </div>
        )}

        {selected && readiness?.readiness && (
          <div className={`rounded-lg p-3 border ${readiness.readiness.ready ? 'bg-ok-glow border-ok' : 'bg-warn-glow border-warn'}`}>
            <div className="flex items-center gap-2 text-sm mb-2">
              <ClipboardCheck size={14} className={readiness.readiness.ready ? 'text-ok' : 'text-warn'} />
              <span className={readiness.readiness.ready ? 'text-ok font-medium' : 'text-warn font-medium'}>
                Preparación del engagement: {readiness.readiness.score}%
              </span>
            </div>
            {readiness.readiness.ready ? (
              <p className="text-xs text-slate-300">RoE y alcance cargados. El proyecto está en condiciones de registrar resultados operativos.</p>
            ) : (
              <div className="space-y-2">
                <p className="text-xs text-slate-300">Faltan controles de preparación. Podés guardar resultados, pero conviene completar estos puntos antes de profundizar el assessment:</p>
                <div className="flex flex-wrap gap-2">
                  {readiness.readiness.missing.map(item => (
                    <span key={item} className="badge-high">{item}</span>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        <div className="space-y-2">
          <label className="label">Qué guardar</label>
          {[
            { key: 'save_as_assets',              icon: Server,     label: 'Activos descubiertos (IPs, dominios, URLs)' },
            { key: 'save_as_vulnerabilities',     icon: ShieldAlert, label: 'Vulnerabilidades / hallazgos' },
            { key: 'create_alert_if_critical',    icon: Bell,       label: 'Crear alertas para hallazgos críticos/altos' },
          ].map(({ key, icon: Icon, label }) => (
            <label key={key} className="flex items-center gap-3 cursor-pointer group">
              <div className={`w-5 h-5 rounded border flex items-center justify-center transition-all
                ${options[key] ? 'bg-accent border-accent' : 'border-bg-600 group-hover:border-accent/50'}`}
                onClick={() => setOptions(o => ({...o, [key]: !o[key]}))}>
                {options[key] && <CheckCircle size={12} className="text-bg-950" />}
              </div>
              <Icon size={14} className="text-slate-500" />
              <span className="text-sm text-slate-300">{label}</span>
            </label>
          ))}
        </div>

        <div className="bg-bg-900 rounded-lg p-3 text-xs text-slate-400 border border-bg-700">
          <strong className="text-slate-300">Tool:</strong> {tool} &nbsp;·&nbsp;
          <strong className="text-slate-300">Target:</strong> {target}
        </div>

        {['hydra', 'sqlmap', 'masscan'].includes(tool) && (
          <div className="bg-warn-glow border border-warn rounded-lg p-3 text-xs text-warn flex items-start gap-2">
            <AlertTriangle size={14} className="mt-0.5 flex-shrink-0" />
            <span>Este resultado proviene de una técnica de mayor impacto operativo. Validá alcance, ventana autorizada y exclusiones antes de incorporarlo al proyecto.</span>
          </div>
        )}

        <div className="flex gap-3">
          <button className="btn-ghost flex-1" onClick={onClose}>Cancelar</button>
          <button className="btn-primary flex-1 flex items-center justify-center gap-2"
            onClick={handleSave} disabled={!selected || loading}>
            {loading ? <><Spinner size={14}/> Guardando...</> : <><FolderOpen size={14}/> Guardar</>}
          </button>
        </div>
      </div>
      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </Modal>
  )
}

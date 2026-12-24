import { useEffect, useState } from 'react'
import { alerts as api, projects as projectsApi } from '../services/api'
import { PageHeader, SeverityBadge, StatusBadge, Modal, Confirm, Empty, Spinner, Toast } from '../components/ui'
import { Plus, Trash2, Bell, CheckCheck, Clock } from 'lucide-react'

const SEVERITIES = ['critical','high','medium','low','info']
const STATUSES   = ['open','acknowledged','resolved']

function AlertForm({ initial = {}, projects, onSave, onCancel }) {
  const [form, setForm] = useState({
    project_id: '', title: '', message: '', severity: 'medium', source: 'manual', ...initial
  })
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }))
  return (
    <div className="space-y-4">
      <div>
        <label className="label">Proyecto *</label>
        <select className="select" value={form.project_id} onChange={e => set('project_id', e.target.value)}>
          <option value="">— Seleccioná proyecto —</option>
          {projects.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </div>
      <div>
        <label className="label">Título *</label>
        <input className="input" value={form.title} onChange={e => set('title', e.target.value)}
          placeholder="Acceso no autorizado detectado en /admin" />
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="label">Severidad</label>
          <select className="select" value={form.severity} onChange={e => set('severity', e.target.value)}>
            {SEVERITIES.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div>
          <label className="label">Fuente</label>
          <select className="select" value={form.source} onChange={e => set('source', e.target.value)}>
            {['manual','scan','breach','ai'].map(s => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
      </div>
      <div>
        <label className="label">Mensaje</label>
        <textarea className="input h-20 resize-none" value={form.message} onChange={e => set('message', e.target.value)}
          placeholder="Descripción detallada de la alerta..." />
      </div>
      <div className="flex gap-3 justify-end pt-2">
        <button className="btn-ghost" onClick={onCancel}>Cancelar</button>
        <button className="btn-primary" onClick={() => onSave(form)} disabled={!form.title || !form.project_id}>
          {initial.id ? 'Guardar' : 'Crear alerta'}
        </button>
      </div>
    </div>
  )
}

export default function Alerts() {
  const [data, setData]     = useState([])
  const [projs, setProjs]   = useState([])
  const [loading, setLoading] = useState(true)
  const [modal, setModal]   = useState(null)
  const [toDelete, setToDelete] = useState(null)
  const [toast, setToast]   = useState(null)
  const [filter, setFilter] = useState('open')

  const showToast = (msg, type='ok') => { setToast({ msg, type }); setTimeout(() => setToast(null), 3000) }

  const load = async () => {
    setLoading(true)
    try {
      const [as, ps] = await Promise.all([api.list(), projectsApi.list()])
      setData(as); setProjs(ps)
    } catch(e) { console.error(e) } finally { setLoading(false) }
  }
  useEffect(() => { load() }, [])

  const handleSave = async (form) => {
    try {
      if (form.id) await api.update(form.id, form)
      else await api.create(form)
      showToast(form.id ? 'Actualizado' : 'Alerta creada')
      setModal(null); load()
    } catch(e) { showToast(e.message, 'error') }
  }

  const handleStatus = async (alert, status) => {
    try { await api.update(alert.id, { status }); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const handleDelete = async () => {
    try { await api.delete(toDelete.id); showToast('Eliminado'); setToDelete(null); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const filtered = filter ? data.filter(a => a.status === filter) : data
  const openCount = data.filter(a => a.status === 'open').length

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <PageHeader
        title="Alertas"
        subtitle={`${openCount} abierta(s) · ${data.length} total`}
        action={<button className="btn-primary flex items-center gap-2" onClick={() => setModal({})}><Plus size={15}/> Nueva alerta</button>}
      />

      {/* Filter tabs */}
      <div className="flex gap-2">
        {[['open','Abiertas'], ['acknowledged','En revisión'], ['resolved','Resueltas'], ['','Todas']].map(([val, lbl]) => (
          <button key={val} onClick={() => setFilter(val)}
            className={`btn text-xs ${filter === val ? 'btn-primary' : 'btn-ghost'}`}>
            {lbl}
            {val === 'open' && openCount > 0 && (
              <span className="ml-1 bg-danger text-white text-xs rounded-full px-1.5 py-0.5 font-mono">{openCount}</span>
            )}
          </button>
        ))}
      </div>

      {loading ? (
        <div className="flex justify-center py-16"><Spinner size={28}/></div>
      ) : filtered.length === 0 ? (
        <Empty message="Sin alertas en esta categoría" icon={Bell} />
      ) : (
        <div className="space-y-3">
          {filtered.map(a => (
            <div key={a.id} className={`card-glow flex items-start gap-4 border-l-4 ${
              a.severity === 'critical' ? 'border-l-danger' :
              a.severity === 'high'     ? 'border-l-warn' :
              a.severity === 'medium'   ? 'border-l-purple' : 'border-l-ok'
            }`}>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap mb-1">
                  <SeverityBadge severity={a.severity} />
                  <StatusBadge status={a.status} />
                  <span className="text-xs font-mono text-slate-600">{a.source}</span>
                </div>
                <div className="text-sm font-medium text-slate-200">{a.title}</div>
                {a.message && <div className="text-xs text-slate-500 mt-1">{a.message}</div>}
                <div className="text-xs text-slate-600 mt-2 flex items-center gap-1">
                  <Clock size={11} />{new Date(a.created_at).toLocaleString('es-AR')}
                </div>
              </div>
              <div className="flex items-center gap-2 flex-shrink-0">
                {a.status === 'open' && (
                  <button className="btn-ghost py-1 px-2 text-xs flex items-center gap-1"
                    onClick={() => handleStatus(a, 'acknowledged')}>
                    <CheckCheck size={12}/> Revisar
                  </button>
                )}
                {a.status === 'acknowledged' && (
                  <button className="btn-ok py-1 px-2 text-xs"
                    onClick={() => handleStatus(a, 'resolved')}>
                    Resolver
                  </button>
                )}
                <button className="text-slate-500 hover:text-danger transition-colors p-1"
                  onClick={() => setToDelete(a)}><Trash2 size={14}/></button>
              </div>
            </div>
          ))}
        </div>
      )}

      {modal !== null && (
        <Modal title={modal.id ? 'Editar alerta' : 'Nueva alerta'} onClose={() => setModal(null)}>
          <AlertForm initial={modal} projects={projs} onSave={handleSave} onCancel={() => setModal(null)} />
        </Modal>
      )}

      {toDelete && (
        <Confirm message={`¿Eliminar la alerta "${toDelete.title}"?`}
          onConfirm={handleDelete} onCancel={() => setToDelete(null)} />
      )}
      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  )
}

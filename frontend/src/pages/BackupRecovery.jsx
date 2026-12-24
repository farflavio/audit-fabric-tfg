import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle, CheckCircle2, Clock3, Database, FlaskConical,
  Download, HardDrive, History, Play, RefreshCw, Save, ShieldCheck, Upload
} from 'lucide-react'
import { PageHeader, Spinner, Toast } from '../components/ui'
import { useAuth } from '../hooks/useAuth'

function token() { return localStorage.getItem('sp_token') }

async function api(path, options = {}) {
  const res = await fetch(`/api/backup${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token()}`,
      ...(options.headers || {}),
    },
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new Error(data.detail || `Error ${res.status}`)
  return data
}

function formatBytes(value) {
  const bytes = Number(value || 0)
  if (!bytes) return '—'
  const units = ['B', 'KB', 'MB', 'GB']
  let n = bytes
  let i = 0
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i += 1 }
  return `${n.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}

function formatDate(value) {
  if (!value) return '—'
  try { return new Date(value).toLocaleString() } catch { return value }
}

function StateBadge({ state }) {
  const map = {
    protected: ['Protegido', 'bg-ok-glow text-ok border-ok'],
    overdue: ['Respaldo vencido', 'bg-warn-glow text-warn border-warn'],
    warning: ['Requiere verificación', 'bg-warn-glow text-warn border-warn'],
    unprotected: ['Sin respaldo válido', 'bg-danger-glow text-danger border-danger'],
  }
  const [label, cls] = map[state] || [state || 'Desconocido', 'bg-bg-800 text-slate-400 border-bg-700']
  return <span className={`inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-semibold ${cls}`}>{label}</span>
}

function MetricCard({ icon: Icon, label, value, detail }) {
  return (
    <div className="card-glow p-4">
      <div className="flex items-center gap-2 text-xs text-slate-500"><Icon size={14}/>{label}</div>
      <div className="mt-2 text-lg font-semibold text-slate-100">{value}</div>
      {detail && <div className="mt-1 text-xs text-slate-500">{detail}</div>}
    </div>
  )
}

const DEFAULT_POLICY = {
  enabled: true,
  frequency: 'daily',
  time_of_day: '02:00',
  retention_count: 7,
  rpo_hours: 24,
  rto_hours: 2,
  responsible: 'Administrador',
  location_label: 'Repositorio interno de respaldo',
  timezone: 'America/Argentina/Cordoba',
}

export default function BackupRecovery() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const [status, setStatus] = useState(null)
  const [policy, setPolicy] = useState(DEFAULT_POLICY)
  const [history, setHistory] = useState([])
  const [loading, setLoading] = useState(true)
  const [action, setAction] = useState('')
  const [toast, setToast] = useState(null)
  const uploadRef = useRef(null)

  const showToast = (msg, type = 'ok') => {
    setToast({ msg, type })
    setTimeout(() => setToast(null), 4000)
  }

  const load = async () => {
    setLoading(true)
    try {
      const [s, p, h] = await Promise.all([
        api('/status'),
        api('/policy'),
        api('/history?limit=50'),
      ])
      setStatus(s)
      setPolicy({ ...DEFAULT_POLICY, ...p })
      setHistory(Array.isArray(h) ? h : [])
    } catch (e) {
      showToast(e.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const lastBackup = status?.last_backup
  const lastRestore = status?.last_restore_test
  const latestAvailable = useMemo(
    () => history.find(item => item.status === 'completed' && item.file_available),
    [history]
  )

  const savePolicy = async () => {
    setAction('save-policy')
    try {
      const saved = await api('/policy', { method: 'PUT', body: JSON.stringify(policy) })
      setPolicy(saved)
      showToast('Política de respaldo guardada')
      await load()
    } catch (e) { showToast(e.message, 'error') }
    finally { setAction('') }
  }

  const runBackup = async () => {
    setAction('run')
    try {
      await api('/run', { method: 'POST' })
      showToast('Backup generado correctamente')
      await load()
    } catch (e) { showToast(e.message, 'error') }
    finally { setAction('') }
  }

  const uploadBackup = async (event) => {
    const selected = event.target.files?.[0]
    event.target.value = ''
    if (!selected || !isAdmin) return
    if (!selected.name.toLowerCase().endsWith('.dump')) {
      showToast('Seleccioná un archivo .dump de PostgreSQL', 'error')
      return
    }

    setAction('upload')
    try {
      const form = new FormData()
      form.append('file', selected)
      const res = await fetch('/api/backup/upload', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token()}` },
        body: form,
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(data.detail || `Error ${res.status}`)
      showToast('Backup importado y validado correctamente')
      await load()
    } catch (e) { showToast(e.message, 'error') }
    finally { setAction('') }
  }


  const verifyLatest = async () => {
    if (!latestAvailable) return
    setAction('verify')
    try {
      const result = await api(`/${latestAvailable.id}/verify`, { method: 'POST' })
      showToast(result.ok ? 'Integridad SHA-256 verificada' : 'La integridad no coincide', result.ok ? 'ok' : 'error')
      await load()
    } catch (e) { showToast(e.message, 'error') }
    finally { setAction('') }
  }

  const restoreTest = async () => {
    if (!latestAvailable) return
    setAction('restore')
    try {
      const result = await api(`/${latestAvailable.id}/restore-test`, { method: 'POST' })
      showToast(
        result.status === 'passed' ? 'Prueba de restauración aprobada' : 'La prueba de restauración falló',
        result.status === 'passed' ? 'ok' : 'error'
      )
      await load()
    } catch (e) { showToast(e.message, 'error') }
    finally { setAction('') }
  }

  const downloadBackup = async (item) => {
    if (!item?.id || !item?.file_available || !isAdmin) return
    setAction(`download-${item.id}`)
    try {
      const res = await fetch(`/api/backup/${item.id}/download`, {
        headers: { Authorization: `Bearer ${token()}` },
      })
      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        throw new Error(data.detail || `Error ${res.status}`)
      }
      const blob = await res.blob()
      const disposition = res.headers.get('content-disposition') || ''
      const match = disposition.match(/filename\*?=(?:UTF-8''|\")?([^\";]+)/i)
      const filename = match ? decodeURIComponent(match[1].replace(/\"/g, '')) : (item.filename || 'auditfabric-backup.dump')
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      showToast('Descarga iniciada')
    } catch (e) { showToast(e.message, 'error') }
    finally { setAction('') }
  }


  if (loading && !status) return <div className="flex h-full items-center justify-center"><Spinner size={32}/></div>

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <PageHeader
        title="Respaldo y recuperación"
        subtitle="Política, historial, integridad y prueba segura de restauración de PostgreSQL"
      />

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-bg-700 bg-bg-900 p-4">
        <div>
          <div className="flex items-center gap-3">
            <ShieldCheck size={20} className="text-accent"/>
            <div>
              <div className="text-sm font-semibold text-slate-100">Estado de protección</div>
              <div className="text-xs text-slate-500">Basado en RPO, disponibilidad e integridad del último respaldo.</div>
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <StateBadge state={status?.state}/>
          <button className="btn-ghost px-3" onClick={load} disabled={loading} title="Actualizar">
            {loading ? <Spinner size={14}/> : <RefreshCw size={14}/>}
          </button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          icon={Database}
          label="Último backup"
          value={lastBackup ? formatDate(lastBackup.completed_at) : 'Sin respaldo'}
          detail={lastBackup ? `${formatBytes(lastBackup.size_bytes)} · ${lastBackup.backup_type}` : 'Ejecutá el primer respaldo'}
        />
        <MetricCard
          icon={Clock3}
          label="Próxima ejecución"
          value={status?.next_run ? formatDate(status.next_run) : 'Desactivada'}
          detail={`RPO ${policy.rpo_hours} h · RTO ${policy.rto_hours} h`}
        />
        <MetricCard
          icon={HardDrive}
          label="Copias retenidas"
          value={String(status?.retained_backups ?? 0)}
          detail={`Retención configurada: ${policy.retention_count}`}
        />
        <MetricCard
          icon={FlaskConical}
          label="Última restauración"
          value={lastRestore?.restore_test_status === 'passed' ? 'Aprobada' : lastRestore ? 'Fallida' : 'Pendiente'}
          detail={lastRestore?.restore_test_at ? formatDate(lastRestore.restore_test_at) : 'Todavía no se ejecutó restore-test'}
        />
      </div>

      <div className="grid gap-6 xl:grid-cols-[1fr_0.9fr]">
        <div className="card-glow space-y-5">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h3 className="section-title"><Save size={15} className="text-accent"/> Política de respaldo</h3>
              <p className="mt-1 text-xs text-slate-500">Los valores se muestran en términos funcionales, sin exponer nombres de VM ni rutas físicas.</p>
            </div>
            {!isAdmin && <span className="text-xs text-slate-500">Solo lectura</span>}
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <label className="space-y-1">
              <span className="text-xs text-slate-400">Estado</span>
              <select className="select w-full" value={policy.enabled ? 'true' : 'false'} disabled={!isAdmin}
                onChange={e => setPolicy(p => ({ ...p, enabled: e.target.value === 'true' }))}>
                <option value="true">Activa</option>
                <option value="false">Desactivada</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-xs text-slate-400">Frecuencia</span>
              <select className="select w-full" value={policy.frequency} disabled>
                <option value="daily">Diaria</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-xs text-slate-400">Hora programada</span>
              <input className="input w-full" type="time" value={policy.time_of_day} disabled={!isAdmin}
                onChange={e => setPolicy(p => ({ ...p, time_of_day: e.target.value }))}/>
            </label>
            <label className="space-y-1">
              <span className="text-xs text-slate-400">Retención de copias</span>
              <input className="input w-full" type="number" min="1" max="90" value={policy.retention_count} disabled={!isAdmin}
                onChange={e => setPolicy(p => ({ ...p, retention_count: Number(e.target.value) }))}/>
            </label>
            <label className="space-y-1">
              <span className="text-xs text-slate-400">RPO objetivo (horas)</span>
              <input className="input w-full" type="number" min="1" max="168" value={policy.rpo_hours} disabled={!isAdmin}
                onChange={e => setPolicy(p => ({ ...p, rpo_hours: Number(e.target.value) }))}/>
            </label>
            <label className="space-y-1">
              <span className="text-xs text-slate-400">RTO objetivo (horas)</span>
              <input className="input w-full" type="number" min="0.1" max="72" step="0.1" value={policy.rto_hours} disabled={!isAdmin}
                onChange={e => setPolicy(p => ({ ...p, rto_hours: Number(e.target.value) }))}/>
            </label>
            <label className="space-y-1">
              <span className="text-xs text-slate-400">Responsable</span>
              <input className="input w-full" value={policy.responsible} disabled={!isAdmin}
                onChange={e => setPolicy(p => ({ ...p, responsible: e.target.value }))}/>
            </label>
            <label className="space-y-1">
              <span className="text-xs text-slate-400">Ubicación lógica</span>
              <input className="input w-full" value={policy.location_label} disabled={!isAdmin}
                onChange={e => setPolicy(p => ({ ...p, location_label: e.target.value }))}/>
            </label>
            <label className="space-y-1 md:col-span-2">
              <span className="text-xs text-slate-400">Zona horaria</span>
              <input className="input w-full font-mono text-xs" value={policy.timezone} disabled={!isAdmin}
                onChange={e => setPolicy(p => ({ ...p, timezone: e.target.value }))}/>
            </label>
          </div>

          {isAdmin && (
            <div className="flex justify-end">
              <button className="btn-primary" onClick={savePolicy} disabled={!!action}>
                {action === 'save-policy' ? <Spinner size={14}/> : <Save size={14}/>} Guardar política
              </button>
            </div>
          )}
        </div>

        <div className="card-glow space-y-4">
          <h3 className="section-title"><Play size={15} className="text-accent"/> Acciones de control</h3>
          <p className="text-xs text-slate-500">Las acciones modifican o validan copias y por seguridad están reservadas al rol administrador.</p>

          <button className="btn-primary w-full justify-center" onClick={runBackup} disabled={!isAdmin || !!action}>
            {action === 'run' ? <Spinner size={14}/> : <Database size={14}/>} Crear respaldo ahora
          </button>
          <input
            ref={uploadRef}
            type="file"
            accept=".dump,application/octet-stream"
            className="hidden"
            onChange={uploadBackup}
          />
          <button
            className="btn-ghost w-full justify-center"
            onClick={() => uploadRef.current?.click()}
            disabled={!isAdmin || !!action}
          >
            {action === 'upload' ? <Spinner size={14}/> : <Upload size={14}/>} Importar respaldo
          </button>
          <button className="btn-ghost w-full justify-center" onClick={verifyLatest} disabled={!isAdmin || !latestAvailable || !!action}>
            {action === 'verify' ? <Spinner size={14}/> : <CheckCircle2 size={14}/>} Verificar SHA-256 del último respaldo
          </button>
          <button className="btn-ghost w-full justify-center" onClick={restoreTest} disabled={!isAdmin || !latestAvailable || !!action}>
            {action === 'restore' ? <Spinner size={14}/> : <FlaskConical size={14}/>} Probar restauración
          </button>

          <div className="rounded-xl border border-bg-700 bg-bg-900 p-3 text-xs text-slate-500 space-y-1">
            <div><span className="text-slate-300">Responsable:</span> {policy.responsible}</div>
            <div><span className="text-slate-300">Destino:</span> {policy.location_label}</div>
            <div><span className="text-slate-300">Scheduler:</span> {status?.scheduler_active ? 'activo' : 'inactivo'}</div>
            <div><span className="text-slate-300">Integridad:</span> {lastBackup?.integrity_verified ? 'verificada' : 'pendiente'}</div>
          </div>

          {!isAdmin && (
            <div className="flex items-start gap-2 rounded-lg border border-bg-700 bg-bg-900 p-3 text-xs text-slate-500">
              <AlertTriangle size={14} className="mt-0.5 text-warn"/>
              Tu perfil puede consultar el estado, pero no ejecutar backups ni pruebas de restauración.
            </div>
          )}
        </div>
      </div>

      <div className="card-glow">
        <div className="mb-4 flex items-center justify-between">
          <h3 className="section-title"><History size={15} className="text-accent"/> Historial de respaldos</h3>
          <span className="text-xs text-slate-500">Se conserva la trazabilidad aunque una copia sea purgada por retención.</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-bg-700 text-slate-500">
              <tr>
                <th className="px-3 py-2">Fecha</th>
                <th className="px-3 py-2">Tipo</th>
                <th className="px-3 py-2">Tamaño</th>
                <th className="px-3 py-2">SHA-256</th>
                <th className="px-3 py-2">Integridad</th>
                <th className="px-3 py-2">Restore-test</th>
                <th className="px-3 py-2">Archivo</th>
                <th className="px-3 py-2">Acción</th>
              </tr>
            </thead>
            <tbody>
              {history.map(item => (
                <tr key={item.id} className="border-b border-bg-800 text-slate-300">
                  <td className="px-3 py-3 whitespace-nowrap">{formatDate(item.completed_at || item.started_at)}</td>
                  <td className="px-3 py-3 capitalize">{item.backup_type}</td>
                  <td className="px-3 py-3">{formatBytes(item.size_bytes)}</td>
                  <td className="px-3 py-3 font-mono text-[11px]">{item.sha256 ? `${item.sha256.slice(0, 12)}…` : '—'}</td>
                  <td className="px-3 py-3">
                    {item.integrity_verified
                      ? <span className="inline-flex items-center gap-1 text-ok"><CheckCircle2 size={12}/> Verificada</span>
                      : <span className="text-slate-500">Pendiente</span>}
                  </td>
                  <td className="px-3 py-3">
                    {item.restore_test_status === 'passed'
                      ? <span className="text-ok">Aprobada</span>
                      : item.restore_test_status === 'failed'
                        ? <span className="text-danger">Fallida</span>
                        : <span className="text-slate-500">No probada</span>}
                  </td>
                  <td className="px-3 py-3">{item.file_available ? <span className="text-ok">Disponible</span> : <span className="text-slate-500">Purgado</span>}</td>
                  <td className="px-3 py-3">
                    {item.file_available && isAdmin ? (
                      <button
                        className="btn-ghost !px-2 !py-1 text-xs"
                        onClick={() => downloadBackup(item)}
                        disabled={!!action}
                        title="Descargar copia de respaldo"
                      >
                        {action === `download-${item.id}` ? <Spinner size={12}/> : <Download size={12}/>} Descargar
                      </button>
                    ) : <span className="text-slate-600">—</span>}
                  </td>
                </tr>
              ))}
              {!history.length && (
                <tr><td colSpan="8" className="px-3 py-8 text-center text-slate-500">Todavía no hay respaldos registrados.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)}/>}
    </div>
  )
}

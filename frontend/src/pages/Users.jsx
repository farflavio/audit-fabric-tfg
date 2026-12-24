import { useEffect, useState } from 'react'
import { PageHeader, Modal, Confirm, Spinner, Toast, StatusBadge } from '../components/ui'
import { Plus, Trash2, Edit2, Key, UserCheck, UserX, Shield, Eye, EyeOff } from 'lucide-react'

function getToken() { return localStorage.getItem('sp_token') }
async function api(path, method = 'GET', body = null) {
  const r = await fetch(`/api${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
    body: body ? JSON.stringify(body) : undefined,
  })
  if (!r.ok) { const e = await r.json().catch(() => ({})); throw new Error(e.detail || `Error ${r.status}`) }
  return r.status === 204 ? null : r.json()
}

const ROLES = [
  { value: 'admin',   label: 'Admin',   desc: 'Acceso completo al sistema',        color: 'text-danger' },
  { value: 'analyst', label: 'Analyst', desc: 'Crear y editar proyectos y vulns',  color: 'text-warn' },
  { value: 'viewer',  label: 'Viewer',  desc: 'Solo lectura',                      color: 'text-ok' },
]

function UserForm({ initial = {}, onSave, onCancel }) {
  const isEdit = !!initial.id
  const [form, setForm] = useState({
    username: '', email: '', password: '', role: 'analyst',
    full_name: '', is_active: true, ...initial
  })
  const [showPw, setShowPw] = useState(false)
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }))

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="label">Usuario *</label>
          <input className="input font-mono" value={form.username}
            onChange={e => set('username', e.target.value)}
            disabled={isEdit} placeholder="analista1" />
        </div>
        <div>
          <label className="label">Nombre completo</label>
          <input className="input" value={form.full_name || ''}
            onChange={e => set('full_name', e.target.value)} placeholder="Juan Pérez" />
        </div>
        <div className="col-span-2">
          <label className="label">Email *</label>
          <input className="input" type="email" value={form.email}
            onChange={e => set('email', e.target.value)} placeholder="usuario@empresa.com" />
        </div>
        {!isEdit && (
          <div className="col-span-2">
            <label className="label">Contraseña *</label>
            <div className="relative">
              <input className="input pr-10" type={showPw ? 'text' : 'password'}
                value={form.password} onChange={e => set('password', e.target.value)}
                placeholder="Mínimo 8 caracteres" />
              <button type="button" onClick={() => setShowPw(v => !v)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500">
                {showPw ? <EyeOff size={14}/> : <Eye size={14}/>}
              </button>
            </div>
          </div>
        )}
        <div>
          <label className="label">Rol</label>
          <select className="select" value={form.role} onChange={e => set('role', e.target.value)}>
            {ROLES.map(r => <option key={r.value} value={r.value}>{r.label} — {r.desc}</option>)}
          </select>
        </div>
        {isEdit && (
          <div className="flex items-end pb-1">
            <label className="flex items-center gap-2 cursor-pointer">
              <div className={`w-10 h-5 rounded-full transition-colors ${form.is_active ? 'bg-ok' : 'bg-bg-600'}`}
                onClick={() => set('is_active', !form.is_active)}>
                <div className={`w-4 h-4 rounded-full bg-white mt-0.5 transition-all ${form.is_active ? 'ml-5.5' : 'ml-0.5'}`}/>
              </div>
              <span className="text-sm text-slate-300">{form.is_active ? 'Activo' : 'Inactivo'}</span>
            </label>
          </div>
        )}
      </div>
      <div className="flex gap-3 justify-end pt-2">
        <button className="btn-ghost" onClick={onCancel}>Cancelar</button>
        <button className="btn-primary"
          onClick={() => onSave(form)}
          disabled={!form.username || !form.email || (!isEdit && !form.password)}>
          {isEdit ? 'Guardar cambios' : 'Crear usuario'}
        </button>
      </div>
    </div>
  )
}

function ResetPasswordModal({ user, onClose, showToast }) {
  const [pw, setPw] = useState('')
  const [show, setShow] = useState(false)
  const [loading, setLoading] = useState(false)

  const handle = async () => {
    if (pw.length < 8) { showToast('Mínimo 8 caracteres', 'warn'); return }
    setLoading(true)
    try {
      await api(`/users/${user.id}/reset-password`, 'POST', { new_password: pw })
      showToast(`Contraseña reseteada para ${user.username}`)
      onClose()
    } catch(e) { showToast(e.message, 'error') } finally { setLoading(false) }
  }

  return (
    <Modal title={`Resetear contraseña — ${user.username}`} onClose={onClose}>
      <div className="space-y-4">
        <div className="bg-warn-glow border border-warn rounded-lg p-3 text-xs text-warn">
          ⚠️ El usuario deberá cambiar esta contraseña en su próximo acceso.
        </div>
        <div>
          <label className="label">Nueva contraseña</label>
          <div className="relative">
            <input className="input pr-10" type={show ? 'text' : 'password'}
              value={pw} onChange={e => setPw(e.target.value)} placeholder="Mínimo 8 caracteres" />
            <button type="button" onClick={() => setShow(v=>!v)}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500">
              {show ? <EyeOff size={14}/> : <Eye size={14}/>}
            </button>
          </div>
        </div>
        <div className="flex gap-3 justify-end">
          <button className="btn-ghost" onClick={onClose}>Cancelar</button>
          <button className="btn-primary flex items-center gap-2" onClick={handle} disabled={loading}>
            {loading ? <Spinner size={14}/> : <Key size={14}/>} Resetear
          </button>
        </div>
      </div>
    </Modal>
  )
}

export default function Users() {
  const [users, setUsers]       = useState([])
  const [loading, setLoading]   = useState(true)
  const [modal, setModal]       = useState(null)
  const [resetUser, setResetUser] = useState(null)
  const [toDelete, setToDelete] = useState(null)
  const [toast, setToast]       = useState(null)

  const currentUserId = JSON.parse(localStorage.getItem('sp_user') || '{}')?.id

  const showToast = (msg, type='ok') => { setToast({msg,type}); setTimeout(()=>setToast(null),3000) }

  const load = async () => {
    setLoading(true)
    try { setUsers(await api('/users/')) } catch(e) { showToast(e.message, 'error') }
    finally { setLoading(false) }
  }
  useEffect(() => { load() }, [])

  const handleSave = async (form) => {
    try {
      if (form.id) {
        await api(`/users/${form.id}`, 'PATCH', {
          email: form.email, role: form.role,
          is_active: form.is_active, full_name: form.full_name
        })
        showToast('Usuario actualizado')
      } else {
        await api('/users/', 'POST', form)
        showToast('Usuario creado')
      }
      setModal(null); load()
    } catch(e) { showToast(e.message, 'error') }
  }

  const handleDelete = async () => {
    try {
      await api(`/users/${toDelete.id}`, 'DELETE')
      showToast('Usuario eliminado'); setToDelete(null); load()
    } catch(e) { showToast(e.message, 'error') }
  }

  const ROLE_INFO = { admin: ROLES[0], analyst: ROLES[1], viewer: ROLES[2] }

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <PageHeader
        title="Gestión de Usuarios"
        subtitle={`${users.length} usuario(s) registrado(s)`}
        action={
          <button className="btn-primary flex items-center gap-2" onClick={() => setModal({})}>
            <Plus size={15}/> Nuevo usuario
          </button>
        }
      />

      {/* Roles reference */}
      <div className="grid grid-cols-3 gap-3">
        {ROLES.map(r => (
          <div key={r.value} className="card-glow flex items-start gap-3">
            <Shield size={16} className={r.color}/>
            <div>
              <div className={`text-sm font-bold ${r.color}`}>{r.label}</div>
              <div className="text-xs text-slate-500 mt-0.5">{r.desc}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Users table */}
      <div className="card-glow overflow-x-auto p-0 rounded-xl">
        {loading ? (
          <div className="flex justify-center py-16"><Spinner size={24}/></div>
        ) : (
          <table className="w-full">
            <thead>
              <tr className="border-b border-bg-700">
                <th className="th">Usuario</th>
                <th className="th">Email</th>
                <th className="th">Rol</th>
                <th className="th">Estado</th>
                <th className="th">Creado</th>
                <th className="th">Acciones</th>
              </tr>
            </thead>
            <tbody>
              {users.map(u => {
                const roleInfo = ROLE_INFO[u.role] || ROLES[1]
                const isMe = u.id === currentUserId
                return (
                  <tr key={u.id} className="table-row">
                    <td className="td">
                      <div className="flex items-center gap-3">
                        <div className="w-8 h-8 rounded-full bg-accent-glow border border-accent flex items-center justify-center text-xs font-bold text-accent">
                          {u.username[0].toUpperCase()}
                        </div>
                        <div>
                          <div className="font-medium text-slate-200">
                            {u.username}
                            {isMe && <span className="ml-2 text-xs text-slate-500">(vos)</span>}
                          </div>
                          {u.full_name && <div className="text-xs text-slate-500">{u.full_name}</div>}
                        </div>
                      </div>
                    </td>
                    <td className="td font-mono text-xs text-slate-400">{u.email}</td>
                    <td className="td">
                      <span className={`badge border ${
                        u.role === 'admin' ? 'badge-critical' :
                        u.role === 'analyst' ? 'badge-high' : 'badge-low'
                      }`}>{u.role}</span>
                    </td>
                    <td className="td">
                      {u.is_active
                        ? <span className="badge-low flex items-center gap-1 w-fit"><UserCheck size={11}/>Activo</span>
                        : <span className="badge-accepted flex items-center gap-1 w-fit"><UserX size={11}/>Inactivo</span>
                      }
                    </td>
                    <td className="td text-xs text-slate-500">
                      {u.created_at ? new Date(u.created_at).toLocaleDateString('es-AR') : '—'}
                    </td>
                    <td className="td">
                      <div className="flex items-center gap-1">
                        <button className="btn-ghost p-1.5" title="Editar"
                          onClick={() => setModal(u)}><Edit2 size={13}/></button>
                        <button className="btn-ghost p-1.5" title="Resetear contraseña"
                          onClick={() => setResetUser(u)}><Key size={13}/></button>
                        {!isMe && (
                          <button className="btn-ghost p-1.5 text-danger" title="Eliminar"
                            onClick={() => setToDelete(u)}><Trash2 size={13}/></button>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>

      {modal !== null && (
        <Modal title={modal.id ? `Editar: ${modal.username}` : 'Nuevo usuario'} onClose={() => setModal(null)}>
          <UserForm initial={modal} onSave={handleSave} onCancel={() => setModal(null)}/>
        </Modal>
      )}
      {resetUser && (
        <ResetPasswordModal user={resetUser} onClose={() => setResetUser(null)} showToast={showToast}/>
      )}
      {toDelete && (
        <Confirm message={`¿Eliminar al usuario "${toDelete.username}"?`}
          onConfirm={handleDelete} onCancel={() => setToDelete(null)}/>
      )}
      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)}/>}
    </div>
  )
}

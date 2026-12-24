import { useEffect, useState } from 'react'
import { projects as projectsApi } from '../services/api'
import { PageHeader, Spinner, Toast, Confirm, Empty } from '../components/ui'
import { Plus, Trash2, Search, Download, Shield, AlertTriangle, CheckCircle } from 'lucide-react'

function getToken() { return localStorage.getItem('sp_token') }
async function api(path, method='GET', body=null) {
  const r = await fetch(`/api${path}`, {
    method, headers: {'Content-Type':'application/json', Authorization:`Bearer ${getToken()}`},
    body: body ? JSON.stringify(body) : undefined
  })
  if (!r.ok) { const e = await r.json().catch(()=>({})); throw new Error(e.detail||`Error ${r.status}`) }
  return r.json()
}

const IOC_TYPES = ['ip','domain','hash_md5','hash_sha1','hash_sha256','url','email','cve']
const SEV_COLOR = { critical:'text-danger', high:'text-warn', medium:'text-purple', low:'text-ok', info:'text-accent' }
const TLP_COLOR = { white:'bg-white text-black', green:'bg-green-600 text-white', amber:'bg-yellow-500 text-black', red:'bg-red-600 text-white' }

export default function IOCManager() {
  const [iocs, setIocs]         = useState([])
  const [projs, setProjs]       = useState([])
  const [loading, setLoading]   = useState(true)
  const [projectId, setProjectId] = useState('')
  const [toast, setToast]       = useState(null)
  const [toDelete, setToDelete] = useState(null)
  const [lookupVal, setLookupVal] = useState('')
  const [lookupResult, setLookupResult] = useState(null)
  const [lookupLoading, setLookupLoading] = useState(false)
  const [form, setForm]         = useState({ type:'ip', value:'', severity:'medium', source:'manual', tlp:'amber', description:'' })
  const [filters, setFilters]   = useState({ type:'', severity:'' })

  const showToast = (msg, type='ok') => { setToast({msg,type}); setTimeout(()=>setToast(null),3000) }

  const load = async () => {
    setLoading(true)
    try {
      const params = new URLSearchParams()
      if (projectId)         params.set('project_id', projectId)
      if (filters.type)      params.set('ioc_type', filters.type)
      if (filters.severity)  params.set('severity', filters.severity)
      setIocs(await api(`/ioc/?${params}`))
    } catch(e) { showToast(e.message, 'error') }
    finally { setLoading(false) }
  }

  useEffect(() => { projectsApi.list().then(setProjs); }, [])
  useEffect(() => { load() }, [projectId, filters])

  const handleCreate = async () => {
    if (!projectId) { showToast('Seleccioná un proyecto', 'warn'); return }
    if (!form.value) { showToast('Ingresá un valor', 'warn'); return }
    try {
      await api('/ioc/', 'POST', { ...form, project_id: projectId })
      showToast('IOC registrado'); setForm({ type:'ip', value:'', severity:'medium', source:'manual', tlp:'amber', description:'' }); load()
    } catch(e) { showToast(e.message, 'error') }
  }

  const handleDelete = async () => {
    try { await api(`/ioc/${toDelete.id}`, 'DELETE'); showToast('Eliminado'); setToDelete(null); load() }
    catch(e) { showToast(e.message, 'error') }
  }

  const handleLookup = async () => {
    if (!lookupVal) return
    setLookupLoading(true); setLookupResult(null)
    try { setLookupResult(await api(`/ioc/lookup/${encodeURIComponent(lookupVal)}`)) }
    catch(e) { showToast(e.message, 'error') }
    finally { setLookupLoading(false) }
  }

  const handleFetchFeed = async (feedName) => {
    if (!projectId) { showToast('Seleccioná un proyecto primero', 'warn'); return }
    try {
      const r = await api(`/ioc/fetch-feed/${feedName}?project_id=${projectId}`, 'POST')
      showToast(r.message); load()
    } catch(e) { showToast(e.message, 'error') }
  }

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <PageHeader title="IOC Manager" subtitle="Indicadores de Compromiso + Threat Intelligence" />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">

        {/* Left: form + feeds */}
        <div className="space-y-4">
          <div className="card-glow space-y-3">
            <h3 className="section-title"><Plus size={15} className="text-accent"/> Registrar IOC</h3>
            <div>
              <label className="label">Proyecto</label>
              <select className="select" value={projectId} onChange={e => setProjectId(e.target.value)}>
                <option value="">— Seleccioná —</option>
                {projs.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="label">Tipo</label>
                <select className="select" value={form.type} onChange={e => setForm(f=>({...f,type:e.target.value}))}>
                  {IOC_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
                </select>
              </div>
              <div>
                <label className="label">Severidad</label>
                <select className="select" value={form.severity} onChange={e => setForm(f=>({...f,severity:e.target.value}))}>
                  {['critical','high','medium','low','info'].map(s => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
            </div>
            <div>
              <label className="label">Valor *</label>
              <input className="input font-mono text-xs" value={form.value}
                onChange={e => setForm(f=>({...f,value:e.target.value}))}
                placeholder="1.2.3.4 | evil.com | abc123..." />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="label">TLP</label>
                <select className="select" value={form.tlp} onChange={e => setForm(f=>({...f,tlp:e.target.value}))}>
                  {['white','green','amber','red'].map(t => <option key={t} value={t}>{t.toUpperCase()}</option>)}
                </select>
              </div>
              <div>
                <label className="label">Fuente</label>
                <input className="input text-xs" value={form.source} onChange={e => setForm(f=>({...f,source:e.target.value}))} placeholder="manual" />
              </div>
            </div>
            <button className="btn-primary w-full" onClick={handleCreate}>Registrar IOC</button>
          </div>

          {/* Threat feeds */}
          <div className="card-glow space-y-3">
            <h3 className="section-title"><Download size={15} className="text-accent"/> Feeds gratuitos</h3>
            <p className="text-xs text-slate-500">Importar IOCs frescos al proyecto seleccionado.</p>
            {[
              { id:'feodo', label:'Feodo Tracker', desc:'IPs de C2 activos' },
              { id:'threatfox_recent', label:'ThreatFox Recent', desc:'IOCs de las últimas 24h' },
            ].map(f => (
              <button key={f.id} className="btn-ghost w-full flex items-start gap-3 text-left py-3"
                onClick={() => handleFetchFeed(f.id)}>
                <Shield size={14} className="text-accent mt-0.5 flex-shrink-0"/>
                <div>
                  <div className="text-xs font-medium text-slate-200">{f.label}</div>
                  <div className="text-xs text-slate-500">{f.desc}</div>
                </div>
              </button>
            ))}
          </div>
        </div>

        {/* Right: lookup + list */}
        <div className="lg:col-span-2 space-y-4">

          {/* Lookup */}
          <div className="card-glow space-y-3">
            <h3 className="section-title"><Search size={15} className="text-accent"/> Lookup en Threat Intel</h3>
            <div className="flex gap-2">
              <input className="input flex-1 font-mono text-xs" value={lookupVal}
                onChange={e => setLookupVal(e.target.value)}
                placeholder="IP, dominio, hash MD5/SHA1/SHA256..."
                onKeyDown={e => e.key === 'Enter' && handleLookup()} />
              <button className="btn-primary px-4" onClick={handleLookup} disabled={lookupLoading}>
                {lookupLoading ? <Spinner size={14}/> : <Search size={14}/>}
              </button>
            </div>
            {lookupResult && (
              <div className="space-y-2">
                {Object.entries(lookupResult.results || {}).map(([source, data]) => (
                  <div key={source} className={`rounded-xl p-3 border text-xs
                    ${data.found ? 'bg-danger-glow border-danger' : 'bg-bg-900 border-bg-700'}`}>
                    <div className="flex items-center gap-2 mb-1">
                      {data.found ? <AlertTriangle size={12} className="text-danger"/> : <CheckCircle size={12} className="text-ok"/>}
                      <span className="font-mono font-bold text-slate-200">{source}</span>
                      <span className={data.found ? 'text-danger' : 'text-ok'}>
                        {data.found ? '⚠ ENCONTRADO' : '✓ Limpio'}
                      </span>
                    </div>
                    {data.data && data.data.length > 0 && (
                      <pre className="text-slate-400 overflow-x-auto">{JSON.stringify(data.data[0], null, 2).slice(0,300)}</pre>
                    )}
                    {data.error && <span className="text-slate-500">{data.error}</span>}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* IOC list */}
          <div className="card-glow">
            <div className="flex items-center justify-between mb-3">
              <h3 className="section-title"><Shield size={15} className="text-accent"/> IOCs registrados ({iocs.length})</h3>
              <div className="flex gap-2">
                <select className="select text-xs py-1" value={filters.type} onChange={e => setFilters(f=>({...f,type:e.target.value}))}>
                  <option value="">Todos los tipos</option>
                  {IOC_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
                </select>
                <select className="select text-xs py-1" value={filters.severity} onChange={e => setFilters(f=>({...f,severity:e.target.value}))}>
                  <option value="">Severidad</option>
                  {['critical','high','medium','low'].map(s => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
            </div>
            {loading ? <div className="flex justify-center py-8"><Spinner/></div> :
             iocs.length === 0 ? <Empty message="Sin IOCs registrados" icon={Shield}/> : (
              <div className="space-y-1 max-h-96 overflow-y-auto">
                {iocs.map(ioc => (
                  <div key={ioc.id} className="flex items-center gap-3 bg-bg-900 rounded-lg px-3 py-2 group border border-bg-700 hover:border-accent/30 transition-colors">
                    <span className="badge-info font-mono">{ioc.type}</span>
                    <span className="text-xs font-mono text-slate-200 flex-1 truncate">{ioc.value}</span>
                    <span className={`text-xs font-mono ${SEV_COLOR[ioc.severity] || 'text-slate-400'}`}>● {ioc.severity}</span>
                    <span className={`text-xs px-1.5 py-0.5 rounded font-mono font-bold ${TLP_COLOR[ioc.tlp] || 'bg-bg-700 text-slate-300'}`}>
                      TLP:{ioc.tlp?.toUpperCase()}
                    </span>
                    <span className="text-xs text-slate-600">{ioc.source}</span>
                    <button className="opacity-0 group-hover:opacity-100 text-slate-500 hover:text-danger transition-all"
                      onClick={() => setToDelete(ioc)}><Trash2 size={12}/></button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {toDelete && <Confirm message={`¿Eliminar IOC "${toDelete.value}"?`} onConfirm={handleDelete} onCancel={() => setToDelete(null)}/>}
      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)}/>}
    </div>
  )
}

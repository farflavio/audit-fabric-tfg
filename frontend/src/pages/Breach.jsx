import { useEffect, useState } from 'react'
import { breach as api, projects as projectsApi } from '../services/api'
import { PageHeader, Empty, Spinner, Toast, Confirm } from '../components/ui'
import { Search, ShieldAlert, ShieldCheck, Trash2, Eye, EyeOff, Clock } from 'lucide-react'

const TYPES = [
  { value: 'email',    label: '📧 Email',      placeholder: 'usuario@empresa.com', desc: 'Verifica si el email aparece en brechas conocidas (HIBP)' },
  { value: 'domain',   label: '🌐 Dominio',    placeholder: 'empresa.com',          desc: 'Brechas del dominio + exposición en LeakIX, URLhaus y Hudson Rock' },
  { value: 'password', label: '🔑 Contraseña', placeholder: '••••••••',             desc: 'Verifica si fue expuesta usando k-anonymity. Nunca sale del servidor.' },
  { value: 'ip',       label: '🖥️ IP',         placeholder: '192.0.2.10',          desc: 'Infraestructura expuesta y reputación (LeakIX + AbuseIPDB + URLhaus)' },
  { value: 'url',      label: '🔗 URL',        placeholder: 'https://example.com/payload', desc: 'Consulta datasets abiertos de malware URLs en URLhaus' },
  { value: 'hash',     label: '🧬 Hash',       placeholder: 'SHA256 / MD5 / SHA1',  desc: 'Busca malware conocido por hash en MalwareBazaar' },
  { value: 'brand',    label: '🏢 Marca',      placeholder: 'empresa.com, Empresa', desc: 'Pivotea marca/dominios en CT logs, ransomware, LeakIX, URLhaus y Ahmia' },
]

function ResultCard({ result, queryType }) {
  if (!result) return null

  // Password result
  if (queryType === 'password') {
    return (
      <div className={`card mt-4 border ${result.is_pwned ? 'border-danger' : 'border-ok'}`}>
        <div className="flex items-center gap-3 mb-3">
          {result.is_pwned
            ? <ShieldAlert size={22} className="text-danger" />
            : <ShieldCheck size={22} className="text-ok" />}
          <div>
            <div className={`text-base font-bold ${result.is_pwned ? 'text-danger' : 'text-ok'}`}>
              {result.is_pwned ? `¡Contraseña EXPUESTA! (${result.breach_count.toLocaleString()} veces)` : 'Contraseña no encontrada en brechas'}
            </div>
            <div className="text-xs text-slate-500 mt-0.5">{result.note}</div>
          </div>
        </div>
        {result.is_pwned && (
          <div className="bg-danger-glow border border-danger rounded-lg p-3 text-xs text-danger">
            ⚠️ Esta contraseña fue expuesta {result.breach_count.toLocaleString()} veces. Cambiala inmediatamente.
          </div>
        )}
      </div>
    )
  }

  // Email result
  if (queryType === 'email') {
    const breaches = result.breaches || []
    return (
      <div className={`card mt-4 border ${result.is_pwned ? 'border-danger' : 'border-ok'}`}>
        <div className="flex items-center gap-3 mb-3">
          {result.is_pwned ? <ShieldAlert size={22} className="text-danger" /> : <ShieldCheck size={22} className="text-ok" />}
          <div className={`text-base font-bold ${result.is_pwned ? 'text-danger' : 'text-ok'}`}>
            {result.is_pwned ? `Email encontrado en ${result.breach_count} brecha(s)` : 'Email sin brechas conocidas'}
          </div>
        </div>
        {breaches.length > 0 && (
          <div className="space-y-2 mt-3">
            {breaches.map((b, i) => (
              <div key={i} className="bg-bg-900 rounded-lg p-3 border border-bg-700">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-sm font-medium text-slate-200">{b.name}</span>
                  <span className="text-xs font-mono text-slate-500">{b.breach_date}</span>
                </div>
                <div className="text-xs text-slate-400">{b.domain}</div>
                <div className="flex flex-wrap gap-1 mt-2">
                  {b.data_classes?.map(dc => (
                    <span key={dc} className="badge-medium text-xs">{dc}</span>
                  ))}
                </div>
                {b.pwn_count && <div className="text-xs text-slate-600 mt-1 font-mono">{b.pwn_count.toLocaleString()} cuentas afectadas</div>}
              </div>
            ))}
          </div>
        )}
        {result.error && <div className="text-xs text-warn bg-warn-glow rounded p-2">{result.error} — {result.hint}</div>}
      </div>
    )
  }

  // Domain result
  if (queryType === 'domain') {
    const hibp = result.hibp || {}
    const leakix = result.leakix || {}
    const urlhaus = result.urlhaus || {}
    const hudsonrock = result.hudsonrock || {}
    return (
      <div className="space-y-3 mt-4">
        {/* HIBP */}
        <div className={`card border ${hibp.is_pwned ? 'border-danger' : 'border-ok'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">HIBP</span>
            <span className={`text-sm font-bold ${hibp.is_pwned ? 'text-danger' : 'text-ok'}`}>
              {hibp.is_pwned ? `${hibp.breach_count} brecha(s) · ${hibp.total_emails_exposed || 0} emails expuestos` : 'Sin brechas'}
            </span>
          </div>
          {hibp.error && <div className="text-xs text-warn">{hibp.error} — {hibp.hint}</div>}
          {hibp.breaches_with_emails && Object.keys(hibp.breaches_with_emails).length > 0 && (
            <div className="space-y-1 mt-2">
              {Object.entries(hibp.breaches_with_emails).slice(0, 5).map(([breach, emails]) => (
                <div key={breach} className="flex items-start gap-2 text-xs">
                  <span className="text-danger font-mono flex-shrink-0">{breach}:</span>
                  <span className="text-slate-400">{emails.slice(0, 3).join(', ')}{emails.length > 3 ? ` +${emails.length - 3}` : ''}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* LeakIX */}
        <div className={`card border ${leakix.found ? 'border-warn' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">LeakIX</span>
            <span className={`text-sm font-bold ${leakix.found ? 'text-warn' : 'text-ok'}`}>
              {leakix.found ? `${leakix.services_count} servicios · ${leakix.leaks_count} leaks` : 'Sin exposición detectada'}
            </span>
          </div>
          {leakix.services?.map((s, i) => (
            <div key={i} className="text-xs text-slate-400 font-mono">
              :{s.port} {s.protocol} {s.software ? `— ${s.software}` : ''} {s.geoip ? `(${s.geoip})` : ''}
            </div>
          ))}
          {leakix.error && <div className="text-xs text-slate-500">{leakix.error}</div>}
        </div>

        <div className={`card border ${urlhaus.found ? 'border-danger' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">URLhaus</span>
            <span className={`text-sm font-bold ${urlhaus.found ? 'text-danger' : 'text-ok'}`}>
              {urlhaus.found ? `${urlhaus.urls_count || 0} URL(s) maliciosas asociadas` : 'Sin coincidencias en malware URLs'}
            </span>
          </div>
          {urlhaus.urls?.slice(0, 5).map((u, i) => (
            <div key={i} className="text-xs text-slate-400 font-mono break-all">{u.url}</div>
          ))}
        </div>

        <div className={`card border ${hudsonrock.found ? 'border-warn' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">Hudson Rock</span>
            <span className={`text-sm font-bold ${hudsonrock.found ? 'text-warn' : 'text-slate-400'}`}>
              {hudsonrock.found ? 'Exposición en stealer logs / identidad comprometida' : hudsonrock.error ? 'No disponible' : 'Sin overview'}
            </span>
          </div>
          {hudsonrock.overview && (
            <pre className="text-xs font-mono text-slate-400 bg-bg-950 rounded p-3 overflow-x-auto whitespace-pre-wrap">
              {JSON.stringify(hudsonrock.overview, null, 2)}
            </pre>
          )}
          {hudsonrock.error && <div className="text-xs text-slate-500">{hudsonrock.error}{hudsonrock.hint ? ` — ${hudsonrock.hint}` : ''}</div>}
        </div>
      </div>
    )
  }

  // IP result
  if (queryType === 'ip') {
    const leakix = result.leakix || {}
    const abuse  = result.abuseipdb || {}
    const urlhaus = result.urlhaus || {}
    return (
      <div className="space-y-3 mt-4">
        <div className={`card border ${abuse.is_malicious ? 'border-danger' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">AbuseIPDB</span>
            <span className={`text-sm font-bold ${abuse.is_malicious ? 'text-danger' : 'text-ok'}`}>
              Abuse score: {abuse.abuse_confidence_score ?? '—'}%
            </span>
          </div>
          {abuse.isp && <div className="text-xs text-slate-400">ISP: {abuse.isp} · {abuse.country_code} · {abuse.total_reports} reportes</div>}
          {abuse.error && <div className="text-xs text-warn">{abuse.error} — {abuse.hint}</div>}
        </div>
        <div className={`card border ${leakix.found ? 'border-warn' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">LeakIX</span>
            <span className={`text-sm font-bold ${leakix.found ? 'text-warn' : 'text-ok'}`}>
              {leakix.found ? `${leakix.services_count} servicios expuestos` : 'Sin exposición'}
            </span>
          </div>
          {leakix.services?.map((s, i) => (
            <div key={i} className="text-xs text-slate-400 font-mono">
              :{s.port} {s.protocol} {s.software ? `— ${s.software}` : ''}
            </div>
          ))}
        </div>
        <div className={`card border ${urlhaus.found ? 'border-danger' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">URLhaus</span>
            <span className={`text-sm font-bold ${urlhaus.found ? 'text-danger' : 'text-ok'}`}>
              {urlhaus.found ? `${urlhaus.urls_count || 0} URL(s) maliciosas asociadas` : 'Sin coincidencias'}
            </span>
          </div>
        </div>
      </div>
    )
  }

  if (queryType === 'url') {
    return (
      <div className={`card mt-4 border ${result.found ? 'border-danger' : 'border-ok'}`}>
        <div className="flex items-center gap-3 mb-3">
          {result.found ? <ShieldAlert size={22} className="text-danger" /> : <ShieldCheck size={22} className="text-ok" />}
          <div className={`text-base font-bold ${result.found ? 'text-danger' : 'text-ok'}`}>
            {result.found ? `URL encontrada en URLhaus (${result.url_status || 'maliciosa'})` : 'URL sin coincidencias en URLhaus'}
          </div>
        </div>
        {result.tags?.length > 0 && (
          <div className="flex flex-wrap gap-1 mt-2">
            {result.tags.map(tag => <span key={tag} className="badge-high text-xs">{tag}</span>)}
          </div>
        )}
        {result.payloads?.length > 0 && (
          <pre className="text-xs font-mono text-slate-400 bg-bg-950 rounded p-3 overflow-x-auto whitespace-pre-wrap mt-3">
            {JSON.stringify(result.payloads, null, 2)}
          </pre>
        )}
      </div>
    )
  }

  if (queryType === 'hash') {
    return (
      <div className={`card mt-4 border ${result.found ? 'border-danger' : 'border-ok'}`}>
        <div className="flex items-center gap-3 mb-3">
          {result.found ? <ShieldAlert size={22} className="text-danger" /> : <ShieldCheck size={22} className="text-ok" />}
          <div className={`text-base font-bold ${result.found ? 'text-danger' : 'text-ok'}`}>
            {result.found ? 'Hash encontrado en MalwareBazaar' : 'Hash sin coincidencias en MalwareBazaar'}
          </div>
        </div>
        {result.found && (
          <div className="space-y-2 text-xs">
            <div className="text-slate-300">Archivo: <span className="font-mono text-accent">{result.file_name || '—'}</span></div>
            <div className="text-slate-300">Tipo: <span className="font-mono text-accent">{result.file_type || '—'}</span></div>
            <div className="text-slate-300">Firma: <span className="font-mono text-accent">{result.signature || '—'}</span></div>
            <div className="flex flex-wrap gap-1 mt-2">
              {(result.tags || []).map(tag => <span key={tag} className="badge-high text-xs">{tag}</span>)}
            </div>
          </div>
        )}
      </div>
    )
  }

  if (queryType === 'brand') {
    const crtsh = result.crtsh || {}
    const ransomwhere = result.ransomwhere || {}
    const leakix = result.leakix || {}
    const urlhaus = result.urlhaus || {}
    const ahmia = result.ahmia || {}
    return (
      <div className="space-y-3 mt-4">
        <div className={`card border ${ransomwhere.found ? 'border-danger' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">Ransomwhere</span>
            <span className={`text-sm font-bold ${ransomwhere.found ? 'text-danger' : 'text-ok'}`}>
              {ransomwhere.found ? `${ransomwhere.matches_count} coincidencia(s) de ransomware` : 'Sin coincidencias'}
            </span>
          </div>
          {ransomwhere.matches?.slice(0, 5).map((m, i) => (
            <div key={i} className="text-xs text-slate-400">
              <span className="font-mono text-slate-300">{m.victim || 'sin nombre'}</span>
              {m.group ? ` · ${m.group}` : ''}{m.discovered ? ` · ${m.discovered}` : ''}
            </div>
          ))}
          {ransomwhere.error && <div className="text-xs text-slate-500">{ransomwhere.error}</div>}
        </div>

        <div className={`card border ${urlhaus.found ? 'border-danger' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">URLhaus</span>
            <span className={`text-sm font-bold ${urlhaus.found ? 'text-danger' : 'text-ok'}`}>
              {urlhaus.found ? `${urlhaus.urls_count || 0} URL(s) maliciosas asociadas` : 'Sin malware URLs'}
            </span>
          </div>
          {urlhaus.urls?.slice(0, 5).map((u, i) => (
            <div key={i} className="text-xs text-slate-400 font-mono break-all">{u.url}</div>
          ))}
        </div>

        <div className={`card border ${leakix.found ? 'border-warn' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">LeakIX</span>
            <span className={`text-sm font-bold ${leakix.found ? 'text-warn' : 'text-ok'}`}>
              {leakix.found ? `${leakix.services_count} servicios · ${leakix.leaks_count} leaks` : 'Sin exposición detectada'}
            </span>
          </div>
          {leakix.services?.slice(0, 5).map((s, i) => (
            <div key={i} className="text-xs text-slate-400 font-mono">
              :{s.port} {s.protocol} {s.software ? `— ${s.software}` : ''}
            </div>
          ))}
          {leakix.error && <div className="text-xs text-slate-500">{leakix.error}</div>}
        </div>

        <div className={`card border ${crtsh.found ? 'border-accent' : 'border-bg-600'}`}>
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">crt.sh</span>
            <span className={`text-sm font-bold ${crtsh.found ? 'text-accent' : 'text-slate-400'}`}>
              {crtsh.found ? `${crtsh.count} certificado(s)/nombre(s)` : 'Sin certificados relacionados'}
            </span>
          </div>
          {crtsh.certificates?.slice(0, 8).map((c, i) => (
            <div key={i} className="text-xs text-slate-400 font-mono break-all">{c.name}</div>
          ))}
          {crtsh.error && <div className="text-xs text-slate-500">{crtsh.error}</div>}
        </div>

        <div className="card border border-bg-600">
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs font-mono text-slate-500">Ahmia</span>
            <span className="text-sm font-bold text-slate-400">Pivot manual onion</span>
          </div>
          {ahmia.search_url && (
            <a className="text-xs font-mono text-accent break-all hover:underline" href={ahmia.search_url} target="_blank" rel="noreferrer">
              {ahmia.search_url}
            </a>
          )}
          {ahmia.note && <div className="text-xs text-slate-500 mt-2">{ahmia.note}</div>}
        </div>
      </div>
    )
  }

  return null
}

export default function Breach() {
  const [projs, setProjs]         = useState([])
  const [history, setHistory]     = useState([])
  const [loading, setLoading]     = useState(false)
  const [histLoading, setHistLoading] = useState(true)
  const [toast, setToast]         = useState(null)
  const [toDelete, setToDelete]   = useState(null)
  const [showPw, setShowPw]       = useState(false)

  const [form, setForm] = useState({ project_id: '', query_type: 'email', query_value: '' })
  const [result, setResult] = useState(null)

  const showToast = (msg, type='ok') => { setToast({ msg, type }); setTimeout(() => setToast(null), 3500) }

  const loadHistory = async () => {
    setHistLoading(true)
    try { setHistory(await api.history()) } catch(e) { console.error(e) }
    finally { setHistLoading(false) }
  }

  useEffect(() => {
    projectsApi.list().then(setProjs)
    loadHistory()
  }, [])

  const handleQuery = async () => {
    if (!form.query_value || !form.project_id) { showToast('Completá todos los campos', 'warn'); return }
    setLoading(true); setResult(null)
    try {
      const res = await api.query({ ...form })
      setResult(res)
      if (res.is_pwned) showToast('⚠️ Brecha detectada', 'error')
      else showToast('✓ Sin brechas conocidas')
      loadHistory()
    } catch(e) { showToast(e.message, 'error') }
    finally { setLoading(false) }
  }

  const handleDelete = async () => {
    try { await api.delete(toDelete.id); showToast('Eliminado'); setToDelete(null); loadHistory() }
    catch(e) { showToast(e.message, 'error') }
  }

  const selectedType = TYPES.find(t => t.value === form.query_type)
  const isPassword   = form.query_type === 'password'

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <PageHeader title="Inteligencia de Brechas" subtitle="Consulta gratuita de credenciales y dominios expuestos" />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Query panel */}
        <div className="card-glow space-y-4">
          <h3 className="section-title"><Search size={15} className="text-accent" /> Nueva consulta</h3>

          <div>
            <label className="label">Proyecto</label>
            <select className="select" value={form.project_id} onChange={e => setForm(f => ({ ...f, project_id: e.target.value }))}>
              <option value="">— Seleccioná proyecto —</option>
              {projs.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </div>

          <div>
            <label className="label">Tipo de consulta</label>
            <div className="grid grid-cols-2 gap-2">
              {TYPES.map(t => (
                <button key={t.value} onClick={() => { setForm(f => ({ ...f, query_type: t.value, query_value: '' })); setResult(null) }}
                  className={`text-left p-3 rounded-lg border text-xs transition-all ${form.query_type === t.value ? 'border-accent bg-accent-glow text-accent' : 'border-bg-600 text-slate-400 hover:border-accent/40'}`}>
                  <div className="font-medium">{t.label}</div>
                </button>
              ))}
            </div>
            {selectedType && <p className="text-xs text-slate-500 mt-2">{selectedType.desc}</p>}
          </div>

          <div>
            <label className="label">{selectedType?.label?.split(' ').slice(1).join(' ')}</label>
            <div className="relative">
              <input
                className="input pr-10"
                type={isPassword && !showPw ? 'password' : 'text'}
                value={form.query_value}
                onChange={e => setForm(f => ({ ...f, query_value: e.target.value }))}
                placeholder={selectedType?.placeholder}
                onKeyDown={e => e.key === 'Enter' && handleQuery()}
              />
              {isPassword && (
                <button type="button" onClick={() => setShowPw(v => !v)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
                  {showPw ? <EyeOff size={14}/> : <Eye size={14}/>}
                </button>
              )}
            </div>
          </div>

          {isPassword && (
            <div className="bg-ok-glow border border-ok rounded-lg p-3 text-xs text-ok">
              🔒 La contraseña nunca sale del servidor. Se usa SHA-1 k-anonymity (solo los primeros 5 chars).
            </div>
          )}

          <button className="btn-primary w-full flex items-center justify-center gap-2" onClick={handleQuery} disabled={loading}>
            {loading ? <><Spinner size={14} /> Consultando...</> : <><Search size={14} /> Consultar</>}
          </button>

          {/* Result inline */}
          {result && <ResultCard result={result.results} queryType={result.query_type} />}
        </div>

        {/* History */}
        <div className="card-glow space-y-3">
          <h3 className="section-title"><Clock size={15} className="text-accent" /> Historial</h3>
          {histLoading ? (
            <div className="flex justify-center py-8"><Spinner /></div>
          ) : history.length === 0 ? (
            <Empty message="Sin consultas previas" icon={Search} />
          ) : (
            <div className="space-y-2 max-h-[500px] overflow-y-auto pr-1">
              {history.map(h => (
                <div key={h.id} className="flex items-center gap-3 bg-bg-900 rounded-lg px-3 py-2.5 border border-bg-700 group">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <span className={`badge ${h.is_pwned ? 'badge-critical' : 'badge-low'}`}>
                        {h.is_pwned ? '⚠ pwned' : '✓ clean'}
                      </span>
                      <span className="text-xs font-mono text-slate-500">{h.query_type}</span>
                    </div>
                    <div className="text-xs text-slate-300 font-mono mt-1 truncate">{h.query_value}</div>
                    <div className="text-xs text-slate-600 mt-0.5">{new Date(h.queried_at).toLocaleString('es-AR')}</div>
                  </div>
                  {h.breach_count > 0 && (
                    <div className="text-sm font-bold text-danger font-mono flex-shrink-0">{h.breach_count}</div>
                  )}
                  <button className="opacity-0 group-hover:opacity-100 transition-opacity text-slate-500 hover:text-danger"
                    onClick={() => setToDelete(h)}><Trash2 size={13} /></button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {toDelete && (
        <Confirm message="¿Eliminar esta consulta del historial?" onConfirm={handleDelete} onCancel={() => setToDelete(null)} />
      )}
      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  )
}

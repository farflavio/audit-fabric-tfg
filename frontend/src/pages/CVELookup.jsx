import { useState } from 'react'
import { PageHeader, Spinner, Toast } from '../components/ui'
import { Search, Calculator, ExternalLink, Shield } from 'lucide-react'

function getToken() { return localStorage.getItem('sp_token') }
async function api(path, method='GET', body=null) {
  const r = await fetch(`/api${path}`, {
    method, headers: {'Content-Type':'application/json', Authorization:`Bearer ${getToken()}`},
    body: body ? JSON.stringify(body) : undefined
  })
  if (!r.ok) { const e = await r.json().catch(()=>({})); throw new Error(e.detail||`Error ${r.status}`) }
  return r.json()
}

const SEV_COLOR = { critical:'text-danger bg-danger-glow border-danger', high:'text-warn bg-warn-glow border-warn', medium:'text-purple bg-purple-glow border-purple', low:'text-ok bg-ok-glow border-ok', none:'text-slate-400 bg-bg-800 border-bg-600', unknown:'text-slate-400 bg-bg-800 border-bg-600' }

const CVSS_VECTORS = {
  AV: { label:'Attack Vector',        opts:[['N','Network'],['A','Adjacent'],['L','Local'],['P','Physical']] },
  AC: { label:'Attack Complexity',    opts:[['L','Low'],['H','High']] },
  PR: { label:'Privileges Required',  opts:[['N','None'],['L','Low'],['H','High']] },
  UI: { label:'User Interaction',     opts:[['N','None'],['R','Required']] },
  S:  { label:'Scope',                opts:[['U','Unchanged'],['C','Changed']] },
  C:  { label:'Confidentiality',      opts:[['N','None'],['L','Low'],['H','High']] },
  I:  { label:'Integrity',            opts:[['N','None'],['L','Low'],['H','High']] },
  A:  { label:'Availability',         opts:[['N','None'],['L','Low'],['H','High']] },
}

export default function CVELookup() {
  const [cveId, setCveId]         = useState('')
  const [keyword, setKeyword]     = useState('')
  const [cveResult, setCveResult] = useState(null)
  const [searchResults, setSearch] = useState(null)
  const [loading, setLoading]     = useState(false)
  const [toast, setToast]         = useState(null)

  // CVSS calculator
  const [cvssVec, setCvssVec] = useState({ AV:'N', AC:'L', PR:'N', UI:'N', S:'U', C:'N', I:'N', A:'N' })
  const [cvssResult, setCvssResult] = useState(null)
  const [calcLoading, setCalcLoading] = useState(false)

  const showToast = (msg, type='ok') => { setToast({msg,type}); setTimeout(()=>setToast(null),3000) }

  const lookupCve = async () => {
    if (!cveId) return
    setLoading(true); setCveResult(null)
    try { setCveResult(await api(`/cve/lookup/${encodeURIComponent(cveId)}`)) }
    catch(e) { showToast(e.message, 'error') }
    finally { setLoading(false) }
  }

  const searchCves = async () => {
    if (!keyword) return
    setLoading(true); setSearch(null)
    try { setSearch(await api(`/cve/search?keyword=${encodeURIComponent(keyword)}`)) }
    catch(e) { showToast(e.message, 'error') }
    finally { setLoading(false) }
  }

  const calcCvss = async () => {
    setCalcLoading(true)
    try { setCvssResult(await api('/cve/cvss-calculate', 'POST', cvssVec)) }
    catch(e) { showToast(e.message, 'error') }
    finally { setCalcLoading(false) }
  }

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <PageHeader title="CVE Lookup + CVSS Calculator" subtitle="Búsqueda en NVD y calculadora de score" />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">

        {/* CVE Lookup */}
        <div className="space-y-4">
          <div className="card-glow space-y-3">
            <h3 className="section-title"><Search size={15} className="text-accent"/> CVE Lookup (NVD)</h3>
            <div className="flex gap-2">
              <input className="input flex-1 font-mono" value={cveId} onChange={e => setCveId(e.target.value)}
                placeholder="CVE-2024-12345" onKeyDown={e => e.key === 'Enter' && lookupCve()} />
              <button className="btn-primary px-4" onClick={lookupCve} disabled={loading}>
                {loading ? <Spinner size={14}/> : <Search size={14}/>}
              </button>
            </div>

            {cveResult && (
              <div className="space-y-3">
                <div className="flex items-center gap-3">
                  <span className="font-mono text-accent font-bold">{cveResult.cve_id}</span>
                  <span className={`badge border ${SEV_COLOR[cveResult.severity] || 'badge-info'}`}>
                    {cveResult.severity?.toUpperCase()}
                  </span>
                  {cveResult.cvss_v3 && (
                    <span className="font-mono text-lg font-bold text-slate-100">{cveResult.cvss_v3}</span>
                  )}
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{cveResult.description}</p>
                <div className="text-xs text-slate-500">Publicado: {cveResult.published_date}</div>
                {cveResult.references?.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-xs font-medium text-slate-400">Referencias:</div>
                    {cveResult.references.slice(0,5).map((ref, i) => (
                      <a key={i} href={ref} target="_blank" rel="noopener noreferrer"
                        className="flex items-center gap-1 text-xs text-accent hover:underline truncate">
                        <ExternalLink size={10}/> {ref}
                      </a>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Search */}
          <div className="card-glow space-y-3">
            <h3 className="section-title"><Search size={15} className="text-purple"/> Buscar CVEs</h3>
            <div className="flex gap-2">
              <input className="input flex-1" value={keyword} onChange={e => setKeyword(e.target.value)}
                placeholder="apache log4j | openssh | wordpress..." onKeyDown={e => e.key === 'Enter' && searchCves()} />
              <button className="btn-primary px-4" onClick={searchCves} disabled={loading}>
                {loading ? <Spinner size={14}/> : <Search size={14}/>}
              </button>
            </div>
            {searchResults && (
              <div>
                <div className="text-xs text-slate-500 mb-2">{searchResults.total} resultados para "{searchResults.keyword}"</div>
                <div className="space-y-2 max-h-72 overflow-y-auto">
                  {searchResults.results?.map(cve => (
                    <div key={cve.cve_id} className="bg-bg-900 rounded-lg p-3 border border-bg-700 hover:border-accent/30 transition-colors cursor-pointer"
                      onClick={() => { setCveId(cve.cve_id); setCveResult(cve) }}>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-mono text-xs text-accent">{cve.cve_id}</span>
                        <span className={`badge border text-xs ${SEV_COLOR[cve.severity] || 'badge-info'}`}>{cve.severity}</span>
                        {cve.cvss_v3 && <span className="font-mono text-xs text-slate-300">{cve.cvss_v3}</span>}
                        <span className="text-xs text-slate-600 ml-auto">{cve.published}</span>
                      </div>
                      <p className="text-xs text-slate-400 truncate">{cve.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* CVSS Calculator */}
        <div className="card-glow space-y-4">
          <h3 className="section-title"><Calculator size={15} className="text-accent"/> CVSS v3.1 Calculator</h3>

          <div className="grid grid-cols-1 gap-3">
            {Object.entries(CVSS_VECTORS).map(([key, { label, opts }]) => (
              <div key={key} className="flex items-center gap-3">
                <span className="text-xs text-slate-500 w-40 flex-shrink-0">{label}</span>
                <div className="flex gap-2 flex-wrap">
                  {opts.map(([val, lbl]) => (
                    <button key={val} onClick={() => setCvssVec(v => ({...v, [key]: val}))}
                      className={`px-3 py-1 rounded-lg text-xs font-mono transition-all ${
                        cvssVec[key] === val
                          ? 'bg-accent text-bg-950 font-bold'
                          : 'bg-bg-900 border border-bg-700 text-slate-400 hover:border-accent/50'
                      }`}>
                      {val} <span className="opacity-60">{lbl}</span>
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>

          <button className="btn-primary w-full flex items-center justify-center gap-2"
            onClick={calcCvss} disabled={calcLoading}>
            {calcLoading ? <Spinner size={14}/> : <Calculator size={14}/>} Calcular CVSS
          </button>

          {cvssResult && (
            <div className={`rounded-xl p-4 border ${SEV_COLOR[cvssResult.severity] || 'border-bg-600'}`}>
              <div className="flex items-center gap-4 mb-3">
                <div className="text-5xl font-bold font-mono">{cvssResult.base_score}</div>
                <div>
                  <div className="text-lg font-bold uppercase">{cvssResult.severity}</div>
                  <div className="text-xs opacity-70">CVSS v3.1 Base Score</div>
                </div>
              </div>
              <div className="font-mono text-xs bg-black/30 rounded-lg px-3 py-2 break-all">
                {cvssResult.vector_string}
              </div>
              <div className="grid grid-cols-2 gap-2 mt-3 text-xs">
                <div className="bg-black/20 rounded p-2">
                  <div className="opacity-60">Impact Score</div>
                  <div className="font-mono font-bold">{cvssResult.components?.impact_score}</div>
                </div>
                <div className="bg-black/20 rounded p-2">
                  <div className="opacity-60">Exploitability</div>
                  <div className="font-mono font-bold">{cvssResult.components?.exploitability_score}</div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)}/>}
    </div>
  )
}

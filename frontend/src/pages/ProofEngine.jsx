import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { FlaskConical, Plus, ShieldCheck, FileCheck2, ListChecks, Hash, X, Eye, AlertTriangle, Bot } from 'lucide-react'
import { proof as proofApi, projects as projectsApi, vulns as vulnsApi, ai as aiApi } from '../services/api'
import { PageHeader, Spinner, Toast, Modal, Empty } from '../components/ui'

const LEVELS = {
  v0: ['Candidato', 'Señal pendiente de confirmación'],
  v1: ['Presencia', 'Condición observada directamente'],
  v2: ['Reproducida', 'Prueba segura y repetible'],
  v3: ['Explotable', 'Capacidad concreta demostrada'],
  v4: ['Impacto', 'Impacto de negocio demostrado'],
}
const EMPTY_FORM = { project_id:'', vulnerability_id:'', title:'', claim:'', target:'', validation_level:'v0', confidence:'low', status:'candidate', source:'manual', expected_result:'', observed_result:'', limitations:'', reproduction:'' }

function LevelBadge({ level }) {
  const colors = { v0:'bg-slate-500/10 text-slate-400 border-slate-500/30', v1:'bg-cyan-500/10 text-cyan-300 border-cyan-500/30', v2:'bg-blue-500/10 text-blue-300 border-blue-500/30', v3:'bg-purple-500/10 text-purple-300 border-purple-500/30', v4:'bg-red-500/10 text-red-300 border-red-500/30' }
  return <span className={`px-2 py-1 rounded-lg border text-xs font-mono font-bold uppercase ${colors[level]}`}>{level} · {LEVELS[level]?.[0]}</span>
}


// Identificar software a partir de evidencia, sin consultar la IP del objetivo.
function candidateTechnologyQuery(record = {}) {
  const evidenceFields = [record.claim, record.observed_result, record.title].filter(Boolean)
  const observed = evidenceFields.join('\n')
  const product = evidenceFields.map(part =>
    part.match(/(?:producto|product|server|software)\s*[:=]\s*([^;\n]+)/i)?.[1]?.trim()
  ).find(Boolean) || ''
  let query = product.replace(/\b(?:no identificado|unknown|none|null)\b/gi, '').trim()
  if (!query) {
    const match = observed.match(/\b(Microsoft IIS(?: httpd)?|Apache httpd|Apache Tomcat|nginx|OpenSSH|OpenSSL|Microsoft SQL Server|PostgreSQL|MySQL|MariaDB|Redis|Samba|BIND|Exim|Postfix|Exchange Server|WordPress|Drupal|Jenkins|FortiOS|Cisco IOS|ProFTPD|vsftpd|Jetty|PHP)\b(?:\s+v?(\d+(?:\.\d+){1,3}))?/i)
    if (match) query = [match[1], match[2]].filter(Boolean).join(' ')
  }
  const version = observed.match(/(?:versi[oó]n|version)\s*[:=]\s*(\d+(?:\.[0-9a-z]+){0,4})/i)?.[1]
  if (query && version && !query.includes(version)) query += ' ' + version
  query = query.replace(/^Microsoft IIS(?: httpd)?\b/i, 'Microsoft Internet Information Services')
               .replace(/^Apache httpd\b/i, 'Apache HTTP Server')
  query = query.replace(/[<>\x00-\x1f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 90)
  if (/https?:\/\/|(?:\d{1,3}\.){3}\d{1,3}|[/\\@]/.test(query)) return ''
  return query
}



const OWASP_REFERENCES = {
  A01: ['Broken_Access_Control', 'Control de acceso insuficiente'],
  A02: ['Cryptographic_Failures', 'Fallos criptográficos'],
  A03: ['Injection', 'Inyección de datos o comandos'],
  A04: ['Insecure_Design', 'Diseño inseguro'],
  A05: ['Security_Misconfiguration', 'Configuración de seguridad incorrecta'],
  A06: ['Vulnerable_and_Outdated_Components', 'Componentes vulnerables o desactualizados'],
  A07: ['Identification_and_Authentication_Failures', 'Problemas de identificación y autenticación'],
  A08: ['Software_and_Data_Integrity_Failures', 'Fallos de integridad'],
  A09: ['Security_Logging_and_Monitoring_Failures', 'Registro y monitoreo insuficientes'],
  A10: ['Server-Side_Request_Forgery_(SSRF)', 'Solicitudes falsificadas desde el servidor'],
}
function officialReference(raw) {
  const id = String(raw || '').trim().toUpperCase()
  const cve = id.match(/^CVE-\d{4}-\d{4,}$/)
  if (cve) return { id, url: 'https://nvd.nist.gov/vuln/detail/' + id,
    source: 'NIST · National Vulnerability Database', description: 'Identificador publicado. Verificar condiciones de afectación, versión y parches.' }
  const cwe = id.match(/^CWE-(\d{1,5})$/)
  if (cwe) return { id, url: 'https://cwe.mitre.org/data/definitions/' + cwe[1] + '.html',
    source: 'MITRE · Common Weakness Enumeration', description: 'Categoría de debilidad de software; no demuestra una vulnerabilidad del equipo.' }
  const owasp = id.match(/^(?:OWASP\s+)?(A\d\d)(?::2021)?$/)
  if (owasp && OWASP_REFERENCES[owasp[1]]) return {
    id: 'OWASP ' + owasp[1] + ':2021',
    url: 'https://top10.owasp.org/' + owasp[1] + '_2021-' + OWASP_REFERENCES[owasp[1]][0] + '/',
    source: 'OWASP Top 10 · edición 2021',
    description: OWASP_REFERENCES[owasp[1]][1] + '. Categoría de riesgo, no prueba técnica.'
  }
  const mitre = id.match(/^(T\d{4})(?:\.(\d{3}))?$/)
  if (mitre) return {id,
    url:'https://attack.mitre.org/techniques/' + mitre[1] + '/' + (mitre[2] ? mitre[2] + '/' : ''),
    source: 'MITRE · ATT&CK', description: 'Técnica documentada para contextualizar el escenario; no certifica explotación.'}
  return null
}
function referencesFromPlaybook(playbook) {
  const raw = [...(Array.isArray(playbook?.references) ? playbook.references : []), playbook?.mitre_technique || ''].join(' ')
  const ids = raw.match(/CVE-\d{4}-\d{4,}|CWE-\d{1,5}|(?:OWASP\s+)?A\d\d(?::2021)?|T\d{4}(?:\.\d{3})?/gi) || []
  return [...new Set(ids.map(x=>x.toUpperCase()))].map(officialReference).filter(Boolean)
}
function OfficialReferences({playbook}) {
  const references = referencesFromPlaybook(playbook)
  return <div className="border-t border-bg-700 pt-3 space-y-2">
    <h4 className="font-semibold text-slate-100">Referencias documentales oficiales</h4>
    {references.length === 0 ?
      <p className="text-slate-400">No se dispone de identificadores verificables; no se atribuyen CVE automáticamente.</p>
      : references.map(ref=><div key={ref.id} className="rounded-lg border border-bg-700 p-3 bg-bg-900/60">
        <a href={ref.url} target="_blank" rel="noopener noreferrer"
          className="font-semibold text-accent underline underline-offset-2">{ref.id} · Abrir fuente oficial</a>
        <p className="mt-1 text-slate-300">{ref.description}</p>
        <p className="mt-1 text-slate-500">{ref.source}</p>
      </div>)}
    <p className="text-warn">La referencia orienta el análisis; la afectación del activo requiere evidencia y revisión técnica.</p>
  </div>
}

function ProfessionalAnalysis({ value }) {
  const source = String(value || '').replace(/\r\n/g, '\n').trim()
  if (!source) return <p className="text-slate-400">No se generó un análisis narrativo.</p>
  const lines = source.split('\n')
  const inline = (text) => String(text).split(/(\*\*[^*]+\*\*|CVE-\d{4}-\d{4,}|CWE-\d{1,5}|OWASP\s+A\d{2}(?::2021)?|\bT\d{4}(?:\.\d{3})?\b)/gi).map((part, index) => {
    if (part.startsWith('**') && part.endsWith('**'))
      return <strong key={index} className="font-semibold text-slate-100">{part.slice(2, -2)}</strong>
    const reference = officialReference(part)
    if (reference) return <a key={index} href={reference.url} title={reference.description}
      target="_blank" rel="noopener noreferrer" className="text-accent underline underline-offset-2">{part}</a>
    return part
  })
  return <div className="space-y-2 text-xs leading-relaxed text-slate-300">
    {lines.map((line, index) => {
      const value = line.trim()
      if (!value) return null
      const header = value.match(/^#{1,4}\s+(.+)$/)
      if (header) return <h4 key={index} className="font-semibold text-sm text-slate-100 border-b border-bg-700 pb-1 mt-3">{inline(header[1])}</h4>
      const numbered = value.match(/^(\d+)[.)]\s+(.+)$/)
      if (numbered) return <div key={index} className="flex gap-2 pl-1"><span className="text-accent font-mono">{numbered[1]}.</span><p>{inline(numbered[2])}</p></div>
      const bullet = value.match(/^[-*]\s+(.+)$/)
      if (bullet) return <div key={index} className="flex gap-2 pl-2"><span className="text-accent">•</span><p>{inline(bullet[1])}</p></div>
      return <p key={index}>{inline(value)}</p>
    })}
  </div>
}

function Detail({ item, onClose, onChanged, toast }) {
  const [data, setData] = useState(null)
  const [recipes, setRecipes] = useState([]), [selectedRecipe, setSelectedRecipe] = useState(''), [running, setRunning] = useState(false)
  const [aiBusy, setAiBusy] = useState(false), [aiSuggestion, setAiSuggestion] = useState(null)
  const [cveBusy, setCveBusy] = useState(false), [cveSearch, setCveSearch] = useState(null)
  const [cveQuery, setCveQuery] = useState('')
  const [phpVersion, setPhpVersion] = useState(''), [phpEvidenceSource, setPhpEvidenceSource] = useState('banner')
  const [phpExposure, setPhpExposure] = useState(null), [phpBusy, setPhpBusy] = useState(false)
  const [step, setStep] = useState({ title:'', instruction:'', expected_result:'', observed_result:'', result:'pending', command_preview:'' })
  const [artifact, setArtifact] = useState({ name:'', artifact_type:'text', description:'', content:'', is_sanitized:false })
  const load = () => proofApi.get(item.id).then(setData).catch(e=>toast(e.message,'error'))
  useEffect(()=>{ load(); proofApi.recipes().then(setRecipes).catch(e=>toast(e.message,'error')) }, [item.id])

  const update = async patch => { try { await proofApi.update(item.id, patch); await load(); onChanged() } catch(e) { toast(e.message,'error') } }
  const addStep = async () => {
    if (!step.title || !step.instruction) return toast('Completá título e instrucción','warn')
    try { await proofApi.addStep(item.id, step); setStep({ title:'', instruction:'', expected_result:'', observed_result:'', result:'pending', command_preview:'' }); load(); onChanged() } catch(e) { toast(e.message,'error') }
  }
  const addArtifact = async () => {
    if (!artifact.name || !artifact.content) return toast('Indicá nombre y contenido','warn')
    if (!artifact.is_sanitized) return toast('Confirmá que revisaste secretos y datos personales','warn')
    try { await proofApi.addArtifact(item.id, artifact); setArtifact({ name:'', artifact_type:'text', description:'', content:'', is_sanitized:false }); load(); onChanged(); toast('Evidencia registrada con SHA-256') } catch(e) { toast(e.message,'error') }
  }
  const assistWithAI = async () => {
    setAiBusy(true)
    try {
      const vuln = data.vulnerability_id ? await vulnsApi.get(data.vulnerability_id) : {}
      const payload = {
        ...vuln,
        title: vuln?.title || data.title,
        description: vuln?.description || data.claim,
        proof: vuln?.proof || data.observed_result,
        severity: vuln?.severity || 'info',
        target: data.target,
        validation_level: data.validation_level,
        source: data.source,
      }
      const response = await aiApi.analyzeVuln({ vuln_data: payload })
      const playbook = response.playbook || {}
      const validation = playbook.validation || {}
      const evidence = playbook.evidence?.items || []
      setAiSuggestion(response)
      setStep(prev => ({
        ...prev,
        title: prev.title || 'Validación asistida por IA',
        instruction: prev.instruction || [validation.primary, validation.secondary].filter(Boolean).join('\n'),
        expected_result: prev.expected_result || data.expected_result || validation.primary || '',
        observed_result: prev.observed_result || data.observed_result || '',
        result: prev.result || 'pending',
      }))
      setArtifact(prev => ({
        ...prev,
        name: prev.name || `evidencia-${data.source || 'proof'}-${data.validation_level}.txt`,
        artifact_type: prev.artifact_type || 'text',
        description: prev.description || 'Borrador de evidencia preparado por el asistente de IA; requiere revisión humana.',
        content: prev.content || [
          `Hallazgo: ${data.title}`,
          `Target: ${data.target}`,
          `Nivel actual: ${data.validation_level.toUpperCase()}`,
          data.observed_result ? `Resultado observado: ${data.observed_result}` : '',
          evidence.length ? `Evidencia recomendada:\n- ${evidence.join('\n- ')}` : '',
          validation.manual_fallback ? `Validación manual alternativa: ${validation.manual_fallback}` : '',
        ].filter(Boolean).join('\n\n'),
        is_sanitized: false,
      }))
      toast('La IA preparó un borrador. Revisalo antes de guardar o validar.')
    } catch(e) {
      toast(e.message || 'No fue posible generar la asistencia de IA','error')
    } finally {
      setAiBusy(false)
    }
  }

  const lookUpCves = async () => {
    // Buscar solo el producto/version identificados; nunca transmitir el target
    // de la auditoría al servicio externo de inteligencia.
    const query = (cveQuery.trim() || candidateTechnologyQuery(data)).slice(0, 90)
    if (!query || /https?:\/\/|(?:\d{1,3}\.){3}\d{1,3}|[/\\@]/.test(query)) {
      setCveSearch({ error: 'Indicá solamente el nombre del producto y su versión, si está disponible. No incluyas direcciones IP, URLs ni datos internos.' })
      return
    }
    setCveBusy(true)
    setCveSearch(null)
    try {
      const token = localStorage.getItem('sp_token')
      const res = await fetch(`/api/cve/search?keyword=${encodeURIComponent(query)}`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      const body = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(typeof body.detail === 'string' ? body.detail : `Consulta NVD HTTP ${res.status}`)
      setCveSearch({ query, ...body })
    } catch (error) {
      setCveSearch({ error: error.message || 'La consulta NVD no está disponible' })
    } finally {
      setCveBusy(false)
    }
  }

  const assessPhpExposure = async () => {
    setPhpBusy(true)
    setPhpExposure(null)
    try {
      const token = localStorage.getItem('sp_token')
      const res = await fetch('/api/cve/assess-exposure', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          product: 'PHP',
          version: phpVersion.trim() || null,
          source_type: phpEvidenceSource,
        }),
      })
      const body = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(typeof body.detail === 'string' ? body.detail : `Evaluación HTTP ${res.status}`)
      setPhpExposure(body)
    } catch (error) {
      setPhpExposure({ error: error.message || 'No fue posible evaluar la evidencia de PHP.' })
    } finally {
      setPhpBusy(false)
    }
  }

  const execute = async () => {
    if (!selectedRecipe) return toast('Seleccioná una receta segura','warn')
    setRunning(true)
    try { const result=await proofApi.execute(item.id,selectedRecipe); toast(`${result.message} · nivel ${result.validation_level.toUpperCase()}`); await load(); onChanged() }
    catch(e) { toast(e.message,'error') }
    finally { setRunning(false) }
  }
  if (!data) return <Modal title="Cargando validación" onClose={onClose} wide><Spinner /></Modal>

  return <Modal title={data.title} onClose={onClose} wide>
    <div className="space-y-5">
      <div className="flex flex-wrap gap-2"><LevelBadge level={data.validation_level}/><span className="badge-info">{data.status}</span><span className="badge-accepted">confianza: {data.confidence}</span></div>
      <div className="grid md:grid-cols-2 gap-3 text-xs">
        <div className="evidence-box"><div className="label">Afirmación</div><p className="text-slate-200 whitespace-pre-wrap">{data.claim}</p></div>
        <div className="evidence-box"><div className="label">Target</div><p className="font-mono text-accent break-all">{data.target}</p></div>
        <div className="evidence-box"><div className="label">Resultado esperado</div><p className="text-slate-300 whitespace-pre-wrap">{data.expected_result || 'Sin documentar'}</p></div>
        <div className="evidence-box"><div className="label">Resultado observado</div><p className="text-slate-300 whitespace-pre-wrap">{data.observed_result || 'Sin documentar'}</p></div>
      </div>

      <div className="card space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="section-title"><Bot size={15}/> Asistente de evidencia con IA</h3>
            <p className="mt-1 text-xs text-slate-500">Prepara un borrador usando el hallazgo y la evidencia disponible. No valida ni eleva el nivel automáticamente.</p>
          </div>
          <button className="btn-primary" disabled={aiBusy} onClick={assistWithAI}>{aiBusy?<Spinner size={13}/>:<Bot size={13}/>} Completar con IA</button>
        </div>
        {aiSuggestion&&<div className="rounded-lg border border-bg-700 bg-bg-950/70 p-3 space-y-3 text-xs">
          <div className="font-medium text-slate-200">Análisis generado (borrador, no validación)</div>
          <div className="text-[11px] text-slate-500">Proveedor: {aiSuggestion.provider || 'local'} · Revisá procedimiento y evidencia antes de guardar.</div>
          <div className="max-h-80 overflow-y-auto"><ProfessionalAnalysis value={aiSuggestion.analysis || 'El proveedor no devolvió análisis narrativo. Revisá las recomendaciones estructuradas.'} /></div>
          <div className="border-t border-bg-700 pt-2">
            <strong className="text-slate-200">Verificación sugerida</strong>
            <p className="mt-1 text-slate-300 whitespace-pre-wrap">{[aiSuggestion.playbook?.validation?.primary, aiSuggestion.playbook?.validation?.secondary].filter(Boolean).join('\n') || 'No disponible'}</p>
          </div>
          <div><strong className="text-slate-200">Evidencias por recolectar</strong>
            <ul className="list-disc pl-5 mt-1 space-y-1">{(aiSuggestion.playbook?.evidence?.items || []).map((entry, i)=><li key={i}>{entry}</li>)}</ul>
          </div>
          <OfficialReferences playbook={aiSuggestion.playbook} />
          <div className="text-warn">La IA puede equivocarse. Ninguna sugerencia incrementa V1 a V2 automáticamente.</div>
        </div>}
      </div>

      <div className="card space-y-3">
        <h3 className="section-title"><ShieldCheck size={15}/> Correlación de CVE y evidencias</h3>
        <p className="text-xs text-slate-400">Para cualquier servicio, tecnología o componente detectado. Los resultados de NVD son candidatos, no vulnerabilidades confirmadas. Nunca se envía la IP del objetivo.</p>
        <label className="label">Producto y versión para consultar</label>
        <input className="input" value={cveQuery} onChange={e=>setCveQuery(e.target.value)}
          placeholder={candidateTechnologyQuery(data) || 'Ej.: OpenSSH 9.2, nginx 1.24, Microsoft IIS httpd 7.5'} />
        <p className="text-xs text-slate-500">Identificado en la evidencia: {candidateTechnologyQuery(data) || 'sin fingerprint confiable; ingresá el producto para investigar'}</p>
        <button className="btn-ghost" onClick={lookUpCves} disabled={cveBusy}>{cveBusy?<Spinner size={13}/>:<Eye size={13}/>} Buscar CVE candidatas en NVD</button>
        {cveSearch?.error && <p className="text-xs text-warn">{cveSearch.error}</p>}
        {cveSearch && !cveSearch.error && (
          <div className="space-y-2">
            <div className="text-xs text-slate-300">Producto consultado: <strong>{cveSearch.query}</strong>. Búsqueda aplicada en NVD: <strong>{cveSearch.query_used || cveSearch.query}</strong>. Resultados mostrados: {(cveSearch.results || []).length}.</div>
            {cveSearch.search_strategy === 'broadened_product' && <p className="text-xs text-warn">La búsqueda estricta no encontró resultados. Se amplió al producto sin versión: los CVE mostrados pueden corresponder a versiones diferentes; se requiere verificar CPE y condiciones afectadas.</p>}
            {(cveSearch.results || []).map(item=>(
              <div key={item.cve_id} className="border border-bg-700 rounded-lg p-3 text-xs space-y-1">
                <a className="text-accent underline" href={item.official_url || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cve_id)}`} target="_blank" rel="noopener noreferrer">{item.cve_id}</a>
                <span className="ml-2 text-slate-400">{item.severity || 'Sin severidad'} · CVSS {item.cvss_v3 ?? 'sin dato'}</span>
                <p className="text-slate-300">{item.description}</p>
                <div className="flex gap-2 flex-wrap mt-2">
                  <span className="rounded border border-bg-600 px-2 py-1">
                    CISA KEV: {item.cisa_kev?.known_exploited ? 'Explotación conocida' : 'No identificada en NVD'}
                  </span>
                  <span className="rounded border border-bg-600 px-2 py-1">
                    EPSS: {item.epss?.probability != null ? (item.epss.probability * 100).toFixed(2) + '%' : 'No disponible'}
                  </span>
                </div>
                {item.cisa_kev?.known_exploited && <p className="text-amber-300">CISA registra explotación conocida de esta CVE. Esto no verifica que el activo sea vulnerable.</p>}
                {item.affected_cpe_criteria?.length > 0 && <details className="border-t border-bg-700 pt-2">
                  <summary className="cursor-pointer text-accent">Condiciones de productos afectados publicadas por NVD ({item.affected_cpe_criteria.length} mostradas)</summary>
                  <div className="space-y-2 mt-2">{item.affected_cpe_criteria.map((rule, i) => (
                    <div key={i} className="bg-bg-900 rounded p-2">
                      <code className="break-all">{rule.criteria}</code>
                      <p className="text-slate-400 mt-1">{[
                        rule.version_start_including && 'Desde (inclusive): ' + rule.version_start_including,
                        rule.version_start_excluding && 'Desde (exclusive): ' + rule.version_start_excluding,
                        rule.version_end_including && 'Hasta (inclusive): ' + rule.version_end_including,
                        rule.version_end_excluding && 'Hasta (exclusive): ' + rule.version_end_excluding
                      ].filter(Boolean).join(' · ') || 'Sin límites de versión adicionales publicados en este criterio'}</p>
                    </div>
                  ))}</div>
                </details>}
                <p className="text-slate-500">NVD: {item.published || 'fecha no disponible'} · <a href="https://www.first.org/epss/" target="_blank" rel="noopener noreferrer" className="underline">FIRST EPSS</a> · <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer" className="underline">CISA KEV</a></p>
                <p className="text-slate-400">CVE candidata: comprobar producto, versión, parches y condiciones de afectación. No constituye confirmación del hallazgo.</p>
              </div>
            ))}
            {!cveSearch.results?.length && <p className="text-slate-400 text-xs">La búsqueda NVD no devolvió candidatos. Esto no implica ausencia de CVE; consultá boletines oficiales del fabricante y verificá CPE/versión.</p>}
            <p className="text-xs text-warn">La coincidencia textual con NVD no confirma que el servidor sea vulnerable. V2 requiere evidencia reproducible y revisión humana.</p>
          </div>
        )}
      </div>

      <div className="card space-y-3">
        <h3 className="section-title"><ShieldCheck size={15}/> Evaluación de exposición: PHP2Shell</h3>
        <p className="text-xs text-slate-400">CVE-2026-109618 y CVE-2026-109619. Se comparan datos del inventario con el aviso de seguridad de PHP. No se envían solicitudes de explotación ni se afirma que un host es vulnerable por su banner.</p>
        <div className="grid md:grid-cols-2 gap-2">
          <div><label className="label">Versión PHP observada</label>
            <input className="input" value={phpVersion} onChange={e=>setPhpVersion(e.target.value)}
              placeholder="Ej.: 8.4.26" />
          </div>
          <div><label className="label">Origen de la versión</label>
            <select className="select w-full" value={phpEvidenceSource} onChange={e=>setPhpEvidenceSource(e.target.value)}>
              <option value="banner">Banner HTTP (orientativo)</option>
              <option value="authenticated_inventory">Inventario autenticado</option>
              <option value="package_inventory">Gestor de paquetes</option>
              <option value="sbom">SBOM</option>
              <option value="manual_verified">Verificación documentada</option>
            </select>
          </div>
        </div>
        <button className="btn-ghost" disabled={phpBusy} onClick={assessPhpExposure}>
          {phpBusy?<Spinner size={13}/>:<ShieldCheck size={13}/>} Evaluar contra aviso oficial
        </button>
        {phpExposure?.error && <p className="text-xs text-warn">{phpExposure.error}</p>}
        {phpExposure && !phpExposure.error && <div className="border border-bg-700 rounded-lg bg-bg-950/70 p-3 space-y-2 text-xs">
          <p className="font-semibold text-slate-100">Resultado: {({
            potentially_affected_version: 'Versión potencialmente afectada — requiere comprobación',
            upstream_fixed_version_reported: 'Versión corregida según el fabricante — comprobar instalación',
            vendor_fix_reported_needs_verification: 'Corrección del proveedor declarada — verificar evidencia',
            unsupported_or_unmapped_branch: 'Rama no catalogada — verificar boletín específico',
            insufficient_evidence: 'No hay datos suficientes para determinar afectación',
            not_applicable_product: 'Producto diferente de PHP',
          })[phpExposure.state] || phpExposure.state}</p>
          {phpExposure.fixed_upstream_version && <p>Primera versión corregida de esa rama: {phpExposure.fixed_upstream_version}</p>}
          <p className="text-slate-400">La correlación de versiones no confirma explotación ni ausencia de vulnerabilidades.</p>
          <div className="font-semibold text-slate-200">Evidencia pendiente</div>
          <ul className="list-disc pl-5 space-y-1">{(phpExposure.next_evidence || []).map((x,i)=><li key={i}>{x}</li>)}</ul>
          <div className="font-semibold text-slate-200">Fuentes del fabricante y registros oficiales</div>
          {(phpExposure.vendor_references || []).map((ref,i)=><p key={i}>
            <a className="text-accent underline" target="_blank" rel="noopener noreferrer" href={ref.url}>{ref.label}</a>
          </p>)}
        </div>}
      </div>

      <div className="card space-y-3">
        <h3 className="section-title"><FlaskConical size={15}/> Receta segura automática</h3>
        <div className="flex gap-2"><select className="select flex-1" value={selectedRecipe} onChange={e=>setSelectedRecipe(e.target.value)}><option value="">Seleccionar comprobación</option>{recipes.map(r=><option key={r.id} value={r.id}>{r.name} · hasta {r.level_on_success.toUpperCase()}</option>)}</select><button className="btn-primary" disabled={running} onClick={execute}>{running?<Spinner size={13}/>:<FlaskConical size={13}/>} Ejecutar</button></div>
        {selectedRecipe&&<p className="text-xs text-slate-500">{recipes.find(r=>r.id===selectedRecipe)?.description} La ejecución se bloqueará si el RoE, la ventana o el alcance no son válidos.</p>}
      </div>

      <div className="card space-y-3">
        <div className="flex items-center justify-between"><h3 className="section-title"><ShieldCheck size={15}/> Revisión humana</h3><select className="select w-44 text-xs" value={data.status} onChange={e=>update({status:e.target.value})}>{['candidate','in_progress','review','validated','rejected'].map(x=><option key={x}>{x}</option>)}</select></div>
        <div className="grid grid-cols-2 gap-3">
          <div><label className="label">Nivel demostrado</label><select className="select" value={data.validation_level} onChange={e=>update({validation_level:e.target.value})}>{Object.keys(LEVELS).map(x=><option key={x} value={x}>{x.toUpperCase()} — {LEVELS[x][0]}</option>)}</select></div>
          <div><label className="label">Confianza</label><select className="select" value={data.confidence} onChange={e=>update({confidence:e.target.value})}>{['low','medium','high','confirmed'].map(x=><option key={x}>{x}</option>)}</select></div>
        </div>
        <p className="text-xs text-slate-500">Marcar como validated o rejected registra automáticamente quién revisó y cuándo.</p>
      </div>

      <div className="card space-y-3">
        <h3 className="section-title"><ListChecks size={15}/> Procedimiento reproducible ({data.steps.length})</h3>
        {data.steps.map(s=><div key={s.id} className="border border-bg-700 rounded-lg p-3 text-xs"><div className="flex gap-2"><span className="font-mono text-accent">{s.position}.</span><strong className="text-slate-200">{s.title}</strong><span className="ml-auto badge-info">{s.result}</span></div><p className="text-slate-400 mt-1 whitespace-pre-wrap">{s.instruction}</p>{s.command_preview&&<pre className="mt-2 p-2 bg-bg-950 rounded overflow-x-auto text-slate-300">{s.command_preview}</pre>}</div>)}
        <div className="grid md:grid-cols-2 gap-2"><input className="input" placeholder="Título del paso" value={step.title} onChange={e=>setStep({...step,title:e.target.value})}/><select className="select" value={step.result} onChange={e=>setStep({...step,result:e.target.value})}>{['pending','passed','failed','blocked','skipped'].map(x=><option key={x}>{x}</option>)}</select></div>
        <textarea className="input h-20" placeholder="Instrucción ejecutada" value={step.instruction} onChange={e=>setStep({...step,instruction:e.target.value})}/>
        <textarea className="input h-16 font-mono text-xs" placeholder="Comando sanitizado o pseudocomando (opcional)" value={step.command_preview} onChange={e=>setStep({...step,command_preview:e.target.value})}/>
        <button className="btn-ghost" onClick={addStep}><Plus size={13}/> Añadir paso</button>
      </div>

      <div className="card space-y-3">
        <h3 className="section-title"><FileCheck2 size={15}/> Evidencias verificables ({data.artifacts.length})</h3>
        {data.artifacts.map(a=><div key={a.id} className="border border-bg-700 rounded-lg p-3 text-xs"><div className="flex items-center gap-2"><span className="text-slate-200 font-medium">{a.name}</span><span className="badge-info">{a.artifact_type}</span><span className="ml-auto text-ok">sanitizada</span></div><div className="mt-2 flex gap-2 font-mono text-[10px] text-slate-500 break-all"><Hash size={11}/>{a.sha256}</div></div>)}
        <div className="grid grid-cols-2 gap-2"><input className="input" placeholder="Nombre de evidencia" value={artifact.name} onChange={e=>setArtifact({...artifact,name:e.target.value})}/><select className="select" value={artifact.artifact_type} onChange={e=>setArtifact({...artifact,artifact_type:e.target.value})}>{['text','request','response','log','command','screenshot_ref','other'].map(x=><option key={x}>{x}</option>)}</select></div>
        <textarea className="input h-28 font-mono text-xs" placeholder="Contenido ya sanitizado. No pegues tokens, passwords ni PII." value={artifact.content} onChange={e=>setArtifact({...artifact,content:e.target.value})}/>
        <label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={artifact.is_sanitized} onChange={e=>setArtifact({...artifact,is_sanitized:e.target.checked})}/> Revisé y eliminé secretos, credenciales y datos personales</label>
        <button className="btn-primary" onClick={addArtifact}><FileCheck2 size={13}/> Guardar evidencia y calcular SHA-256</button>
      </div>
    </div>
  </Modal>
}

export default function ProofEngine() {
  const [searchParams] = useSearchParams()
  const [projects, setProjects] = useState([]), [vulns, setVulns] = useState([]), [items, setItems] = useState([])
  const [summary, setSummary] = useState(null), [projectId, setProjectId] = useState(()=>searchParams.get('project_id')||localStorage.getItem('sp_active_project')||''), [loading, setLoading] = useState(true)
  const [form, setForm] = useState(EMPTY_FORM), [showForm, setShowForm] = useState(false), [selected, setSelected] = useState(null), [toastData, setToastData] = useState(null)
  const toast = (msg,type='ok') => { setToastData({msg,type}); setTimeout(()=>setToastData(null),3500) }
  const load = async () => { setLoading(true); try { const params=projectId?{project_id:projectId}:{}; const [list,sum]=await Promise.all([proofApi.list(params),proofApi.summary(params)]); setItems(list); setSummary(sum) } catch(e){toast(e.message,'error')} finally{setLoading(false)} }
  useEffect(()=>{ projectsApi.list().then(setProjects).catch(e=>toast(e.message,'error')) },[])
  useEffect(()=>{ load(); if(projectId) vulnsApi.list({project_id:projectId}).then(setVulns); else setVulns([]) },[projectId])
  useEffect(()=>{if(projectId)localStorage.setItem('sp_active_project',projectId)},[projectId])
  const openForm=()=>{setForm({...EMPTY_FORM,project_id:projectId});setShowForm(true)}
  const create=async()=>{ if(!form.project_id||!form.title||!form.claim||!form.target)return toast('Completá proyecto, título, afirmación y target','warn'); try{await proofApi.create({...form,vulnerability_id:form.vulnerability_id||null});setShowForm(false);toast('Validación creada');load()}catch(e){toast(e.message,'error')} }

  return <div className="p-6 space-y-5 animate-fade-in">
    <PageHeader title="Proof Engine" subtitle="De señales de scanner a vulnerabilidades reproducibles y defendibles" action={<button className="btn-primary" onClick={openForm}><Plus size={14}/> Nueva validación</button>}/>
    <div className="card-glow flex flex-wrap items-center gap-4"><div className="flex-1"><label className="label">Proyecto</label><select className="select max-w-md" value={projectId} onChange={e=>setProjectId(e.target.value)}><option value="">Todos los proyectos accesibles</option>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select></div><div className="text-xs text-slate-400 max-w-lg"><AlertTriangle size={14} className="inline mr-1 text-warn"/>V0 es candidato. Sólo V2–V4 representa una demostración reproducible; la revisión humana sigue siendo obligatoria.</div></div>
    {summary&&<div className="grid grid-cols-2 md:grid-cols-4 gap-3">{[['Total',summary.total],['Demostradas V2+',summary.demonstrated],['En revisión',summary.by_status.review],['Validadas',summary.by_status.validated]].map(([k,v])=><div className="card" key={k}><div className="text-2xl font-mono text-accent">{v||0}</div><div className="text-xs text-slate-500">{k}</div></div>)}</div>}
    <div className="grid grid-cols-1 md:grid-cols-5 gap-2">{Object.entries(LEVELS).map(([id,[name,desc]])=><div key={id} className="card p-3"><LevelBadge level={id}/><p className="text-[11px] text-slate-500 mt-2">{desc}</p><div className="font-mono text-lg text-slate-200 mt-1">{summary?.by_level?.[id]||0}</div></div>)}</div>
    <div className="card-glow">{loading?<div className="py-12 flex justify-center"><Spinner/></div>:items.length===0?<Empty icon={FlaskConical} message="Todavía no hay validaciones. Creá una desde un resultado de scanner o una prueba manual."/>:<div className="space-y-2">{items.map(x=><button key={x.id} onClick={()=>setSelected(x)} className="w-full text-left border border-bg-700 hover:border-accent/40 bg-bg-900 rounded-xl p-3 transition-colors"><div className="flex flex-wrap items-center gap-2"><LevelBadge level={x.validation_level}/><span className="text-sm font-medium text-slate-200 flex-1">{x.title}</span><span className="badge-info">{x.status}</span><Eye size={13} className="text-slate-500"/></div><div className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-500"><span className="font-mono text-accent">{x.target}</span><span>{x.project_name}</span><span>{x.step_count} pasos</span><span>{x.artifact_count} evidencias</span></div></button>)}</div>}</div>

    {showForm&&<Modal title="Nueva validación" onClose={()=>setShowForm(false)} wide><div className="space-y-3"><div className="grid grid-cols-2 gap-3"><div><label className="label">Proyecto *</label><select className="select" value={form.project_id} onChange={e=>{setForm({...form,project_id:e.target.value,vulnerability_id:''});vulnsApi.list({project_id:e.target.value}).then(setVulns)}}><option value="">Seleccionar</option>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select></div><div><label className="label">Hallazgo relacionado</label><select className="select" value={form.vulnerability_id} onChange={e=>setForm({...form,vulnerability_id:e.target.value})}><option value="">Ninguno / candidato nuevo</option>{vulns.map(v=><option key={v.id} value={v.id}>{v.title}</option>)}</select></div></div><div><label className="label">Título *</label><input className="input" value={form.title} onChange={e=>setForm({...form,title:e.target.value})} placeholder="Posible bypass de autorización en /api/admin"/></div><div><label className="label">Afirmación a demostrar *</label><textarea className="input h-20" value={form.claim} onChange={e=>setForm({...form,claim:e.target.value})} placeholder="Un usuario estándar puede acceder a..."/></div><div><label className="label">Target autorizado *</label><input className="input font-mono" value={form.target} onChange={e=>setForm({...form,target:e.target.value})}/></div><div className="grid grid-cols-3 gap-3"><div><label className="label">Nivel inicial</label><select className="select" value={form.validation_level} onChange={e=>setForm({...form,validation_level:e.target.value})}>{Object.keys(LEVELS).map(x=><option key={x}>{x}</option>)}</select></div><div><label className="label">Confianza</label><select className="select" value={form.confidence} onChange={e=>setForm({...form,confidence:e.target.value})}>{['low','medium','high','confirmed'].map(x=><option key={x}>{x}</option>)}</select></div><div><label className="label">Fuente</label><input className="input" value={form.source} onChange={e=>setForm({...form,source:e.target.value})}/></div></div><div className="grid grid-cols-2 gap-3"><div><label className="label">Resultado esperado</label><textarea className="input h-20" value={form.expected_result} onChange={e=>setForm({...form,expected_result:e.target.value})}/></div><div><label className="label">Limitaciones</label><textarea className="input h-20" value={form.limitations} onChange={e=>setForm({...form,limitations:e.target.value})}/></div></div><button className="btn-primary w-full" onClick={create}><FlaskConical size={14}/> Crear expediente de validación</button></div></Modal>}
    {selected&&<Detail item={selected} onClose={()=>setSelected(null)} onChanged={load} toast={toast}/>} {toastData&&<Toast {...toastData}/>} 
  </div>
}

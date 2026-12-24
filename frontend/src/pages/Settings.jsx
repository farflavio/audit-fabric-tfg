import { useEffect, useState } from 'react'
import { PageHeader, Spinner, Toast } from '../components/ui'
import {
  Key, Bot, Shield, FileText, Wifi, Eye, EyeOff,
  CheckCircle, XCircle, RefreshCw, Save, Settings as SettingsIcon
} from 'lucide-react'

function getToken() { return localStorage.getItem('sp_token') }

async function apiGet(path) {
  const r = await fetch(`/api${path}`, { headers: { Authorization: `Bearer ${getToken()}` } })
  return r.json()
}
async function apiPatch(path, body) {
  const r = await fetch(`/api${path}`, {
    method: 'PATCH', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
    body: JSON.stringify(body)
  })
  return r.json()
}
async function apiPost(path, body) {
  const r = await fetch(`/api${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
    body: JSON.stringify(body)
  })
  return r.json()
}

function ApiKeyField({ label, settingKey, description, testService, value, onSave }) {
  const [val, setVal]       = useState(value || '')
  const [show, setShow]     = useState(false)
  const [saving, setSaving] = useState(false)
  const [testing, setTest]  = useState(false)
  const [status, setStatus] = useState(null) // {ok, message}

  const save = async () => {
    setSaving(true)
    setStatus(null)
    try {
      const response = await fetch(`/api/settings/${settingKey}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
        body: JSON.stringify({ value: val.trim() }),
      })
      if (!response.ok) {
        setStatus({ ok: false, message: `No se pudo guardar la clave (HTTP ${response.status}).` })
        return
      }
      setVal('')
      onSave && onSave(settingKey, val.trim())
    } catch {
      setStatus({ ok: false, message: 'Error de red al guardar la clave.' })
    } finally { setSaving(false) }
  }

  const test = async () => {
    setTest(true); setStatus(null)
    try {
      const r = await apiPost(`/settings/test/${testService}`, {})
      setStatus(r)
    } catch {
      setStatus({ ok: false, message: 'Error de red durante la comprobación del servicio.' })
    } finally { setTest(false) }
  }

  return (
    <div className="bg-bg-900 rounded-xl p-4 border border-bg-700 space-y-3">
      <div>
        <label className="text-sm font-medium text-slate-200">{label}</label>
        <p className="text-xs text-slate-500 mt-0.5">{description}</p>
      </div>
      <div className="flex gap-2">
        <div className="relative flex-1">
          <input
            className="input pr-10 font-mono text-xs"
            type={show ? 'text' : 'password'}
            value={val}
            onChange={e => setVal(e.target.value)}
            placeholder={val ? '••••••••••••••••' : 'No configurada'}
          />
          <button type="button" onClick={() => setShow(v => !v)}
            className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
            {show ? <EyeOff size={14}/> : <Eye size={14}/>}
          </button>
        </div>
        <button className="btn-primary px-3" onClick={save} disabled={saving}>
          {saving ? <Spinner size={14}/> : <Save size={14}/>}
        </button>
        {testService && (
          <button className="btn-ghost px-3" onClick={test} disabled={testing} title="Probar conexión">
            {testing ? <Spinner size={14}/> : <RefreshCw size={14}/>}
          </button>
        )}
      </div>
      {status && (
        <div className={`flex items-center gap-2 text-xs rounded-lg px-3 py-2 ${status.ok ? 'bg-ok-glow text-ok' : 'bg-danger-glow text-danger'}`}>
          {status.ok ? <CheckCircle size={13}/> : <XCircle size={13}/>}
          {status.message}
        </div>
      )}
    </div>
  )
}

function SelectField({ label, settingKey, description, options, value, onSave }) {
  const [val, setVal] = useState(value || options[0]?.value || '')
  const [saving, setSaving] = useState(false)

  const save = async () => {
    setSaving(true)
    try { await apiPatch(`/settings/${settingKey}`, { value: val }); onSave && onSave(settingKey, val) }
    finally { setSaving(false) }
  }

  return (
    <div className="bg-bg-900 rounded-xl p-4 border border-bg-700 space-y-3">
      <div>
        <label className="text-sm font-medium text-slate-200">{label}</label>
        <p className="text-xs text-slate-500 mt-0.5">{description}</p>
      </div>
      <div className="flex gap-2">
        <select className="select flex-1" value={val} onChange={e => setVal(e.target.value)}>
          {options.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <button className="btn-primary px-3" onClick={save} disabled={saving}>
          {saving ? <Spinner size={14}/> : <Save size={14}/>}
        </button>
      </div>
    </div>
  )
}

function TextField({ label, settingKey, description, value, onSave, multiline = false }) {
  const [val, setVal] = useState(value || '')
  const [saving, setSaving] = useState(false)

  const save = async () => {
    setSaving(true)
    try { await apiPatch(`/settings/${settingKey}`, { value: val }); onSave && onSave(settingKey, val) }
    finally { setSaving(false) }
  }

  return (
    <div className="bg-bg-900 rounded-xl p-4 border border-bg-700 space-y-3">
      <div>
        <label className="text-sm font-medium text-slate-200">{label}</label>
        <p className="text-xs text-slate-500 mt-0.5">{description}</p>
      </div>
      <div className="flex gap-2">
        {multiline
          ? <textarea className="input flex-1 h-24 resize-none text-xs font-mono" value={val} onChange={e => setVal(e.target.value)} />
          : <input className="input flex-1 text-sm" value={val} onChange={e => setVal(e.target.value)} />
        }
        <button className="btn-primary px-3 self-start" onClick={save} disabled={saving}>
          {saving ? <Spinner size={14}/> : <Save size={14}/>}
        </button>
      </div>
    </div>
  )
}

function PromptEditor({ mode, onSave }) {
  const [config, setConfig] = useState(null)
  const [draft, setDraft] = useState('')
  const [busy, setBusy] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [preview, setPreview] = useState(false)

  const load = async () => {
    setBusy(true)
    setError('')
    try {
      const response = await fetch(`/api/ai/prompt-config?mode=${encodeURIComponent(mode || 'pentest')}`, {
        headers: { Authorization: `Bearer ${getToken()}` },
      })
      const result = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(result.detail || `No se pudo cargar el prompt (HTTP ${response.status})`)
      setConfig(result)
      setDraft(result.custom_prompt || '')
    } catch (e) {
      setError(e.message || 'No fue posible obtener el prompt')
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => { load() }, [mode])

  const save = async (value = draft) => {
    setSaving(true)
    setError('')
    setNotice('')
    try {
      if (value.length > 12000) throw new Error('El prompt no puede superar 12.000 caracteres')
      const response = await fetch('/api/settings/ai_system_prompt', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}` },
        body: JSON.stringify({ value }),
      })
      const result = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(result.detail || `No se pudo guardar el prompt (HTTP ${response.status})`)
      setDraft(value)
      setConfig(previous => previous ? {
        ...previous,
        custom_prompt: value,
        is_custom: Boolean(value.trim()),
        effective_prompt: (value.trim() || previous.default_prompt) + '\n\n' + previous.mandatory_policy,
      } : previous)
      setNotice(value.trim() ? 'Prompt personalizado guardado y activo.' : 'Prompt personalizado eliminado; se usa el predeterminado.')
      onSave?.('ai_system_prompt', value)
    } catch (e) {
      setError(e.message || 'Error al guardar el prompt')
    } finally {
      setSaving(false)
    }
  }

  const dirty = config && draft !== config.custom_prompt
  return <section className="rounded-xl border border-accent/40 bg-bg-900 p-5 space-y-4" aria-label="Editor del prompt IA">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div>
        <h4 className="font-semibold text-slate-100 flex items-center gap-2"><Bot size={16} className="text-accent"/> Editor del prompt de IA</h4>
        <p className="text-xs text-slate-400 mt-1">Podés personalizar el criterio de auditoría. Se aplica a modelos IA configurados en el asistente, análisis de hallazgos y recomendaciones delegadas. El modo heurístico local gratuito no utiliza prompts. Solo administradores.</p>
      </div>
      <span className="text-xs text-slate-400 rounded-md border border-bg-600 px-2 py-1">
        {config?.is_custom ? 'Personalizado' : 'Predeterminado'} {dirty ? '· Cambios sin guardar' : ''}
      </span>
    </div>
    {busy && <div className="text-xs text-slate-400 flex items-center gap-2"><Spinner size={13}/> Leyendo prompt del servidor…</div>}
    {config && <>
      <div>
        <label className="label">Prompt base · modo {config.mode}</label>
        <textarea className="input w-full h-44 font-mono text-xs resize-y" readOnly value={config.default_prompt} />
        <p className="text-xs text-slate-500 mt-1">Se usa cuando el campo editable queda vacío.</p>
      </div>
      <div>
        <label className="label">Prompt personalizado editable</label>
        <textarea className="input w-full min-h-64 font-mono text-xs resize-y" rows={14}
          value={draft} onChange={e=>{setDraft(e.target.value); setNotice('')}}
          maxLength={12000}
          placeholder="Escribí instrucciones de análisis, cobertura, evidencia y estructura de respuesta. Dejalo vacío para usar el prompt predeterminado." />
        <div className="flex flex-wrap justify-between gap-2 text-xs text-slate-500 mt-1">
          <span>Se aplica a todos los modos con un modelo IA activo.</span>
          <span>{draft.length.toLocaleString('es-AR')} / 12.000</span>
        </div>
      </div>
      <div className="flex flex-wrap gap-2">
        <button className="btn-primary" onClick={()=>save()} disabled={saving || !dirty}>
          {saving ? <Spinner size={13}/> : <Save size={13}/>} Guardar prompt
        </button>
        <button className="btn-ghost" onClick={()=>{setDraft(config.custom_prompt);setNotice('')}} disabled={!dirty || saving}>
          Descartar cambios
        </button>
        <button className="btn-ghost" onClick={()=>save('')} disabled={saving || (!draft && !config.is_custom)}>
          Restaurar predeterminado
        </button>
        <button className="btn-ghost" onClick={()=>setPreview(v=>!v)}>
          {preview ? 'Ocultar' : 'Ver'} prompt efectivo
        </button>
      </div>
      <div className="border-t border-bg-700 pt-4 space-y-3" aria-label="Observaciones y ejemplos del funcionamiento IA">
        <h5 className="font-semibold text-slate-100">Observaciones y ejemplos: ¿cómo funciona el prompt?</h5>
        <p className="text-xs text-slate-400">El prompt es una instrucción que orienta la forma de analizar y presentar resultados; no instala escáneres, no consulta fuentes por sí solo y no convierte hipótesis en vulnerabilidades confirmadas.</p>
        <div className="grid md:grid-cols-2 gap-3">
          <div className="rounded-lg border border-bg-700 bg-bg-950/60 p-3 space-y-2">
            <p className="text-sm font-medium text-slate-200">Modo gratuito heurístico (sin modelo)</p>
            <p className="text-xs text-slate-400">Utiliza reglas y respuestas programadas para clasificar información y proponer comprobaciones conocidas. No interpreta libremente un prompt personalizado ni razona sobre datos nuevos como un modelo de lenguaje.</p>
            <p className="text-xs text-slate-300"><strong>Ejemplo:</strong> si encuentra un servicio HTTP, puede recomendar revisar cabeceras y TLS según sus reglas existentes. Aunque escribas «priorizá Cloudflare y explicá confianza», ese texto no altera la lógica de esas reglas.</p>
            <p className="text-xs text-slate-500">No necesita un proveedor de IA para esa respuesta. Si una conversación usa realmente Ollama o una API disponible, se aplica el comportamiento de la columna siguiente.</p>
          </div>
          <div className="rounded-lg border border-bg-700 bg-bg-950/60 p-3 space-y-2">
            <p className="text-sm font-medium text-slate-200">Modelo de IA activo (Ollama o API configurada)</p>
            <p className="text-xs text-slate-400">El sistema entrega al modelo el prompt activo y el contexto permitido. El modelo redacta un análisis contextualizado, formula hipótesis y señala información faltante; su respuesta depende de las evidencias recibidas.</p>
            <p className="text-xs text-slate-300"><strong>Ejemplo:</strong> si la evidencia contiene una cabecera CF-Ray, podés pedir «separá edge, aplicación y origen; indicá confianza y pruebas pendientes». El análisis deberá señalar Cloudflare como indicio de infraestructura intermediaria y el origen como no verificado.</p>
            <p className="text-xs text-slate-500">El modelo no verifica automáticamente la versión interna de PHP ni confirma CVE sin evidencia técnica adicional.</p>
          </div>
        </div>
        <div className="rounded-lg border border-bg-700 p-3 space-y-2">
          <p className="text-sm font-medium text-slate-200">Cómo comprobar que tu personalización tiene efecto</p>
          <ol className="list-decimal pl-5 space-y-1 text-xs text-slate-300">
            <li>Elegí un proveedor con modelo IA operativo y guardá el prompt personalizado.</li>
            <li>Por ejemplo, agregá: «Presentá observaciones, evidencia, confianza, limitaciones y próxima verificación en secciones separadas».</li>
            <li>Analizá un hallazgo de prueba con evidencias conocidas y revisá si la respuesta utiliza esa estructura.</li>
            <li>Si el proveedor no responde y se utiliza la alternativa heurística, ese formato personalizado puede no aplicarse.</li>
          </ol>
          <p className="text-xs text-slate-400">La política obligatoria de autorización, alcance y evidencia se agrega siempre, aunque personalices el texto. Las respuestas de IA son borradores sujetos a revisión; no constituyen pruebas nuevas.</p>
        </div>
      </div>
      <div className="border-t border-bg-700 pt-3">
        <h5 className="text-xs font-semibold text-slate-200">Política obligatoria de seguridad y evidencia · solo lectura</h5>
        <p className="text-xs text-slate-400 my-2">Se agrega siempre al prompt activo. No se puede editar ni desactivar desde este módulo.</p>
        <textarea className="input w-full h-32 resize-y font-mono text-xs" readOnly value={config.mandatory_policy} />
      </div>
      {preview && <div>
        <label className="label">Prompt efectivo que recibirá el modelo</label>
        <textarea className="input w-full h-56 resize-y font-mono text-xs" readOnly
          value={(draft.trim() || config.default_prompt) + '\n\n' + config.mandatory_policy} />
        {dirty && <p className="text-xs text-warn mt-1">Vista previa con cambios todavía no guardados.</p>}
      </div>}
    </>}
    {error && <p role="alert" className="text-xs text-danger">{error}</p>}
    {notice && <p role="status" className="text-xs text-ok">{notice}</p>}
    {!config && !busy && <button className="btn-ghost" onClick={load}><RefreshCw size={13}/> Reintentar</button>}
  </section>
}

function ToggleField({ label, settingKey, description, value, onSave }) {
  const [val, setVal] = useState(value === 'true')
  const [saving, setSaving] = useState(false)

  const toggle = async () => {
    const newVal = !val
    setVal(newVal)
    setSaving(true)
    try { await apiPatch(`/settings/${settingKey}`, { value: String(newVal) }); onSave && onSave(settingKey, String(newVal)) }
    finally { setSaving(false) }
  }

  return (
    <div className="bg-bg-900 rounded-xl p-4 border border-bg-700 flex items-center justify-between">
      <div>
        <div className="text-sm font-medium text-slate-200">{label}</div>
        <div className="text-xs text-slate-500 mt-0.5">{description}</div>
      </div>
      <button onClick={toggle} disabled={saving}
        className={`relative w-12 h-6 rounded-full transition-colors ${val ? 'bg-accent' : 'bg-bg-600'}`}>
        <div className={`absolute top-1 w-4 h-4 rounded-full bg-white transition-all ${val ? 'left-7' : 'left-1'}`}/>
        {saving && <span className="absolute inset-0 flex items-center justify-center"><Spinner size={10}/></span>}
      </button>
    </div>
  )
}

const SECTIONS = [
  { key: 'apis',    label: 'APIs Externas',      icon: Key },
  { key: 'ai',      label: 'Asistente IA',        icon: Bot },
  { key: 'privacy', label: 'Privacidad / Proxy',  icon: Shield },
  { key: 'reports', label: 'Informes',            icon: FileText },
]

export default function Settings() {
  const [settings, setSettings] = useState({})
  const [loading, setLoading]   = useState(true)
  const [active, setActive]     = useState('apis')
  const [toast, setToast]       = useState(null)

  const showToast = (msg, type='ok') => { setToast({msg,type}); setTimeout(()=>setToast(null),3000) }

  useEffect(() => {
    apiGet('/settings/').then(d => { setSettings(d); setLoading(false) }).catch(() => setLoading(false))
  }, [])

  const onSave = (key, val) => {
    showToast(`Guardado: ${key}`)
    setSettings(s => {
      const cat = Object.keys(s).find(c => s[c][key])
      if (cat) return { ...s, [cat]: { ...s[cat], [key]: { ...s[cat][key], value: val, configured: !!val } } }
      return s
    })
  }

  const getRaw = (cat, key) => {
    return settings[cat]?.[key]?.configured ? '' : ''
  }

  if (loading) return <div className="flex items-center justify-center h-full"><Spinner size={32}/></div>

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <PageHeader title="Configuración" subtitle="APIs, IA, privacidad e informes" />

      <div className="flex gap-6">
        {/* Sidebar */}
        <div className="w-48 flex-shrink-0 space-y-1">
          {SECTIONS.map(({ key, label, icon: Icon }) => (
            <button key={key} onClick={() => setActive(key)}
              className={`w-full flex items-center gap-3 px-4 py-3 rounded-xl text-sm font-medium transition-all
                ${active === key ? 'bg-accent-glow border border-accent text-accent' : 'text-slate-400 hover:bg-bg-800 hover:text-slate-200'}`}>
              <Icon size={15}/>
              {label}
            </button>
          ))}
        </div>

        {/* Content */}
        <div className="flex-1 space-y-4">

          {/* APIs */}
          {active === 'apis' && (
            <>
              <div className="card-glow">
                <h3 className="section-title mb-4"><Key size={15} className="text-accent"/> APIs Externas</h3>
                <div className="space-y-4">
                  <ApiKeyField label="HaveIBeenPwned API Key" settingKey="hibp_api_key"
                    description="Gratis en haveibeenpwned.com/API/Key — para consultas de emails y dominios en brechas"
                    testService="hibp" onSave={onSave} />
                  <ApiKeyField label="AbuseIPDB API Key" settingKey="abuseipdb_api_key"
                    description="Gratis en abuseipdb.com — 50.000 consultas/día para análisis de reputación de IPs"
                    testService="abuseipdb" onSave={onSave} />
                  <ApiKeyField label="Hudson Rock API Key" settingKey="hudsonrock_api_key"
                    description="api.hudsonrock.com — exposición de dominios en stealer logs y telemetría de credenciales robadas"
                    testService="hudsonrock" onSave={onSave} />
                  <ApiKeyField label="Anthropic Claude API Key" settingKey="anthropic_api_key"
                    description="console.anthropic.com — requerida para el asistente IA y análisis automático"
                    testService="anthropic" onSave={onSave} />
                  <ApiKeyField label="Shodan API Key" settingKey="shodan_api_key"
                    description="account.shodan.io — inteligencia pasiva de exposición pública: puertos, banners, certificados, CVEs y servicios indexados por IP/dominio"
                    testService="shodan" onSave={onSave} />
                </div>
              </div>

              <div className="card-glow">
                <h3 className="text-sm font-semibold text-slate-300 mb-3">Estado de servicios</h3>
                <div className="grid grid-cols-2 gap-3">
                  {['hibp','abuseipdb','hudsonrock','gemini','anthropic','shodan'].map(svc => {
                    const cat = settings.apis || {}
                    const keyName = `${svc}_api_key`
                    const configured = cat[keyName]?.configured
                    return (
                      <div key={svc} className={`flex items-center gap-2 rounded-lg px-3 py-2 border text-xs
                        ${configured ? 'bg-ok-glow border-ok text-ok' : 'bg-bg-900 border-bg-700 text-slate-500'}`}>
                        {configured ? <CheckCircle size={13}/> : <XCircle size={13}/>}
                        <span className="capitalize">{svc}</span>
                        <span className="ml-auto">{configured ? 'Configurada' : 'Sin configurar'}</span>
                      </div>
                    )
                  })}
                </div>
              </div>
            </>
          )}

          {/* AI */}
          {active === 'ai' && (
            <div className="card-glow space-y-4">
              <h3 className="section-title"><Bot size={15} className="text-accent"/> Asistente IA</h3>
              <SelectField label="Proveedor IA" settingKey="ai_provider"
                description="`local_free` funciona sin clave. `gemini` sirve para respuestas simples con tier gratuito. `openai_compatible` sirve para OpenAI, OpenRouter, Groq, Together, LM Studio, vLLM y similares."
                options={[
                  { value: 'local_free', label: 'Local gratuito — heurístico y sin clave' },
                  { value: 'gemini', label: 'Gemini — simple, rápido y con tier gratuito' },
                  { value: 'ollama', label: 'Ollama local — on-prem / self-hosted' },
                  { value: 'openai_compatible', label: 'OpenAI compatible — pago o gratis según proveedor' },
                  { value: 'anthropic', label: 'Anthropic — opcional' },
                ]}
                value={settings.ai?.ai_provider?.value} onSave={onSave} />
              <TextField label="Modelo" settingKey="ai_model"
                description="Nombre de modelo libre. Ejemplos: `auditfabric-local-free`, `gpt-4o-mini`, `llama3.1`, `claude-sonnet-4-6`."
                value={settings.ai?.ai_model?.value} onSave={onSave} />
              <TextField label="Base URL del proveedor" settingKey="ai_api_base"
                description="Para OpenAI-compatible u Ollama. Ejemplos: `https://api.openai.com/v1`, `https://openrouter.ai/api/v1`, `http://127.0.0.1:11434/v1`."
                value={settings.ai?.ai_api_base?.value} onSave={onSave} />
              <ApiKeyField label="API key del proveedor compatible" settingKey="ai_api_key"
                description="Clave opcional para proveedores compatibles con OpenAI. En Ollama normalmente queda vacía."
                onSave={onSave} />
              <ApiKeyField label="Gemini API Key" settingKey="gemini_api_key"
                description="Necesaria si elegís `gemini` como proveedor. Sirve para usar Google AI con respuestas cortas y baratas."
                testService="gemini" onSave={onSave} />
              <TextField label="Gemini model" settingKey="gemini_model"
                description="Modelo Gemini a usar. Ejemplo: `gemini-2.5-flash-lite`."
                value={settings.ai?.gemini_model?.value} onSave={onSave} />
              <TextField label="Gemini base URL" settingKey="gemini_api_base"
                description="Normalmente vacío. Solo úsalo si apuntas a un endpoint compatible diferente."
                value={settings.ai?.gemini_api_base?.value} onSave={onSave} />
              <ApiKeyField label="Anthropic Claude API Key" settingKey="anthropic_api_key"
                description="Solo necesaria si eliges `anthropic` como proveedor."
                testService="anthropic" onSave={onSave} />
              <SelectField label="Modo del asistente" settingKey="ai_mode"
                description="Define el enfoque y el tono del asistente IA."
                options={[
                  { value: 'pentest',   label: '🔎  Auditoría técnica supervisada — caja negra y evidencias' },
                  { value: 'defensive', label: '🛡️  Análisis defensivo — mitigaciones y controles' },
                  { value: 'executive', label: '👔  Ejecutivo — lenguaje de negocio' },
                  { value: 'general',   label: '🔄  General — equilibrado' },
                ]}
                value={settings.ai?.ai_mode?.value} onSave={onSave} />
              <SelectField label="Temperatura" settingKey="ai_temperature"
                description="Controla la creatividad del modelo. Más bajo = más determinista."
                options={[
                  { value: '0.1', label: '0.1 — Muy determinista (ideal para análisis técnico)' },
                  { value: '0.4', label: '0.4 — Determinista' },
                  { value: '0.7', label: '0.7 — Balanceado (recomendado)' },
                  { value: '1.0', label: '1.0 — Máxima creatividad' },
                ]}
                value={settings.ai?.ai_temperature?.value} onSave={onSave} />
              <PromptEditor mode={settings.ai?.ai_mode?.value || 'pentest'} onSave={onSave} />

              <div className="bg-bg-900 rounded-xl p-4 border border-bg-700 text-xs text-slate-400 space-y-1">
                <div><span className="text-slate-200 font-medium">Recomendado:</span> `local_free` para empezar sin coste o `gemini` si querés mejor redacción sin pagar mucho.</div>
                <div><span className="text-slate-200 font-medium">Flexible:</span> `openai_compatible` para conectar casi cualquier proveedor pago o gratuito con API compatible.</div>
                <div><span className="text-slate-200 font-medium">On-prem:</span> `ollama` para modelos locales sin salir de tu red.</div>
              </div>
            </div>
          )}

          {/* Privacy: Tor/proxy inactivo hasta revisión técnica. */}
          {active === 'privacy' && (
            <div className="card-glow space-y-4">
              <h3 className="section-title"><Shield size={15} className="text-accent"/> Privacidad y Proxy</h3>
              <div className="bg-warn-glow border border-warn rounded-xl p-4 text-sm text-warn">
                Tor/proxy temporalmente deshabilitado. Audit Fabric NO oculta la IP de origen
                de las herramientas de análisis. No se habilitará hasta completar
                la corrección y las pruebas de compatibilidad.
              </div>
              <div className="text-xs text-slate-500">Configuración de Tor bloqueada; no se ejecuta ninguna comprobación de anonimato.</div>
              <SelectField label="Rate limiting" settingKey="default_rate_limit"
                description="Límite de solicitudes configurado (independiente de Tor)."
                options={[
                  { value: '0', label: 'Sin límite' },
                  { value: '10', label: '10 req/s' },
                  { value: '50', label: '50 req/s' },
                  { value: '100', label: '100 req/s' },
                  { value: '500', label: '500 req/s' },
                ]}
                value={settings.privacy?.default_rate_limit?.value} onSave={onSave} />
            </div>
          )}

          {/* Reports */}
          {active === 'reports' && (
            <div className="card-glow space-y-4">
              <h3 className="section-title"><FileText size={15} className="text-accent"/> Configuración de Informes</h3>
              <TextField label="Nombre de la empresa" settingKey="report_company"
                description="Aparece en la portada y pie de página de todos los informes."
                value={settings.reports?.report_company?.value} onSave={onSave} />
              <SelectField label="Clasificación por defecto" settingKey="report_classification"
                description="Nivel de clasificación que aparece en los informes."
                options={[
                  { value: 'CONFIDENCIAL',        label: '🔴 CONFIDENCIAL' },
                  { value: 'RESTRINGIDO',          label: '🟠 RESTRINGIDO' },
                  { value: 'USO INTERNO',          label: '🟡 USO INTERNO' },
                  { value: 'PÚBLICO',              label: '🟢 PÚBLICO' },
                  { value: 'SECRETO',              label: '⚫ SECRETO' },
                ]}
                value={settings.reports?.report_classification?.value} onSave={onSave} />
              <TextField label="URL del logo" settingKey="report_logo_url"
                description="URL pública de la imagen del logo para incluir en los informes (PNG/JPG recomendado)."
                value={settings.reports?.report_logo_url?.value} onSave={onSave} />
            </div>
          )}

        </div>
      </div>

      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)}/>}
    </div>
  )
}

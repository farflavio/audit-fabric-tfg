import { useEffect, useRef, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { projects as api, scans as scansApi, notes as notesApi, roe as roeApi } from '../services/api'
import { PageHeader, StatusBadge, SeverityBadge, Modal, Confirm, Empty, Spinner, Toast } from '../components/ui'
import { Plus, Trash2, Edit2, ExternalLink, FolderOpen, ShieldAlert, Radar, Bell, ClipboardCheck, Network, Globe, Search } from 'lucide-react'

const RISK_LEVELS = ['critical','high','medium','low']
const STATUSES    = ['active','completed','archived']
const PROJECT_TYPES = [
  { value: 'web', label: 'Aplicación web', description: 'Recon, fingerprinting, superficie HTTP, contenido, vulnerabilidades web y exposición externa.', icon: Globe },
  { value: 'external', label: 'Perímetro externo', description: 'Descubrimiento de activos, puertos, servicios, TLS y exposición a internet.', icon: Network },
  { value: 'ad', label: 'Active Directory', description: 'Enumeración de identidad, Kerberos, shares, privilegios y rutas de escalada.', icon: ShieldAlert },
  { value: 'hybrid', label: 'Híbrido recomendado', description: 'Combina superficie web, perímetro e identidad para una evaluación integral.', icon: Search },
]

const RECOMMENDED_PLANS = {
  web: [
    { name: 'Reconocimiento inicial', type: 'recon', description: 'Identifica dominios, subdominios, tecnologías visibles y alcance web externo.' },
    { name: 'Mapeo HTTP y contenido', type: 'web', description: 'Cataloga endpoints, headers, tecnologías, WAF y estructura expuesta.' },
    { name: 'Validación de hallazgos web', type: 'web', description: 'Prepara verificación de exposición, errores de configuración y vectores OWASP.' },
  ],
  external: [
    { name: 'Descubrimiento de superficie', type: 'recon', description: 'Localiza hosts publicados, rangos, servicios y dependencias expuestas.' },
    { name: 'Escaneo de puertos priorizado', type: 'port_scan', description: 'Define una base controlada de puertos, banners y servicios críticos.' },
    { name: 'Revisión TLS y servicios', type: 'infrastructure', description: 'Enfoca cifrado, accesos inseguros y configuraciones débiles.' },
  ],
  ad: [
    { name: 'Enumeración de identidad', type: 'recon', description: 'Ordena la revisión de naming, DNS, autenticación y puntos de entrada de dominio.' },
    { name: 'Análisis de exposición AD', type: 'infrastructure', description: 'Prepara validaciones de Kerberos, SMB, LDAP y delegaciones peligrosas.' },
    { name: 'Ruta de escalada controlada', type: 'password', description: 'Planifica pruebas autorizadas de credenciales y abuso de privilegios.' },
  ],
  hybrid: [
    { name: 'Reconocimiento integral', type: 'recon', description: 'Cruza perímetro, dominios, aplicaciones y activos prioritarios del engagement.' },
    { name: 'Superficie externa y web', type: 'web', description: 'Consolida exposición HTTP, puertos, WAF, tecnologías y contenido.' },
    { name: 'Brechas y exposición de credenciales', type: 'breach', description: 'Abre el frente de inteligencia de brechas, stealer logs y telemetría externa.' },
  ],
}

const PROFILE_META = {
  web: { name:'Aplicación web', framework:'OWASP WSTG + ASVS + PTES', objective:'Evaluar superficie, autenticación, autorización, entradas, sesiones, configuración y lógica de negocio.' },
  external: { name:'Perímetro externo', framework:'PTES + NIST SP 800-115 + CIS Controls', objective:'Determinar qué puede descubrir, alcanzar y validar un atacante desde Internet.' },
  ad: { name:'Active Directory', framework:'PTES + MITRE ATT&CK + CIS Controls', objective:'Evaluar identidad, privilegios, configuración y rutas de ataque dentro del dominio autorizado.' },
  hybrid: { name:'Evaluación híbrida', framework:'PTES + OWASP WSTG + MITRE ATT&CK', objective:'Conectar exposición externa, aplicaciones e identidad en escenarios de ataque completos.' },
}
const METHODOLOGY_OPTIONS = [
  {value:'PTES',label:'PTES — ciclo completo de pentest'},
  {value:'OWASP WSTG + ASVS',label:'OWASP WSTG + ASVS — aplicaciones web'},
  {value:'NIST SP 800-115',label:'NIST SP 800-115 — evaluación técnica'},
  {value:'OSSTMM',label:'OSSTMM — seguridad operacional'},
  {value:'MITRE ATT&CK',label:'MITRE ATT&CK — tácticas y rutas de ataque'},
  {value:'PTES + OWASP WSTG + ASVS',label:'Híbrida web — PTES + OWASP'},
  {value:'PTES + NIST SP 800-115 + CIS Controls',label:'Perímetro — PTES + NIST + CIS'},
  {value:'PTES + MITRE ATT&CK + CIS Controls',label:'Identidad/AD — PTES + ATT&CK + CIS'},
  {value:'PTES + OWASP WSTG + MITRE ATT&CK',label:'Híbrida integral — PTES + OWASP + ATT&CK'},
]
const PROFILE_METHODOLOGY = {web:'PTES + OWASP WSTG + ASVS',external:'PTES + NIST SP 800-115 + CIS Controls',ad:'PTES + MITRE ATT&CK + CIS Controls',hybrid:'PTES + OWASP WSTG + MITRE ATT&CK'}

function buildMethodology(form) {
  const profile = PROFILE_META[form.project_type] || PROFILE_META.hybrid
  const specialized = {
    web: [
      {name:'Mapear aplicación y superficie HTTP',stage:'surface',why:'Sin rutas, tecnologías, roles y límites conocidos, las pruebas posteriores quedan incompletas o fuera de contexto.',activities:['Enumerar hosts, virtual hosts, rutas, APIs y parámetros','Identificar tecnologías, WAF, cabeceras, cookies y TLS','Registrar roles, flujos críticos y puntos de entrada'],tools:['HTTPX','WhatWeb','Katana','Wafw00f','SSLScan'],evidence:['Inventario de URLs y endpoints','Capturas de headers/cookies/TLS','Mapa de roles y flujos'],exit:'Superficie web inventariada y activos vinculados.'},
      {name:'Evaluar controles y lógica web',stage:'execution',why:'La seguridad de una aplicación depende tanto de controles técnicos como de decisiones de negocio.',activities:['Probar autenticación, sesión y recuperación','Validar autorización horizontal y vertical','Revisar entradas, uploads, APIs y lógica de negocio'],tools:['Proxy de pruebas','Nuclei seguro','CVE Lookup','Revisión manual OWASP'],evidence:['Request y response sanitizados','Usuario/rol utilizado','Resultado esperado frente al observado'],exit:'Casos OWASP aplicables ejecutados o justificados.'},
    ],
    external: [
      {name:'Descubrir superficie pública',stage:'surface',why:'La evaluación debe partir de la misma información disponible para un atacante externo.',activities:['Enumerar dominios, subdominios, DNS y certificados','Resolver IP y proveedores/CDN','Registrar activos descubiertos y exclusiones'],tools:['Subfinder','crt.sh','DNSX','OSINT','Shodan'],evidence:['Listado de activos con fuente','Resoluciones DNS y certificados','Fecha y alcance de recolección'],exit:'Superficie pública consolidada y depurada.'},
      {name:'Enumerar exposición y servicios',stage:'execution',why:'Los servicios publicados determinan los vectores técnicos que requieren validación.',activities:['Detectar puertos con intensidad autorizada','Identificar servicios y versiones','Revisar TLS, banners y configuraciones expuestas'],tools:['Masscan/Naabu','Nmap','Banner Grab','SSLScan','OpenVAS'],evidence:['Comandos y parámetros','Puertos, banners y versiones','Limitaciones de WAF/CDN'],exit:'Servicios expuestos confirmados y priorizados.'},
    ],
    ad: [
      {name:'Inventariar identidad y dominio',stage:'surface',why:'Las rutas de ataque en AD dependen de relaciones entre usuarios, equipos, grupos y políticas.',activities:['Identificar dominio, DC, DNS, LDAP, SMB y Kerberos','Enumerar usuarios, grupos, equipos y shares autorizados','Importar relaciones en BloodHound'],tools:['Nmap','Enum4linux','NetExec','Impacket','BloodHound'],evidence:['Fuente y cuenta utilizada','Inventario de objetos y shares','Colección BloodHound con fecha'],exit:'Topología de identidad disponible para análisis.'},
      {name:'Analizar privilegios y rutas',stage:'execution',why:'Una configuración aislada cobra relevancia cuando habilita escalada o movimiento lateral.',activities:['Revisar delegaciones, ACL y membresías privilegiadas','Validar políticas de credenciales y exposición Kerberos','Construir rutas hacia objetivos críticos sin acciones destructivas'],tools:['BloodHound','Kerbrute','Impacket','NetExec','John/Hashcat autorizado'],evidence:['Ruta y nodos afectados','Consulta o comando reproducible','Cuenta y privilegios de prueba'],exit:'Rutas críticas confirmadas o descartadas.'},
    ],
    hybrid: [
      {name:'Correlacionar superficie externa y web',stage:'surface',why:'Los puntos de entrada suelen aparecer al combinar identidad pública, aplicaciones y servicios.',activities:['Descubrir dominios, aplicaciones, IP y servicios','Relacionar tecnologías, credenciales expuestas y activos','Priorizar puntos de entrada por criticidad'],tools:['OSINT','Subfinder','HTTPX','Nmap','Breach Intelligence'],evidence:['Mapa unificado de activos','Fuentes y fechas','Hipótesis de entrada priorizadas'],exit:'Puntos de entrada documentados y vinculados.'},
      {name:'Validar escenarios encadenados',stage:'execution',why:'El riesgo real surge de la combinación de debilidades entre perímetro, aplicación e identidad.',activities:['Validar exposición web y servicios','Comprobar impacto sobre identidad dentro del alcance','Documentar saltos, precondiciones y límites'],tools:['Nuclei seguro','OpenVAS','BloodHound','Proof Engine','Herramientas manuales'],evidence:['Secuencia reproducible','Evidencia por cada salto','Impacto y objetivo alcanzable'],exit:'Escenarios encadenados confirmados o descartados.'},
    ],
  }[form.project_type] || []
  const phases = [
    {name:'Preparar y autorizar',stage:'scope',why:'Ninguna prueba debe comenzar sin objetivo, alcance, ventana y responsables verificables.',activities:['Confirmar objetivo y activos incluidos/excluidos','Validar autorización y reglas de compromiso','Definir contactos, criterio de parada y manejo de evidencia'],tools:['Alcance y autorización','RoE','Inventario inicial'],evidence:['Autorización referenciada','Scope versionado','Contacto de emergencia'],exit:'Readiness completo y autorización vigente.'},
    ...specialized,
    {name:'Validar hallazgos y evidencia',stage:'validation',why:'Una salida de herramienta no es un hallazgo hasta demostrar condición, impacto y reproducibilidad.',activities:['Eliminar duplicados y falsos positivos','Reproducir de forma controlada','Sanitizar y custodiar evidencia'],tools:['Proof Engine','CVE/CVSS','Capturas y artefactos'],evidence:['Pasos de reproducción','Prueba técnica','Impacto comprobado'],exit:'Cada hallazgo está confirmado, descartado o marcado pendiente.'},
    {name:'Traducir a riesgo y controles',stage:'risk_controls',why:'El cliente necesita entender impacto de negocio y qué control debe cambiar, no solo detalles técnicos.',activities:['Calificar probabilidad, impacto y criticidad','Relacionar MITRE/OWASP/CWE/CVE','Mapear controles del framework elegido'],tools:['Matriz de riesgo','Trazabilidad','Frameworks'],evidence:['Justificación de severidad','Activo y responsable','Referencias de controles'],exit:'Hallazgos priorizados y controles relacionados.'},
    {name:'Remediar, retestar e informar',stage:'treatment',why:'La auditoría produce valor cuando conduce a correcciones verificables y decisiones trazables.',activities:['Crear acciones, responsables y fechas','Definir evidencia de cierre y retest','Generar informe ejecutivo, técnico y de cumplimiento'],tools:['Planes de acción','Retest','Informes'],evidence:['Plan aprobado','Resultado de retest','Riesgo residual y aceptación'],exit:'Entregables emitidos y pendientes bajo seguimiento.'},
  ].map((phase,index)=>({...phase,position:index+1,deliverable:index===0?'Plan de auditoría':index===1?'Inventario y superficie':index===2?'Resultados técnicos':index===3?'Registro de evidencias':index===4?'Matriz y cobertura':'Informe y plan de seguimiento'}))
  return {version:'1.0',profile_id:form.project_type,profile_name:profile.name,framework:profile.framework,objective:profile.objective,scope:form.scope,created_at:new Date().toISOString(),phases,deliverables:['Resumen ejecutivo','Informe técnico reproducible','Inventario de activos','Matriz de riesgo y controles','Plan de remediación','Informe de retest y cierre']}
}

function ProjectForm({ initial = {}, onSave, onCancel }) {
  const creating = !initial.id
  const [submitting, setSubmitting] = useState(false)
  const today = new Date().toISOString().slice(0, 10)
  const defaultEnd = new Date(Date.now() + 14 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10)
  const [step, setStep] = useState(0)
  const [form, setForm] = useState({
    name: '', description: '', client: '', scope: '',
    status: 'active', risk_level: 'medium',
    project_type: 'hybrid',
    bootstrap_plan: true,
    create_roe: true,
    roe_start_date: today,
    roe_end_date: defaultEnd,
    roe_testing_hours: '09:00-18:00',
    roe_max_request_rate: 100,
    roe_authorization_letter: '',
    roe_signed_by: '',
    roe_emergency_contact: '',
    roe_excluded_ips: '',
    roe_excluded_paths: '',
    roe_methodology: PROFILE_METHODOLOGY.hybrid,
    roe_pentest_type: 'blackbox',
    roe_notes: '',
    ...initial
  })
  const set = (k, v) => setForm(f => ({ ...f, [k]: v }))
  const selectedPlan = RECOMMENDED_PLANS[form.project_type] || RECOMMENDED_PLANS.hybrid
  const selectedMethodology = buildMethodology(form)
  const stepValid = step === 0
    ? form.name.trim().length > 0 && form.scope.trim().length > 0
    : step === 2 && form.create_roe
      ? Boolean(form.roe_start_date && form.roe_end_date && form.roe_testing_hours.trim())
      : true

  const submit = async () => {
    if (submitting) return
    setSubmitting(true)
    try {
      await onSave(form)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-4">
      {creating && (
        <div className="flex items-center gap-2 text-xs">
          {['Identificar', 'Elegir perfil', 'Autorizar', 'Confirmar'].map((label, index) => (
            <div key={label} className={`px-3 py-1 rounded-full border ${index === step ? 'border-accent text-accent bg-accent-glow' : 'border-bg-600 text-slate-500'}`}>
              {index + 1}. {label}
            </div>
          ))}
        </div>
      )}

      {(!creating || step === 0) && (
        <div className="grid grid-cols-2 gap-3">
          <div className="col-span-2">
            <label className="label">Nombre *</label>
            <input className="input" value={form.name} onChange={e => set('name', e.target.value)} placeholder="Pentest Q4 — Empresa XYZ" />
          </div>
          <div>
            <label className="label">Cliente</label>
            <input className="input" value={form.client} onChange={e => set('client', e.target.value)} placeholder="ACME Corp" />
          </div>
          <div>
            <label className="label">Estado</label>
            <select className="select" value={form.status} onChange={e => set('status', e.target.value)}>
              {STATUSES.map(s => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Nivel de riesgo</label>
            <select className="select" value={form.risk_level} onChange={e => set('risk_level', e.target.value)}>
              {RISK_LEVELS.map(r => <option key={r} value={r}>{r}</option>)}
            </select>
          </div>
          <div className="col-span-2">
            <label className="label">Activos autorizados *</label>
            <textarea className="input h-20 resize-none" value={form.scope} onChange={e => set('scope', e.target.value)}
              placeholder="192.0.2.0/24, example.com, app.example.com" />
          </div>
          <div className="col-span-2">
            <label className="label">Descripción</label>
            <textarea className="input h-16 resize-none" value={form.description} onChange={e => set('description', e.target.value)} />
          </div>
        </div>
      )}

      {creating && step === 1 && (
        <div className="space-y-3">
          <div>
            <label className="label">Tipo de proyecto / estrategia recomendada</label>
            <div className="grid grid-cols-1 gap-3">
              {PROJECT_TYPES.map(item => {
                const Icon = item.icon
                const selected = form.project_type === item.value
                return (
                  <button key={item.value} type="button" onClick={() => setForm(f=>({...f,project_type:item.value,roe_methodology:PROFILE_METHODOLOGY[item.value]}))}
                    className={`text-left rounded-xl border p-4 transition-all ${selected ? 'border-accent bg-accent-glow' : 'border-bg-600 hover:border-accent/40'}`}>
                    <div className="flex items-start gap-3">
                      <div className="w-9 h-9 rounded-xl bg-bg-900 border border-bg-700 flex items-center justify-center">
                        <Icon size={16} className="text-accent" />
                      </div>
                      <div>
                        <div className={`text-sm font-semibold ${selected ? 'text-accent' : 'text-slate-100'}`}>{item.label}</div>
                        <div className="text-xs text-slate-400 mt-1">{item.description}</div>
                      </div>
                    </div>
                  </button>
                )
              })}
            </div>
          </div>
          <div className="card-glow !p-4">
            <div className="text-sm font-semibold text-slate-100 flex items-center gap-2"><ClipboardCheck size={14} className="text-accent" /> Modelo ejemplar: {selectedMethodology.profile_name}</div>
            <p className="mt-2 text-xs text-slate-400">{selectedMethodology.objective}</p>
            <div className="mt-2 text-xs text-slate-500"><b className="text-slate-300">Basado en:</b> {selectedMethodology.framework}</div>
            <div className="mt-3 space-y-3">
              {selectedMethodology.phases.map(phase => (
                <div key={phase.name} className="bg-bg-900 border border-bg-700 rounded-lg p-3">
                  <div className="text-xs font-mono text-accent">Fase {phase.position}</div>
                  <div className="text-sm font-medium text-slate-200 mt-1">{phase.name}</div>
                  <div className="text-xs text-slate-500 mt-1">{phase.why}</div>
                  <div className="text-[11px] text-slate-400 mt-2"><b>Evidencia:</b> {phase.evidence.join(' · ')}</div>
                </div>
              ))}
            </div>
            <div className="mt-3 rounded-lg border border-bg-700 bg-bg-950 p-3 text-xs text-slate-400">Además se crearán {selectedPlan.length} tareas técnicas iniciales. No se ejecutan automáticamente: el auditor revisa alcance y autorización antes de iniciarlas.</div>
            <div className="mt-3 rounded-lg border border-accent/30 bg-accent-glow p-3"><div className="text-xs font-semibold text-slate-200">Pool sugerido para este perfil</div><div className="mt-2 flex flex-wrap gap-1">{[...new Set(selectedMethodology.phases.flatMap(p=>p.tools))].map(tool=><span key={tool} className="badge-info">{tool}</span>)}</div><p className="mt-2 text-[11px] text-slate-500">Es una recomendación ordenada por fase; la disponibilidad y las RoE determinan cuáles pueden ejecutarse.</p></div>
          </div>
        </div>
      )}

      {creating && step === 2 && (
        <div className="space-y-4">
          <div className="card-glow !p-4">
            <div className="text-sm font-semibold text-slate-100">RoE (Rules of Engagement, reglas de compromiso) y alcance operativo</div>
            <p className="text-xs text-slate-500 mt-2">
              Estos controles habilitan validaciones sensibles como PoC controlada, SQLMap, Hydra, Masscan y Kerberos.
            </p>
            <div className="mt-4 rounded-lg border border-accent/30 bg-accent-glow p-3 text-xs text-slate-300">Se guardarán junto con la auditoría y podrán modificarse después desde el expediente.</div>
          </div>

          {(
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Fecha inicio</label>
                <input className="input" type="date" value={form.roe_start_date} onChange={e => set('roe_start_date', e.target.value)} />
              </div>
              <div>
                <label className="label">Fecha fin</label>
                <input className="input" type="date" value={form.roe_end_date} onChange={e => set('roe_end_date', e.target.value)} />
              </div>
              <div>
                <label className="label">Ventana autorizada</label>
                <input className="input font-mono" value={form.roe_testing_hours} onChange={e => set('roe_testing_hours', e.target.value)} placeholder="09:00-18:00" />
              </div>
              <div>
                <label className="label">Rate limit</label>
                <input className="input" type="number" min="0" value={form.roe_max_request_rate} onChange={e => set('roe_max_request_rate', parseInt(e.target.value || '0'))} />
              </div>
              <div>
                <label className="label">Metodología</label>
                <select className="select" value={form.roe_methodology} onChange={e => set('roe_methodology', e.target.value)}>
                  {METHODOLOGY_OPTIONS.map(m=><option key={m.value} value={m.value}>{m.label}</option>)}
                </select>
                <p className="mt-1 text-xs text-slate-500">Se recomienda según el perfil, pero podés seleccionar otra base metodológica.</p>
              </div>
              <div>
                <label className="label">Tipo</label>
                <select className="select" value={form.roe_pentest_type} onChange={e => set('roe_pentest_type', e.target.value)}>
                  <option value="blackbox">Blackbox</option>
                  <option value="graybox">Graybox</option>
                  <option value="whitebox">Whitebox</option>
                </select>
              </div>
              <div className="col-span-2">
                <label className="label">Autorización / carta</label>
                <textarea className="input h-20 resize-none" value={form.roe_authorization_letter} onChange={e => set('roe_authorization_letter', e.target.value)}
                  placeholder="Referencia de contrato, ticket, correo o autorización formal." />
              </div>
              <div>
                <label className="label">Firmante / responsable</label>
                <input className="input" value={form.roe_signed_by} onChange={e => set('roe_signed_by', e.target.value)} placeholder="Nombre del autorizante" />
              </div>
              <div>
                <label className="label">Contacto emergencia</label>
                <input className="input" value={form.roe_emergency_contact} onChange={e => set('roe_emergency_contact', e.target.value)} placeholder="Nombre, email o teléfono" />
              </div>
              <div>
                <label className="label">IPs excluidas</label>
                <textarea className="input h-16 resize-none font-mono text-xs" value={form.roe_excluded_ips} onChange={e => set('roe_excluded_ips', e.target.value)} placeholder="203.0.113.5, 192.0.2.100" />
              </div>
              <div>
                <label className="label">Paths excluidos</label>
                <textarea className="input h-16 resize-none font-mono text-xs" value={form.roe_excluded_paths} onChange={e => set('roe_excluded_paths', e.target.value)} placeholder="/logout, /payments" />
              </div>
              <div className="col-span-2">
                <label className="label">Notas RoE</label>
                <textarea className="input h-16 resize-none" value={form.roe_notes} onChange={e => set('roe_notes', e.target.value)} placeholder="Restricciones, criterios de parada, contactos, observaciones." />
              </div>
            </div>
          )}
        </div>
      )}

      {creating && step === 3 && (
        <div className="space-y-4">
          <div className="card-glow !p-4">
            <div className="text-sm font-semibold text-slate-100">Arranque operativo recomendado</div>
            <p className="text-xs text-slate-500 mt-2">
              Si activas este bloque, al crear el proyecto se registrarán tareas iniciales de análisis como scans pendientes
              y una nota metodológica para orientar el engagement desde el primer minuto.
            </p>
            <div className="mt-4 rounded-lg border border-accent/30 bg-accent-glow p-3 text-xs text-slate-300">AuditFabric creará este plan como guía. Son tareas pendientes: ninguna herramienta se ejecuta automáticamente.</div>
          </div>
          <div className="grid grid-cols-1 gap-3">
            {selectedPlan.map((stepPlan, index) => (
              <div key={stepPlan.name} className="rounded-xl border border-bg-700 bg-bg-900 p-4">
                <div className="text-xs font-mono text-accent">{stepPlan.type}</div>
                <div className="text-sm font-semibold text-slate-100 mt-1">{stepPlan.name}</div>
                <div className="text-xs text-slate-500 mt-1">{stepPlan.description}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="flex gap-3 justify-end pt-2">
        <button className="btn-ghost" onClick={onCancel}>Cancelar</button>
        {creating && step > 0 && <button className="btn-ghost" onClick={() => setStep(step - 1)}>Atrás</button>}
        {creating && step < 3 && <button className="btn-primary" onClick={() => setStep(step + 1)} disabled={!stepValid}>Continuar</button>}
        {(!creating || step === 3) && (
          <button className="btn-primary" onClick={submit} disabled={!form.name || submitting}>
            {submitting ? (initial.id ? 'Guardando…' : 'Creando…') : (initial.id ? 'Guardar cambios' : 'Crear proyecto')}
          </button>
        )}
      </div>
    </div>
  )
}

export default function Projects() {
  const navigate  = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const [data, setData]     = useState([])
  const [loading, setLoading] = useState(true)
  const [modal, setModal]   = useState(null)  // null | 'create' | project obj
  const [toDelete, setToDelete] = useState(null)
  const [deleting, setDeleting] = useState(false)
  const [toast, setToast]   = useState(null)
  const saveInFlight = useRef(false)

  const load = async () => {
    setLoading(true)
    try { setData(await api.list()) } catch(e) { console.error(e) } finally { setLoading(false) }
  }
  useEffect(() => { load() }, [])
  useEffect(() => {
    if (searchParams.get('new') === '1') {
      setModal('create')
      setSearchParams({}, { replace: true })
    }
  }, [searchParams, setSearchParams])

  const showToast = (msg, type = 'ok') => {
    setToast({ msg, type })
    setTimeout(() => setToast(null), 3000)
  }

  const handleSave = async (form) => {
    if (saveInFlight.current) return
    saveInFlight.current = true
    try {
      if (form.id) {
        await api.update(form.id, form)
        showToast('Proyecto actualizado')
      } else {
        const project = await api.create({
          name: form.name,
          description: form.description,
          client: form.client,
          scope: form.scope,
          status: form.status,
          risk_level: form.risk_level,
        })

        if (project.deduplicated) {
          showToast('La solicitud ya había sido procesada; se reutilizó el proyecto existente', 'warn')
          localStorage.setItem('sp_active_project', project.id)
          setModal(null)
          navigate('/setup')
          await load()
          return
        }

        if (form.create_roe) {
          await roeApi.save({
            project_id: project.id,
            start_date: form.roe_start_date || null,
            end_date: form.roe_end_date || null,
            testing_hours: form.roe_testing_hours,
            excluded_ips: form.roe_excluded_ips,
            excluded_paths: form.roe_excluded_paths,
            max_request_rate: form.roe_max_request_rate,
            emergency_contact: form.roe_emergency_contact,
            authorization_letter: form.roe_authorization_letter,
            methodology: form.roe_methodology,
            pentest_type: form.roe_pentest_type,
            notes: form.roe_notes,
            signed_by: form.roe_signed_by,
          })
        }

        const methodology = buildMethodology(form)
        if (form.bootstrap_plan) {
          const plan = RECOMMENDED_PLANS[form.project_type] || RECOMMENDED_PLANS.hybrid
          await Promise.all(plan.map(item => scansApi.create({
            project_id: project.id,
            name: item.name,
            type: item.type,
            target: form.scope || form.client || form.name,
            config: {
              recommended: true,
              description: item.description,
              project_type: form.project_type,
              methodology: methodology.framework,
            },
          })))

        }
        await Promise.all([
          notesApi.create({project_id:project.id,title:`Playbook ${methodology.profile_name}`,note_type:'audit_plan',content:JSON.stringify(methodology,null,2)}),
          notesApi.create({project_id:project.id,title:'Cómo comenzar esta auditoría',note_type:'audit_onboarding',content:JSON.stringify({next_phase:methodology.phases[0].name,reason:methodology.phases[0].why,activities:methodology.phases[0].activities,evidence:methodology.phases[0].evidence},null,2)}),
        ])

        showToast(form.bootstrap_plan ? 'Auditoría creada con playbook y tareas iniciales' : 'Auditoría creada con playbook guiado')
        localStorage.setItem('sp_active_project', project.id)
        navigate('/setup')
      }
      setModal(null)
      load()
    } catch(e) { showToast(e.message, 'error') }
    finally { saveInFlight.current = false }
  }

  const handleDelete = async () => {
    setDeleting(true)
    try {
      await api.delete(toDelete.id)
      if (localStorage.getItem('sp_active_project') === toDelete.id) localStorage.removeItem('sp_active_project')
      showToast('Proyecto eliminado')
      setToDelete(null)
      await load()
    } catch(e) { showToast(e.message, 'error') }
    finally { setDeleting(false) }
  }

  const RISK_COLOR = { critical: 'text-danger', high: 'text-warn', medium: 'text-purple', low: 'text-ok' }

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <PageHeader
        title="Auditorías y proyectos"
        subtitle="Crea una evaluación nueva o abre un expediente para continuar donde quedó."
        action={
          <button className="btn-primary flex items-center gap-2" onClick={() => setModal('create')}>
            <Plus size={15} /> Nueva auditoría
          </button>
        }
      />

      {loading ? (
        <div className="flex justify-center py-16"><Spinner size={28} /></div>
      ) : data.length === 0 ? (
        <Empty message="No hay proyectos. Creá el primero." icon={FolderOpen} />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {data.map(p => (
            <div key={p.id} className="card-glow group flex flex-col gap-4 hover:border-accent/40 transition-colors cursor-pointer"
              onClick={() => navigate(`/projects/${p.id}`)}>
              <div className="flex items-start justify-between gap-2">
                <div className="flex-1 min-w-0">
                  <div className="text-sm font-semibold text-slate-100 truncate">{p.name}</div>
                  <div className="text-xs text-slate-500 mt-0.5 truncate">{p.client || '—'}</div>
                </div>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                <StatusBadge status={p.status} />
                <span className={`text-xs font-mono font-medium ${RISK_COLOR[p.risk_level] || 'text-slate-400'}`}>
                  ● {p.risk_level}
                </span>
              </div>

              {p.scope && (
                <p className="text-xs text-slate-500 font-mono truncate">{p.scope}</p>
              )}

              <div className="grid grid-cols-3 gap-2 pt-2 border-t border-bg-700">
                <div className="text-center">
                  <div className="text-base font-bold text-danger font-mono">{p.stats?.critical || 0}</div>
                  <div className="text-xs text-slate-600">críticas</div>
                </div>
                <div className="text-center">
                  <div className="text-base font-bold text-purple font-mono">{p.stats?.vulnerabilities || 0}</div>
                  <div className="text-xs text-slate-600">vulns</div>
                </div>
                <div className="text-center">
                  <div className="text-base font-bold text-warn font-mono">{p.stats?.open_alerts || 0}</div>
                  <div className="text-xs text-slate-600">alertas</div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 border-t border-bg-700 pt-3">
                <button className="btn-primary flex items-center gap-1.5 text-xs" onClick={e=>{e.stopPropagation();navigate(`/projects/${p.id}`)}}><ExternalLink size={12}/> Continuar</button>
                <button className="btn-ghost flex items-center gap-1.5 text-xs" onClick={e=>{e.stopPropagation();setModal(p)}}><Edit2 size={12}/> Editar datos</button>
                <button className="btn-ghost ml-auto flex items-center gap-1.5 text-xs text-danger border-danger/30 hover:border-danger" onClick={e=>{e.stopPropagation();setToDelete(p)}}><Trash2 size={12}/> Eliminar</button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Create/Edit modal */}
      {(modal === 'create' || (modal && modal.id)) && (
        <Modal title={modal === 'create' ? 'Nueva auditoría' : `Editar: ${modal.name}`} onClose={() => setModal(null)}>
          <ProjectForm initial={modal === 'create' ? {} : modal} onSave={handleSave} onCancel={() => setModal(null)} />
        </Modal>
      )}

      {toDelete && (
        <Confirm
          message={`¿Eliminar el proyecto "${toDelete.name}" y todos sus datos?`}
          onConfirm={handleDelete}
          onCancel={() => setToDelete(null)}
          busy={deleting}
          confirmLabel="Eliminar definitivamente"
        />
      )}

      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  )
}

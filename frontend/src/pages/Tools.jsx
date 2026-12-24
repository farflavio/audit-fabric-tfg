import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { PageHeader, Spinner, Toast } from '../components/ui'
import { SaveToProjectModal } from '../components/SaveToProjectModal'
import { TacticalAnalysis } from '../components/TacticalAnalysis'
import { projects as projectsApi, roe as roeApi } from '../services/api'
import {
  Terminal, Wifi, Globe, Search, Zap, Shield,
  Play, CheckCircle, XCircle, AlertTriangle,
  FolderPlus, Brain, Lock, Key, Database, ClipboardCheck, ExternalLink, Mail, PackageSearch, Info, Gauge
} from 'lucide-react'

const API = '/api/tools'
const HIGH_IMPACT_TOOLS = new Set(['hydra', 'masscan', 'sqlmap', 'kerbrute', 'impacket', 'netexec', 'exploit-validation'])
const PASSIVE_OR_LOCAL_TOOLS = new Set(['osint','subdomain','crtsh','shodan','searchsploit','exploit-suggest','revshell'])
const MVP_TOOLS = new Set(['nmap', 'nuclei', 'zap'])
const MVP_TOOL_LABELS = { nmap: 'Nmap', nuclei: 'Nuclei', zap: 'OWASP ZAP' }
const TOOL_GROUPS = [
  { id: 'all', label: 'Vista completa', desc: 'Todas las capacidades disponibles', objective: 'Visión integral del arsenal técnico', deliverable: 'Inventario de herramientas, estado operativo y evidencia reutilizable' },
  { id: 'recon', label: '1. Reconnaissance', desc: 'OSINT, DNS, puertos y exposición', objective: 'Identificar activos, dominios, servicios, owners técnicos y señales públicas antes de tocar la aplicación', deliverable: 'Mapa de superficie, activos verificables y objetivos priorizados' },
  { id: 'weaponization', label: '2. Weaponization', desc: 'Hipótesis, CVEs y preparación', objective: 'Convertir versiones, banners y tecnologías en hipótesis técnicas validables sin ejecutar impacto innecesario', deliverable: 'Lista de CVEs, PoCs públicas, prerequisitos y riesgos de validación' },
  { id: 'delivery', label: '3. Delivery', desc: 'Rutas, parámetros y entrada web', objective: 'Descubrir rutas, parámetros, formularios, WAF/CDN, correo y caminos de entrega explotables', deliverable: 'Inventario de endpoints, parámetros, tecnologías y controles visibles' },
  { id: 'exploitation', label: '4. Exploitation', desc: 'Validación controlada', objective: 'Confirmar explotabilidad con pruebas trazables, no destructivas y alineadas al RoE', deliverable: 'Evidencia técnica lista para informe, retest y bug bounty' },
  { id: 'access', label: '5-6. Access/C2 Review', desc: 'Credenciales, AD y rutas internas', objective: 'Validar exposición de credenciales, Kerberos, SMB, shares y caminos AD sin persistencia ni C2 real', deliverable: 'Evidencia de acceso, exposición Windows/AD y rutas de ataque defendibles' },
  { id: 'impact', label: '7. Actions on Objectives', desc: 'Impacto, código y supply chain', objective: 'Medir impacto sobre secretos, dependencias, contenedores, correo y repositorios', deliverable: 'Hallazgos exportables, severidad justificable y plan de remediación' },
]
const TOOL_GROUP_META = TOOL_GROUPS.reduce((acc, item) => ({ ...acc, [item.id]: item }), {})
const READINESS_LABELS = {
  authorization_letter: 'Carta/autorización',
  date_window: 'Fechas autorizadas',
  testing_hours: 'Ventana horaria',
  methodology: 'Metodología',
  signed_by: 'Responsable firmante',
  scope_defined: 'Alcance del proyecto',
  rate_limit_defined: 'Límite de requests',
}
const POLICY_GUIDANCE = {
  scope_defined: { title: 'Falta definir el alcance', why: 'Nmap es una prueba activa y solo puede ejecutarse contra activos expresamente autorizados.', fix: 'Abre el proyecto y registra IPs, rangos CIDR o dominios permitidos en el alcance.' },
  date_window: { title: 'Faltan las fechas autorizadas', why: 'La prueba debe quedar dentro del período aprobado para el engagement.', fix: 'Completa la fecha de inicio y fin en las reglas de engagement (RoE).' },
  authorization_letter: { title: 'Falta la autorización', why: 'Las técnicas de mayor impacto requieren una referencia verificable de autorización.', fix: 'Carga la carta, ticket o referencia de autorización en las RoE.' },
  rate_limit_defined: { title: 'Falta el límite operativo', why: 'El límite reduce el riesgo de degradar el servicio auditado.', fix: 'Define el máximo de solicitudes por segundo en las RoE.' },
  target_fuera_de_scope_textual: { title: 'El objetivo no está en el alcance', why: 'El target escrito no coincide con ninguna IP, red CIDR o dominio autorizado.', fix: 'Corrige el objetivo o incorpora explícitamente ese activo al alcance del proyecto.' },
  target_marcado_como_excluido: { title: 'El objetivo está excluido', why: 'Las RoE indican que este activo no debe probarse.', fix: 'Usa un objetivo permitido o revisa la exclusión con quien autorizó la auditoría.' },
  path_marcado_como_excluido: { title: 'La ruta está excluida', why: 'Las RoE protegen expresamente esta ruta de pruebas activas.', fix: 'Usa una ruta permitida o actualiza formalmente las exclusiones.' },
  fuera_de_ventana_horaria: { title: 'Fuera de la ventana horaria', why: 'La hora actual del servidor no está dentro del horario autorizado.', fix: 'Espera a la ventana indicada o actualiza el horario de las RoE si existe autorización.' },
}
const NMAP_PROFILE_HELP = {
  quick: {
    title: 'Quick — Top 100 puertos',
    what: 'Revisa los 100 puertos TCP más comunes para obtener una primera fotografía rápida de exposición.',
    when: 'Ideal para reconocimiento inicial, validaciones frecuentes o cuando querés minimizar tiempo y tráfico.',
    impact: 'Bajo a medio',
    evidence: 'Hosts visibles, puertos abiertos y servicios detectados en el conjunto más común.',
  },
  full: {
    title: 'Full — Todos los puertos + versiones',
    what: 'Amplía la cobertura a todo el espacio TCP y además intenta identificar servicio y versión.',
    when: 'Útil cuando necesitás inventario exhaustivo o confirmar superficie antes de una evaluación más profunda.',
    impact: 'Medio',
    evidence: 'Mayor cobertura de puertos y fingerprints de servicios/versiones. Puede tardar bastante más.',
  },
  stealth: {
    title: 'Stealth — SYN scan',
    what: 'Usa un sondeo TCP SYN para determinar puertos accesibles sin completar una conexión TCP normal.',
    when: 'Adecuado para descubrimiento técnico controlado cuando querés reducir conexiones completas.',
    impact: 'Medio',
    evidence: 'Estado de puertos TCP. Sigue siendo una prueba activa y puede quedar registrada por IDS/IPS.',
  },
  vuln: {
    title: 'Vuln — Scripts NSE',
    what: 'Además del descubrimiento, ejecuta scripts NSE orientados a detectar configuraciones o vulnerabilidades conocidas.',
    when: 'Usalo después del reconocimiento básico y sólo cuando el RoE permite validaciones activas.',
    impact: 'Medio a alto',
    evidence: 'Resultados de scripts NSE que deben revisarse antes de afirmar una vulnerabilidad como demostrada.',
  },
  udp: {
    title: 'UDP — Top 100 UDP',
    what: 'Explora los puertos UDP más comunes, donde suelen aparecer DNS, SNMP, NTP, VPN y otros servicios.',
    when: 'Conviene cuando el alcance incluye infraestructura o servicios que no usan TCP.',
    impact: 'Medio',
    evidence: 'Puertos/servicios UDP observados. Puede ser más lento y producir estados ambiguos que requieren validación.',
  },
}

const SMB_PROFILE_HELP = {
  quick: {
    title: 'Quick — Identificación SMB',
    what: 'Identifica versión/sistema SMB y dominio cuando el servidor permite responder.',
    when: 'Primera comprobación con menor tiempo y tráfico.',
    impact: 'Bajo',
    evidence: 'Señales técnicas del servicio SMB; no implica autenticación ni acceso a archivos.',
  },
  shares: {
    title: 'Shares — Recursos compartidos',
    what: 'Revisa nombres de recursos compartidos publicados usando las opciones de enumeración disponibles.',
    when: 'Validación puntual de exposición de shares en equipos autorizados.',
    impact: 'Bajo a medio',
    evidence: 'Lista de recursos que el servidor permite enumerar sin credenciales configuradas.',
  },
  users: {
    title: 'Users — Usuarios y grupos',
    what: 'Intenta enumerar usuarios y grupos SMB permitidos por el servidor.',
    when: 'Auditorías internas autorizadas de Windows/AD, después de confirmar que SMB está disponible.',
    impact: 'Medio',
    evidence: 'Usuarios/grupos visibles sin autenticación; la ausencia de datos no confirma inexistencia.',
  },
  full: {
    title: 'Full — Enumeración SMB completa',
    what: 'Combina identificación del servidor, recursos, usuarios y grupos cuando las herramientas lo soportan.',
    when: 'Revisión profunda de equipos dentro del alcance y ventana definida en las RoE.',
    impact: 'Medio',
    evidence: 'Evidencia consolidada de enumeración SMB; duración y resultados dependen de permisos y filtros.',
  },
}

const NUCLEI_PROFILE_HELP = {
  pro: {
    title: 'Pro — cobertura amplia por severidad',
    what: 'Selecciona todos los templates compatibles con la severidad elegida, sin restringir por etiquetas. El número de templates se verifica antes del escaneo.',
    when: 'Útil para una revisión web más completa cuando el objetivo y la ventana están autorizados.',
    impact: 'Medio',
    evidence: 'Coincidencias de templates que AuditFabric registra como candidatos V0 hasta revisión.',
  },
  standard: {
    title: 'Standard — CVE, exposición y configuración',
    what: 'Filtra por severidad y por etiquetas cve, exposure y misconfig. Menor cobertura que Pro, mostrada explícitamente.',
    when: 'Recomendado para un primer pase, retest o cuando querés limitar volumen de requests.',
    impact: 'Bajo a medio',
    evidence: 'Hallazgos candidatos según severidad seleccionada.',
  },
}

const NUCLEI_SEVERITY_HELP = {
  critical: 'Reduce el análisis a señales críticas. Menor volumen, pero puede omitir problemas de menor severidad que ayuden a entender la superficie.',
  'high,critical': 'Busca hallazgos altos y críticos. Buen equilibrio para una primera priorización.',
  'medium,high,critical': 'Incluye severidad media en adelante. Aumenta cobertura y cantidad de requests/resultados.',
  'info,low,medium,high,critical': 'Ejecuta todo el rango de severidades. Máxima cobertura y mayor volumen de resultados.',
}

const TRIVY_SCAN_HELP = {
  image: {
    title: 'Image',
    what: 'Analiza una imagen de contenedor y sus paquetes/dependencias conocidas.',
    when: 'Para imágenes Docker/OCI antes de desplegarlas o como control de supply chain.',
    impact: 'Local / bajo',
    evidence: 'Paquetes, versiones y vulnerabilidades correlacionadas con la base de Trivy.',
  },
  fs: {
    title: 'Filesystem',
    what: 'Escanea un directorio local buscando dependencias, configuraciones y artefactos vulnerables.',
    when: 'Para revisar código o aplicaciones ya disponibles en el host de AuditFabric.',
    impact: 'Local / bajo',
    evidence: 'Hallazgos sobre archivos y dependencias del filesystem analizado.',
  },
  repo: {
    title: 'Repository',
    what: 'Analiza un repositorio de código como unidad de supply chain.',
    when: 'Para evaluar dependencias y riesgos antes de integrar o liberar una versión.',
    impact: 'Local / bajo',
    evidence: 'Vulnerabilidades y problemas asociados al contenido del repositorio.',
  },
}

function OptionGuide({info, note}) {
  if (!info && !note) return null
  const data = typeof info === 'string' ? { what: info } : info
  return <div className="option-guide rounded-lg border border-bg-700 bg-bg-950/70 p-3">
    <div className="flex items-start gap-2">
      <div className="option-guide-icon mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-accent/40 bg-accent-glow text-accent"><Info size={13}/></div>
      <div className="min-w-0 flex-1">
        {data?.title&&<div className="text-xs font-semibold text-slate-200">{data.title}</div>}
        {data?.what&&<div className="mt-1 text-xs leading-relaxed text-slate-400"><span className="text-slate-300">Qué hace:</span> {data.what}</div>}
        {data?.when&&<div className="mt-1 text-xs leading-relaxed text-slate-400"><span className="text-accent">Cuándo usarlo:</span> {data.when}</div>}
        <div className="mt-2 flex flex-wrap gap-2">
          {data?.impact&&<span className="badge-accepted"><Gauge size={10}/> Impacto: {data.impact}</span>}
          {data?.evidence&&<span className="text-[10px] text-slate-500">Evidencia: {data.evidence}</span>}
        </div>
        {note&&<div className="mt-2 text-[10px] text-warn">{note}</div>}
      </div>
    </div>
  </div>
}

function getToken() { return localStorage.getItem('sp_token') }

const TOOL_EVIDENCE_META = {
  shodan: {
    source: 'Shodan',
    evidenceType: 'Fuente pasiva / indexada',
    limitation: 'Puede incluir datos historicos o vistos por Shodan; no confirma por si solo que el registro exista hoy en el DNS autoritativo.',
  },
  subdomain: {
    source: 'Subfinder + brute DNS + resolucion local',
    evidenceType: 'Mixta: pasiva y DNS actual',
    limitation: 'Los subdominios de fuentes pasivas se validan con resolucion local cuando es posible; confirmar hallazgos criticos contra NS autoritativos.',
  },
  harvester: {
    source: 'theHarvester o fallback subfinder + crt.sh',
    evidenceType: 'OSINT / fuente pasiva',
    limitation: 'Puede incluir nombres publicados en buscadores, CT logs u otras fuentes historicas; no implica servicio activo.',
  },
  osint: {
    source: 'Consultas OSINT y resolucion publica',
    evidenceType: 'Contexto externo',
    limitation: 'La informacion externa puede estar cacheada o desactualizada; validar impacto con una prueba actual autorizada.',
  },
  mailsec: {
    source: 'DNS publico actual',
    evidenceType: 'Registros MX/TXT consultados al momento del analisis',
    limitation: 'La respuesta depende del resolver y cache DNS; para disputa tecnica confirmar contra NS autoritativos.',
  },
  nmap: {
    source: 'Escaneo activo',
    evidenceType: 'Observacion directa del objetivo',
    limitation: 'Representa el estado visible desde el origen del escaneo durante la ventana de prueba.',
  },
  nuclei: {
    source: 'Nuclei templates',
    evidenceType: 'Validacion tecnica activa',
    limitation: 'El resultado depende de la template, version y alcance autorizado; revisar request/response antes de afirmar explotabilidad.',
  },
  zap: {
    source: 'OWASP ZAP',
    evidenceType: 'DAST web autorizado',
    limitation: 'Los alertas de ZAP requieren revision humana y validacion contextual antes de afirmar impacto o explotabilidad.',
  },
  'web-recon': { source: 'Reconocimiento web combinado', evidenceType: 'Observacion activa y fingerprinting', limitation: 'Representa el estado HTTP visible durante la ventana de prueba.' },
  whatweb: { source: 'WhatWeb', evidenceType: 'Fingerprinting web activo', limitation: 'Tecnologias inferidas por banners, HTML y respuestas; validar versiones antes de asociar CVEs.' },
  wafw00f: { source: 'Wafw00f', evidenceType: 'Deteccion activa de WAF/CDN', limitation: 'Resultado heuristico; confirmar con pruebas controladas y cabeceras/respuestas.' },
  testssl: { source: 'testssl.sh', evidenceType: 'Validacion activa TLS/SSL', limitation: 'Representa la configuracion TLS observada al momento del analisis.' },
  sslscan: { source: 'sslscan', evidenceType: 'Validacion activa TLS/SSL', limitation: 'Representa certificados/cifrados visibles al momento del analisis.' },
  trivy: { source: 'Trivy vulnerability DB', evidenceType: 'Analisis local de dependencias/contenedores', limitation: 'Correlaciona paquetes/versiones con bases de vulnerabilidades; validar explotabilidad en contexto.' },
  hydra: { source: 'Hydra', evidenceType: 'Validacion activa de credenciales', limitation: 'Debe ejecutarse solo con autorizacion, listas acotadas y evidencia minima.' },
  masscan: { source: 'Exposure Discovery', evidenceType: 'Descubrimiento activo con Masscan, Naabu y Nmap', limitation: 'En dominios detras de CDN/WAF puede medir el edge y no el origen; confirmar origen solo con autorizacion explicita.' },
  ffuf: { source: 'ffuf', evidenceType: 'Fuzzing activo de rutas/hosts', limitation: 'Resultados dependen de wordlist, filtros y respuestas diferenciales del servidor.' },
  httpx: { source: 'httpx', evidenceType: 'Sondeo HTTP activo', limitation: 'Muestra estado web visible al momento del analisis; tecnologias son inferidas.' },
  banner: { source: 'Banner grabbing', evidenceType: 'Observacion activa de servicio', limitation: 'Los banners pueden ser incompletos, falsos o estar detras de proxies.' },
  sqlmap: { source: 'SQLMap', evidenceType: 'Validacion activa de inyeccion SQL', limitation: 'Revisar payloads, parametros y RoE antes de afirmar impacto.' },
  'exploit-validation': { source: 'Validacion controlada AuditFabric', evidenceType: 'Correlacion de evidencia activa y pasiva', limitation: 'Puede producir candidatos si no hay prueba confirmatoria; revisar nivel de validacion.' },
  searchsploit: { source: 'Exploit-DB / SearchSploit', evidenceType: 'Fuente publica de exploits', limitation: 'La existencia de PoC publica no confirma explotabilidad del objetivo.' },
  hashcat: { source: 'Hashcat', evidenceType: 'Validacion local de hashes', limitation: 'Impacto depende de origen del hash, politicas de contrasena y autorizacion.' },
  john: { source: 'John the Ripper', evidenceType: 'Validacion local de hashes', limitation: 'Impacto depende de origen del hash, politicas de contrasena y autorizacion.' },
  kerbrute: { source: 'Kerbrute', evidenceType: 'Validacion activa Kerberos/AD', limitation: 'Ejecutar con cuidado por lockouts y ventana autorizada.' },
  netexec: { source: 'NetExec', evidenceType: 'Enumeracion/validacion activa Windows/AD', limitation: 'Resultados dependen de credenciales, permisos y visibilidad de red.' },
  gobuster: { source: 'Gobuster', evidenceType: 'Discovery activo por wordlist', limitation: 'Resultados dependen de wordlist, codigos HTTP y filtros configurados.' },
  katana: { source: 'Katana', evidenceType: 'Crawling activo/pasivo web', limitation: 'Cobertura depende de enlaces visibles, JS renderizado y alcance permitido.' },
  arjun: { source: 'Arjun', evidenceType: 'Discovery activo de parametros', limitation: 'Parametros candidatos deben validarse funcionalmente antes de elevar hallazgos.' },
  dalfox: { source: 'Dalfox', evidenceType: 'Validacion activa XSS', limitation: 'Revisar payload, contexto de reflejo/ejecucion y evidencia reproducible.' },
  enum4linux: { source: 'Enum4linux / SMB', evidenceType: 'Enumeracion activa SMB/Windows', limitation: 'Resultados dependen de permisos anonimos/credenciales y configuracion SMB.' },
  semgrep: { source: 'Semgrep rules', evidenceType: 'Analisis estatico de codigo', limitation: 'Hallazgos SAST requieren revision de contexto y flujo para confirmar impacto.' },
  gitleaks: { source: 'Gitleaks rules', evidenceType: 'Analisis local de secretos', limitation: 'Confirmar vigencia del secreto y rotar sin exponer valores sensibles en el informe.' },
}

function evidenceMetaFor(tool, result) {
  const meta = result?.evidence_metadata || result?.evidence_meta || TOOL_EVIDENCE_META[tool] || {
    source: result?.source || tool,
    evidenceType: 'Salida de herramienta',
    limitation: 'Interpretar junto con alcance, momento de ejecucion y permisos de la prueba.',
  }
  return {
    source: meta.source || result?.source || tool,
    evidenceType: meta.evidence_type || meta.evidenceType || 'Salida de herramienta',
    limitation: meta.limitation || meta.note || 'Interpretar junto con alcance, momento de ejecucion y permisos de la prueba.',
  }
}

function EvidenceProvenance({ tool, result }) {
  if (!result || result.status === 'error' || result.status === 'timeout') return null
  const meta = evidenceMetaFor(tool, result)
  return (
    <div className="bg-bg-950 border border-bg-700 rounded-lg p-3 text-xs text-slate-300">
      <div className="flex flex-wrap gap-2 mb-1">
        <span className="badge-info">Fuente: {meta.source}</span>
        <span className="badge-accepted">{meta.evidenceType}</span>
      </div>
      <div className="text-slate-500">{meta.limitation}</div>
    </div>
  )
}

async function callTool(endpoint, body, projectId='', target='') {
  const res = await fetch(`${API}${endpoint}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${getToken()}`, ...(projectId ? {'X-AuditFabric-Project': projectId, 'X-AuditFabric-Target': target || ''} : {}) },
    body: JSON.stringify(body),
  })
  const data = await res.json().catch(()=>({detail:`Error HTTP ${res.status}`}))
  if (!res.ok) throw new Error(typeof data.detail==='string' ? data.detail : data.detail?.message || `Error HTTP ${res.status}`)
  return data
}

// ─── Result renderer ─────────────────────────────────────────
function ResultBlock({ result, tool }) {
  if (!result) return null
  if (result.status === 'partial') {
    return (
      <div className="space-y-2 mt-3">
        <div className="rounded-xl border border-warn bg-warn-glow p-3 text-xs text-warn">
          <AlertTriangle size={14} className="inline mr-2"/>
          Evaluación parcial: algunos datos fueron obtenidos, pero una o más comprobaciones fallaron.
          No se normalizarán como hallazgos confirmados automáticamente.
          {Array.isArray(result.errors) && result.errors.length > 0 && (
            <div className="mt-1 text-slate-300">{result.errors.slice(0, 3).join(' · ')}</div>
          )}
        </div>
        <ResultBlock result={{ ...result, status: 'ok' }} tool={tool}/>
      </div>
    )
  }
  if (result.status === 'error' || result.status === 'timeout') {
    const timedOut = result.status === 'timeout'
    return (
      <div className={`rounded-xl p-4 text-sm mt-3 border ${timedOut ? 'bg-warn-glow border-warn text-warn' : 'bg-danger-glow border-danger text-danger'}`}>
        <div className="font-semibold"><AlertTriangle size={14} className="inline mr-2" />{timedOut ? 'Evaluación incompleta por tiempo límite' : 'Error de ejecución'}</div>
        <p className="mt-1">{result.error || 'Error desconocido'}</p>
        {timedOut && <p className="text-xs text-slate-300 mt-2">No se puede concluir que el objetivo sea seguro o vulnerable. El proceso se interrumpió por duración, no por un hallazgo.</p>}
        {result.advice && <p className="text-xs text-slate-300 mt-2">{result.advice}</p>}
      </div>
    )
  }

  if (tool === 'nuclei') {
    const findings = Array.isArray(result.results) ? result.results : []
    return (
      <div className="mt-3 space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <div className="card border border-bg-600 p-3">
            <div className="text-xs text-slate-500">Findings</div>
            <div className="text-2xl font-bold font-mono text-accent">{result.total_findings ?? findings.length}</div>
          </div>
          <div className="card border border-bg-600 p-3">
            <div className="text-xs text-slate-500">Estado</div>
            <div className="text-sm font-semibold text-ok">{result.status === 'ok' ? 'ejecución válida' : result.status}</div>
          </div>
        </div>
        <div className="rounded-lg border border-bg-600 bg-bg-950 p-3 text-xs text-slate-300">
          Archivos de templates instalados: <strong>{result.templates_available ?? 'no verificado'}</strong>
          {' · '}Perfil: <strong>{result.profile || 'no especificado'}</strong>
          <p className="mt-1 text-slate-400">La cantidad instalada no demuestra cuáles templates se ejecutaron ni que hayan llegado al objetivo. Revisá la evidencia.</p>
        </div>
        {(result.total_findings ?? findings.length) === 0 && (
          <div className="rounded-lg border border-warn/40 bg-bg-950 p-3 text-xs text-slate-400">
            No se encontraron coincidencias en el conjunto seleccionado. Esto NO demuestra que el objetivo esté libre de vulnerabilidades y no verifica por sí solo que cada petición haya llegado al destino.
          </div>
        )}
        {findings.length > 0 && (
          <div className="space-y-2">
            {findings.slice(0, 50).map((item, i) => (
              <div key={i} className="card border border-bg-600 p-3">
                <div className="text-sm font-medium text-slate-200">{item?.info?.name || item?.['template-id'] || 'Finding Nuclei'}</div>
                <div className="text-xs text-slate-500 mt-1">{item?.['matched-at'] || result.target || ''}</div>
                <div className="text-xs text-slate-400 mt-1">Severidad: {item?.info?.severity || 'sin clasificar'}</div>
              </div>
            ))}
          </div>
        )}
        {Array.isArray(result.diagnostics) && result.diagnostics.length > 0 && (
          <details className="text-xs text-slate-500">
            <summary className="cursor-pointer">Mensajes diagnósticos de Nuclei</summary>
            <pre className="mt-2 font-mono whitespace-pre-wrap bg-bg-950 rounded-lg p-3 max-h-48 overflow-auto">{result.diagnostics.join('\n')}</pre>
          </details>
        )}
      </div>
    )
  }

  if (tool === 'zap') {
    const alerts = Array.isArray(result.alerts) ? result.alerts : []
    const counts = result.risk_counts || {}
    return (
      <div className="space-y-3 mt-3">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          {[
            ['High', counts.high || 0],
            ['Medium', counts.medium || 0],
            ['Low', counts.low || 0],
            ['Info', counts.informational || 0],
          ].map(([label, value]) => (
            <div key={label} className="bg-bg-950 rounded-lg p-3">
              <div className="text-xs text-slate-500">{label}</div>
              <div className="font-mono text-lg text-slate-200">{value}</div>
            </div>
          ))}
        </div>
        <div className="text-xs text-slate-500">Total de alertas: <span className="font-mono text-accent">{result.total_alerts ?? alerts.length}</span></div>
        <div className="space-y-2 max-h-80 overflow-y-auto">
          {alerts.slice(0, 40).map((a, i) => (
            <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg px-3 py-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="badge-info">{a.riskdesc || a.risk || 'Info'}</span>
                <span className="text-slate-200 font-medium">{a.name || a.alert || 'Alerta ZAP'}</span>
              </div>
              <div className="font-mono text-slate-500 mt-1 break-all">{a.uri || a.url || result.target}</div>
              {(a.desc || a.description) && <div className="text-slate-400 mt-1">{a.desc || a.description}</div>}
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (tool === 'gobuster' || tool === 'harvester' || tool === 'enum4linux') {
    const rawText = result.raw_output || result.raw || (result.hosts ? result.hosts.join('\n') : '')
    const lines = rawText.split('\n').filter(Boolean)
    return (
      <div className="space-y-3 mt-3">
        <div className="grid grid-cols-2 gap-2">
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500">Estado</div>
            <div className="font-mono text-sm text-ok">{result.status || 'ok'}</div>
          </div>
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500">Líneas de evidencia</div>
            <div className="font-mono text-sm text-slate-200">{lines.length}</div>
          </div>
        </div>
        {lines.length > 0 ? (
          <div className="bg-bg-950 rounded-xl p-3 max-h-72 overflow-y-auto">
            {lines.slice(0, 120).map((line, i) => (
              <div key={i} className="text-xs font-mono text-slate-300 py-0.5 break-all">{line}</div>
            ))}
          </div>
        ) : (
          <div className="bg-bg-950 border border-bg-700 rounded-xl p-3 text-xs text-slate-500">
            La herramienta finalizó sin salida estructurada. Revisar stderr o guardar el resultado como evidencia contextual.
          </div>
        )}
      </div>
    )
  }

  if (tool === 'semgrep' && result.results) {
    const findings = result.results || []
    return (
      <div className="space-y-3 mt-3">
        <div className="grid grid-cols-2 gap-2">
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500">Hallazgos SAST</div>
            <div className="font-mono text-lg text-accent">{findings.length}</div>
          </div>
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500">Errores</div>
            <div className="font-mono text-lg text-slate-200">{result.errors?.length || 0}</div>
          </div>
        </div>
        <div className="space-y-2 max-h-72 overflow-y-auto">
          {findings.slice(0, 25).map((f, i) => (
            <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg px-3 py-2 text-xs">
              <div className="flex items-center gap-2 mb-1">
                <span className="badge-info">{f.extra?.severity || 'INFO'}</span>
                <span className="text-slate-200 font-medium">{f.check_id}</span>
              </div>
              <div className="text-slate-400">{f.extra?.message}</div>
              <div className="font-mono text-slate-500 mt-1">{f.path}:{f.start?.line}</div>
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (tool === 'gitleaks') {
    const leaks = Array.isArray(result) ? result : (result.findings || result.results || [])
    return (
      <div className="space-y-3 mt-3">
        <div className={`rounded-xl p-3 border ${leaks.length ? 'bg-danger-glow border-danger text-danger' : 'bg-ok-glow border-ok text-ok'}`}>
          {leaks.length ? `${leaks.length} secreto(s) potencialmente expuestos` : 'Sin secretos detectados en el alcance analizado'}
        </div>
        {leaks.length > 0 && (
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {leaks.slice(0, 25).map((l, i) => (
              <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg px-3 py-2 text-xs">
                <div className="text-slate-200 font-medium">{l.RuleID || l.rule || 'secret'}</div>
                <div className="font-mono text-slate-500 mt-1">{l.File || l.file}:{l.StartLine || l.line || '—'}</div>
                {(l.Description || l.description) && <div className="text-slate-400 mt-1">{l.Description || l.description}</div>}
              </div>
            ))}
          </div>
        )}
      </div>
    )
  }

  if (tool === 'trivy' && result.Results) {
    const vulnResults = result.Results || []
    const vulns = vulnResults.flatMap(r => (r.Vulnerabilities || []).map(v => ({ ...v, target: r.Target })))
    return (
      <div className="space-y-3 mt-3">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(sev => (
            <div key={sev} className="bg-bg-950 rounded-lg p-3">
              <div className="text-xs text-slate-500">{sev}</div>
              <div className="font-mono text-lg text-slate-200">{vulns.filter(v => v.Severity === sev).length}</div>
            </div>
          ))}
        </div>
        <div className="space-y-2 max-h-72 overflow-y-auto">
          {vulns.slice(0, 30).map((v, i) => (
            <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg px-3 py-2 text-xs">
              <div className="flex items-center gap-2 mb-1">
                <span className={v.Severity === 'CRITICAL' ? 'badge-critical' : v.Severity === 'HIGH' ? 'badge-high' : 'badge-info'}>{v.Severity}</span>
                <span className="font-mono text-accent">{v.VulnerabilityID}</span>
                <span className="text-slate-500 truncate">{v.PkgName}</span>
              </div>
              <div className="text-slate-400">{v.Title || v.Description}</div>
              <div className="font-mono text-slate-500 mt-1">Installed: {v.InstalledVersion || '—'} · Fixed: {v.FixedVersion || '—'}</div>
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (tool === 'katana' && result.results) {
    return (
      <div className="space-y-3 mt-3">
        <div className="bg-bg-950 rounded-lg p-3">
          <div className="text-xs text-slate-500">Endpoints recolectados</div>
          <div className="font-mono text-lg text-accent">{result.total || result.results.length}</div>
        </div>
        <div className="space-y-1 max-h-72 overflow-y-auto">
          {result.results.slice(0, 120).map((item, i) => (
            <div key={i} className="text-xs font-mono text-slate-300 bg-bg-900 border border-bg-700 rounded px-3 py-2 break-all">
              {item.request?.endpoint || item.url || item.output || JSON.stringify(item)}
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (tool === 'arjun') {
    const rawParams = result.parameters || result.params || result.result || result.results || []
    const params = Array.isArray(rawParams)
      ? rawParams
      : typeof rawParams === 'object'
        ? Object.entries(rawParams).flatMap(([url, values]) => Array.isArray(values) ? values.map(v => `${url}: ${v}`) : [`${url}: ${JSON.stringify(values)}`])
        : []
    return (
      <div className="space-y-3 mt-3">
        <div className="bg-bg-950 rounded-lg p-3">
          <div className="text-xs text-slate-500">Parámetros candidatos</div>
          <div className="font-mono text-lg text-accent">{params.length}</div>
        </div>
        <div className="space-y-1 max-h-72 overflow-y-auto">
          {params.slice(0, 120).map((item, i) => (
            <div key={i} className="text-xs font-mono text-slate-300 bg-bg-900 border border-bg-700 rounded px-3 py-2 break-all">
              {typeof item === 'string' ? item : JSON.stringify(item)}
            </div>
          ))}
          {!params.length && <div className="text-xs text-slate-500 evidence-box">Sin parámetros nuevos en la salida estructurada.</div>}
        </div>
      </div>
    )
  }

  if (tool === 'dalfox') {
    const findings = result.findings || result.results || result.pocs || (Array.isArray(result) ? result : [])
    return (
      <div className="space-y-3 mt-3">
        <div className={`rounded-xl p-3 border ${findings.length ? 'bg-danger-glow border-danger text-danger' : 'bg-ok-glow border-ok text-ok'}`}>
          {findings.length ? `${findings.length} evidencia(s) XSS potenciales` : 'Sin XSS confirmado en la ejecución'}
        </div>
        {findings.length > 0 && (
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {findings.slice(0, 30).map((item, i) => (
              <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-300 break-all">
                {typeof item === 'string' ? item : JSON.stringify(item)}
              </div>
            ))}
          </div>
        )}
      </div>
    )
  }

  if (tool === 'shodan') {
    const facets = result.facets || {}
    return (
      <div className="space-y-3 mt-3">
        <div className="rounded-lg border border-bg-700 bg-bg-950 p-3 text-xs">
          <div className="font-semibold text-accent">{result.source === 'internetdb' ? 'Fuente: Shodan InternetDB (gratuita)' : 'Fuente: Shodan API'}</div>
          {result.message && <div className="text-slate-300 mt-1">{result.message}</div>}
          {result.limitation && <div className="text-warn mt-1">{result.limitation}</div>}
        </div>
        <div className="grid grid-cols-2 gap-2">
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500">Modo</div>
            <div className="font-mono text-sm text-accent">{result.mode}</div>
          </div>
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500">Total / Puertos</div>
            <div className="font-mono text-sm text-slate-200">{result.total ?? result.ports?.length ?? 0}</div>
          </div>
        </div>
        {result.mode === 'host' && (
          <>
            <div className="flex flex-wrap gap-2">
              {(result.ports || []).map(port => <span key={port} className="badge-info font-mono">{port}</span>)}
              {(result.vulns || []).slice(0, 20).map(cve => <span key={cve} className="badge-high font-mono" title="CVE indexada, no comprobada">{cve}</span>)}
            </div>
            {result.source === 'internetdb' && (
              <div className="text-xs text-slate-300 space-y-1">
                <div><strong>Hostnames:</strong> {(result.hostnames || []).join(', ') || 'Sin datos'}</div>
                <div><strong>CPE:</strong> {(result.cpes || []).join(', ') || 'Sin datos'}</div>
                <div><strong>Etiquetas:</strong> {(result.tags || []).join(', ') || 'Sin datos'}</div>
                <div className="text-warn">Las CVE indexadas son señales, no vulnerabilidades validadas.</div>
              </div>
            )}
            <div className="space-y-2 max-h-72 overflow-y-auto">
              {(result.services || []).map((svc, i) => (
                <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg px-3 py-2 text-xs">
                  <div className="flex flex-wrap gap-2 mb-1">
                    <span className="badge-info font-mono">{svc.port}/{svc.transport || 'tcp'}</span>
                    {svc.product && <span className="text-slate-200 font-medium">{svc.product} {svc.version || ''}</span>}
                    {svc.ssl && <span className="badge-accepted">TLS</span>}
                  </div>
                  {svc.banner && <pre className="font-mono text-slate-400 whitespace-pre-wrap break-words max-h-24 overflow-y-auto">{svc.banner}</pre>}
                </div>
              ))}
            </div>
          </>
        )}
        {result.mode === 'domain' && (
          <div className="space-y-3">
            <div className="bg-bg-950 rounded-lg p-3">
              <div className="text-xs text-slate-500">IPs resueltas</div>
              <div className="flex flex-wrap gap-2 mt-2">
                {(result.resolved_ips || []).map(ip => <span key={ip} className="badge-info font-mono">{ip}</span>)}
                {!result.resolved_ips?.length && <span className="text-xs text-slate-500">Sin resolución DNS local</span>}
              </div>
            </div>
            {typeof result.query_total === 'number' && (
              <div className="bg-bg-950 rounded-lg p-3">
                <div className="text-xs text-slate-500">Coincidencias Shodan para {result.query}</div>
                <div className="font-mono text-lg text-accent">{result.query_total}</div>
              </div>
            )}
            {(result.hosts || []).length > 0 && (
              <div className="space-y-2 max-h-72 overflow-y-auto">
                {result.hosts.map((host, i) => (
                  <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg px-3 py-2 text-xs">
                    <div className="flex flex-wrap gap-2 mb-2">
                      <span className="badge-info font-mono">{host.ip}</span>
                      {host.org && <span className="text-slate-300">{host.org}</span>}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {(host.ports || []).map(port => <span key={`${host.ip}-${port}`} className="badge-accepted font-mono">{port}</span>)}
                      {(host.vulns || []).slice(0, 10).map(cve => <span key={`${host.ip}-${cve}`} className="badge-high font-mono">{cve}</span>)}
                    </div>
                  </div>
                ))}
              </div>
            )}
            <div className="space-y-1 max-h-72 overflow-y-auto">
              {(result.records || []).slice(0, 120).map((rec, i) => (
                <div key={i} className="text-xs font-mono text-slate-300 bg-bg-900 border border-bg-700 rounded px-3 py-2 break-all">
                  {rec.subdomain ? `${rec.subdomain}.${result.domain}` : result.domain} {rec.type} {rec.value}
                </div>
              ))}
            </div>
          </div>
        )}
        {result.mode === 'count' && (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
            {Object.entries(facets).map(([name, values]) => (
              <div key={name} className="bg-bg-950 rounded-lg p-3">
                <div className="text-xs text-slate-500 mb-2">{name}</div>
                {(values || []).slice(0, 8).map(item => (
                  <div key={`${name}-${item.value}`} className="flex justify-between gap-2 text-xs">
                    <span className="text-slate-300 truncate">{String(item.value)}</span>
                    <span className="font-mono text-accent">{item.count}</span>
                  </div>
                ))}
              </div>
            ))}
          </div>
        )}
      </div>
    )
  }

  if (tool === 'nmap' && result.hosts) {
    return (
      <div className="space-y-3 mt-3">
        <div className="text-xs font-mono text-slate-400">{result.hosts.length} host(s) · perfil: {result.profile}</div>
        {result.hosts.map((h, i) => (
          <div key={i} className="card border border-bg-600">
            <div className="flex items-center gap-3 mb-3">
              <span className="badge-low font-mono">{h.ip}</span>
              {h.hostname && <span className="text-xs text-slate-400">{h.hostname}</span>}
              <span className="text-xs text-ok">● up</span>
            </div>
            {h.ports.length > 0 ? (
              <table className="w-full text-xs">
                <thead><tr>
                  <th className="th">Puerto</th><th className="th">Proto</th>
                  <th className="th">Servicio</th><th className="th">Versión</th>
                </tr></thead>
                <tbody>
                  {h.ports.map((p, j) => (
                    <tr key={j} className="border-t border-bg-700">
                      <td className="td font-mono text-accent">{p.port}</td>
                      <td className="td text-slate-500">{p.protocol}</td>
                      <td className="td text-slate-300">{p.service}</td>
                      <td className="td text-slate-400">{p.product} {p.version}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : <p className="text-xs text-slate-600">Sin puertos abiertos</p>}
          </div>
        ))}
      </div>
    )
  }

  if (tool === 'subdomain' && result.subdomains) {
    return (
      <div className="space-y-2 mt-3">
        <div className="text-xs font-mono text-slate-400">{result.total} subdominios · {result.resolved} resueltos</div>
        <div className="max-h-64 overflow-y-auto space-y-1">
          {result.subdomains.map((s, i) => (
            <div key={i} className="flex items-center gap-3 bg-bg-900 rounded px-3 py-1.5 font-mono text-xs">
              {s.resolved ? <CheckCircle size={11} className="text-ok flex-shrink-0" /> : <XCircle size={11} className="text-slate-600 flex-shrink-0" />}
              <span className={s.resolved ? 'text-slate-200' : 'text-slate-600'}>{s.subdomain}</span>
              {s.ips?.length > 0 && <span className="text-accent ml-auto">{s.ips[0]}</span>}
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (tool === 'web-recon' && result.results) {
    const r = result.results
    const cdnDetected = Boolean(r.cdn?.detected || r.waf?.suspected)
    return (
      <div className="space-y-3 mt-3">
        <div className={`rounded-xl p-3 border ${cdnDetected ? 'bg-warn-glow border-warn text-warn' : 'bg-ok-glow border-ok text-ok'}`}>
          {cdnDetected ? 'CDN/WAF detectado o sospechado: el analisis representa la capa visible, no necesariamente el origen' : 'Sin CDN/WAF evidente en las cabeceras observadas'}
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          <div className="bg-bg-900 rounded-lg p-3 text-center">
            <div className="text-lg font-bold font-mono text-accent">{r.status_code || '—'}</div>
            <div className="text-xs text-slate-500">Status</div>
          </div>
          <div className="bg-bg-900 rounded-lg p-3 text-center">
            <div className="text-xs font-mono text-slate-300 truncate">{r.server || '—'}</div>
            <div className="text-xs text-slate-500">Server</div>
          </div>
          <div className="bg-bg-900 rounded-lg p-3 text-center">
            <div className="text-lg font-bold font-mono text-warn">{r.missing_security_headers?.length || 0}</div>
            <div className="text-xs text-slate-500">Headers faltantes</div>
          </div>
          <div className="bg-bg-900 rounded-lg p-3 text-center">
            <div className="text-lg font-bold font-mono text-accent">{r.resolved_ips?.length || 0}</div>
            <div className="text-xs text-slate-500">IPs DNS</div>
          </div>
        </div>
        {r.cdn?.signals?.length > 0 && (
          <div className="bg-bg-900 rounded-lg p-3">
            <div className="text-xs text-slate-500 mb-2">Senales CDN/WAF</div>
            <div className="space-y-1">
              {r.cdn.signals.slice(0, 8).map((s, i) => (
                <div key={i} className="text-xs font-mono text-slate-300 break-all">{s.provider}: {s.header} = {s.value}</div>
              ))}
            </div>
          </div>
        )}
        {r.tech?.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {r.tech.map((t, i) => <span key={i} className="badge-info">{t.name}{t.category ? ` · ${t.category}` : ''}</span>)}
          </div>
        )}
        {r.tls?.enabled && (
          <div className="bg-bg-900 rounded-lg p-3 text-xs text-slate-300">
            <div className="font-mono">TLS {r.tls.version || '—'} · {r.tls.cipher || 'cipher no informado'}</div>
            <div className="text-slate-500 mt-1">Certificado: {r.tls.subject || '—'} · Emisor: {r.tls.issuer || '—'} · Vence: {r.tls.not_after || '—'}</div>
          </div>
        )}
        {r.limitations?.length > 0 && (
          <div className="space-y-1">
            {r.limitations.map((line, i) => <div key={i} className="text-xs bg-bg-900 rounded px-3 py-2 text-warn">{line}</div>)}
          </div>
        )}
        {r.recommendations?.length > 0 && (
          <div className="space-y-1">
            {r.recommendations.map((line, i) => <div key={i} className="text-xs bg-bg-900 rounded px-3 py-2 text-slate-300">{line}</div>)}
          </div>
        )}
        {r.findings?.length > 0 && (
          <div className="space-y-1">
            {r.findings.map((f, i) => (
              <div key={i} className="flex items-start gap-2 text-xs bg-bg-900 rounded px-3 py-2">
                <span className={`badge-${f.severity || 'low'} flex-shrink-0`}>{f.severity || 'low'}</span>
                <span className="text-slate-300">{f.detail}</span>
              </div>
            ))}
          </div>
        )}
        {r.nikto_findings?.length > 0 && (
          <div className="bg-bg-950 rounded-lg p-3 max-h-40 overflow-y-auto">
            {r.nikto_findings.map((f, i) => <div key={i} className="text-xs font-mono text-slate-300 py-0.5">{f}</div>)}
          </div>
        )}
      </div>
    )
  }

  if (tool === 'hydra') {
    const creds = result.credentials_found || []
    return (
      <div className="mt-3">
        {creds.length > 0 ? (
          <div className="bg-danger-glow border border-danger rounded-xl p-3">
            <div className="text-sm font-bold text-danger mb-2">⚠ {creds.length} credencial(es) encontrada(s)</div>
            {creds.map((c, i) => (
              <div key={i} className="font-mono text-xs text-slate-200 bg-bg-950 rounded px-2 py-1 mb-1">
                {c.username} : {c.password}
              </div>
            ))}
          </div>
        ) : (
          <div className="bg-ok-glow border border-ok rounded-xl p-3 text-sm text-ok">
            ✓ Sin credenciales débiles encontradas con la wordlist usada
          </div>
        )}
        {result.raw && (
          <pre className="mt-2 text-xs font-mono text-slate-500 bg-bg-950 rounded p-2 max-h-32 overflow-y-auto">{result.raw}</pre>
        )}
      </div>
    )
  }

  if (tool === 'whatweb' && result.results) {
    return (
      <div className="space-y-3 mt-3">
        {result.results.map((entry, i) => (
          <div key={i} className="card border border-bg-600">
            <div className="flex items-center gap-3 mb-2">
              <span className="badge-info font-mono">{entry.http_status || '—'}</span>
              <span className="text-xs text-slate-400 truncate">{entry.target}</span>
            </div>
            <div className="flex flex-wrap gap-2">
              {(entry.technologies || []).slice(0, 20).map((tech, j) => (
                <span key={j} className="badge-info">
                  {tech.name}{tech.version ? ` ${tech.version}` : ''}
                </span>
              ))}
            </div>
          </div>
        ))}
      </div>
    )
  }

  if (tool === 'wafw00f') {
    const detected = result.results?.filter(r => r?.manufacturer || r?.name) || []
    return (
      <div className="space-y-3 mt-3">
        <div className={`rounded-xl p-3 border ${detected.length > 0 || result.waf_detected ? 'bg-warn-glow border-warn text-warn' : 'bg-ok-glow border-ok text-ok'}`}>
          {detected.length > 0 || result.waf_detected ? 'WAF detectado o sospechado' : 'Sin WAF evidente en la respuesta'}
        </div>
        {detected.length > 0 && detected.map((w, i) => (
          <div key={i} className="bg-bg-900 rounded-lg px-3 py-2 text-xs text-slate-300">
            {(w.manufacturer || w.name || 'WAF detectado')}{w.version ? ` ${w.version}` : ''}
          </div>
        ))}
        {result.details?.length > 0 && (
          <div className="bg-bg-950 rounded-lg p-3 max-h-40 overflow-y-auto">
            {result.details.map((line, i) => <div key={i} className="text-xs font-mono text-slate-300 py-0.5">{line}</div>)}
          </div>
        )}
      </div>
    )
  }

  if (tool === 'searchsploit' && result.exploits) {
    return (
      <div className="space-y-3 mt-3">
        <div className="text-xs font-mono text-slate-400">{result.total} exploit(s) relevantes</div>
        <div className="space-y-2 max-h-72 overflow-y-auto">
          {result.exploits.map((exp, i) => (
            <div key={i} className="bg-bg-900 rounded-lg px-3 py-2 text-xs">
              <div className="text-slate-200 font-medium">{exp.title}</div>
              <div className="flex gap-3 text-slate-500 mt-1 flex-wrap">
                {exp.edb_id && <span className="font-mono text-accent">EDB {exp.edb_id}</span>}
                {exp.type && <span>{exp.type}</span>}
                {exp.platform && <span>{exp.platform}</span>}
              </div>
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (tool === 'masscan' && result.open_ports) {
    return (
      <div className="space-y-3 mt-3">
        <div className="grid grid-cols-3 gap-2">
          <div className="bg-bg-900 rounded-lg p-3 text-center">
            <div className="text-lg font-bold font-mono text-accent">{result.total}</div>
            <div className="text-xs text-slate-500">Puertos</div>
          </div>
          <div className="bg-bg-900 rounded-lg p-3 text-center">
            <div className={`text-lg font-bold font-mono ${result.severity === 'high' ? 'text-danger' : result.severity === 'medium' ? 'text-warn' : 'text-ok'}`}>{result.severity || 'info'}</div>
            <div className="text-xs text-slate-500">Severidad</div>
          </div>
          <div className="bg-bg-900 rounded-lg p-3 text-center">
            <div className="text-lg font-bold font-mono text-accent">{result.tools_used?.length || 0}</div>
            <div className="text-xs text-slate-500">Herramientas</div>
          </div>
        </div>
        {result.cdn_detected && (
          <div className="bg-warn-glow border border-warn rounded-lg p-3 text-xs text-warn">CDN/WAF detectado: la evidencia corresponde a la capa visible/edge, no necesariamente al origen.</div>
        )}
        {result.status === 'error' && result.error && (
          <div className="bg-danger-glow border border-danger rounded-lg p-3 text-xs text-danger">{result.error}</div>
        )}
        {result.warnings?.length > 0 && result.warnings.map((line, i) => (
          <div key={i} className="bg-warn-glow border border-warn rounded-lg p-3 text-xs text-warn">{line}</div>
        ))}
        {result.notes?.length > 0 && result.notes.map((line, i) => (
          <div key={i} className="bg-bg-900 rounded-lg p-3 text-xs text-slate-300">{line}</div>
        ))}
        {result.resolved_ips?.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {result.resolved_ips.map((ip, i) => <span key={i} className="badge-info font-mono">{ip}</span>)}
          </div>
        )}
        {result.tools_used?.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {result.tools_used.map((t, i) => <span key={i} className="badge-info">{t.tool}{typeof t.returncode === 'number' ? ` rc=${t.returncode}` : ''}</span>)}
          </div>
        )}
        <div className="max-h-64 overflow-y-auto space-y-1">
          {result.open_ports.map((p, i) => (
            <div key={i} className="flex items-center gap-3 bg-bg-900 rounded px-3 py-1.5 font-mono text-xs">
              <span className="text-accent">{p.ip}</span>
              <span className="text-slate-300">{p.port}/{p.protocol}</span>
              {p.service && <span className="text-slate-500">{p.service}</span>}
              {p.source && <span className="ml-auto text-slate-500">{p.source}</span>}
            </div>
          ))}
        </div>
        {result.report_block && (
          <pre className="bg-bg-950 rounded-lg p-3 max-h-48 overflow-y-auto text-xs font-mono text-slate-300 whitespace-pre-wrap">{result.report_block}</pre>
        )}
        {result.recommended_next_tools?.length > 0 && (
          <div className="text-xs text-slate-500">Siguientes herramientas: {result.recommended_next_tools.join(' · ')}</div>
        )}
      </div>
    )
  }

  if (tool === 'mailsec') {
    return (
      <div className="space-y-3 mt-3">
        <div className="grid grid-cols-2 gap-2 text-xs">
          {Object.entries(result.records || {}).map(([key, value]) => (
            <div key={key} className="bg-bg-900 rounded-lg p-3">
              <div className="text-slate-500 uppercase">{key}</div>
              <div className="font-mono text-slate-300 break-all mt-1">{value || '—'}</div>
            </div>
          ))}
        </div>
        {(result.findings || []).length > 0 ? (
          <div className="space-y-2">
            {result.findings.map((f, i) => (
              <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg px-3 py-2 text-xs">
                <span className={`badge-${f.severity || 'medium'} mr-2`}>{f.severity || 'medium'}</span>
                <span className="text-slate-200 font-medium">{f.title}</span>
                {f.detail && <div className="text-slate-500 mt-1">{f.detail}</div>}
              </div>
            ))}
          </div>
        ) : (
          <div className="bg-ok-glow border border-ok rounded-xl p-3 text-sm text-ok">Sin hallazgos principales de correo</div>
        )}
      </div>
    )
  }

  if (tool === 'exploit-validation' && result.evidence) {
    const levelClass = result.validation_level === 'confirmed'
      ? 'badge-critical'
      : result.validation_level === 'candidate'
        ? 'badge-high'
        : 'badge-info'
    return (
      <div className="space-y-3 mt-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className={levelClass}>{result.validation_level}</span>
          <span className="text-xs text-slate-400">{result.summary}</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500 mb-1">PoCs públicas</div>
            <div className="font-mono text-lg text-slate-200">{result.evidence.public_exploits?.length || 0}</div>
          </div>
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500 mb-1">Nuclei matches</div>
            <div className="font-mono text-lg text-slate-200">{result.evidence.nuclei_matches?.length || 0}</div>
          </div>
          <div className="bg-bg-950 rounded-lg p-3">
            <div className="text-xs text-slate-500 mb-1">HTTP</div>
            <div className="font-mono text-xs text-slate-300 truncate">{result.evidence.http_probe?.status_line || 'sin probe'}</div>
          </div>
        </div>
        {result.evidence.version_signals?.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {result.evidence.version_signals.map(item => <span key={item} className="badge-info font-mono">{item}</span>)}
          </div>
        )}
        {result.evidence.public_exploits?.length > 0 && (
          <div className="space-y-2 max-h-48 overflow-y-auto">
            {result.evidence.public_exploits.map((exp, i) => (
              <div key={i} className="bg-bg-900 rounded-lg px-3 py-2 text-xs">
                <div className="text-slate-200 font-medium">{exp.title}</div>
                <div className="text-slate-500 mt-1">{exp.type} {exp.platform ? `· ${exp.platform}` : ''}</div>
              </div>
            ))}
          </div>
        )}
        {result.evidence.controlled_checks?.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs uppercase tracking-wide text-slate-500">Pruebas controladas ejecutadas</div>
            {result.evidence.controlled_checks.map((check, i) => (
              <div key={i} className="bg-bg-900 rounded-lg px-3 py-2 text-xs">
                <div className="flex items-center gap-2">
                  <span className="badge-info">{check.name}</span>
                  <span className="text-slate-400">{check.summary}</span>
                </div>
              </div>
            ))}
          </div>
        )}
        {result.manual_playbook?.length > 0 && (
          <div className="space-y-2">
            <div className="text-xs uppercase tracking-wide text-slate-500">Playbook asistido</div>
            {result.manual_playbook.map((step, i) => (
              <div key={i} className="bg-bg-900 rounded-lg px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center gap-2 mb-1">
                  <span className={step.risk === 'high' ? 'badge-critical' : step.risk === 'medium' ? 'badge-high' : 'badge-info'}>{step.risk}</span>
                  <span className="text-slate-200 font-medium">{step.title}</span>
                  {!step.executes_automatically && <span className="badge-accepted">manual</span>}
                </div>
                <pre className="font-mono text-slate-300 whitespace-pre-wrap overflow-x-auto">{step.command}</pre>
                {step.note && <div className="text-slate-500 mt-1">{step.note}</div>}
              </div>
            ))}
          </div>
        )}
        <div>
          <div className="text-xs uppercase tracking-wide text-slate-500 mb-1">Bloque para informe</div>
          <pre className="text-xs font-mono text-slate-300 bg-bg-950 rounded-xl p-3 overflow-x-auto whitespace-pre-wrap">{result.report_block}</pre>
        </div>
        <div className="bg-bg-950 rounded-xl p-3">
          <div className="text-xs uppercase tracking-wide text-slate-500 mb-2">Controles de seguridad</div>
          <div className="flex flex-wrap gap-2">
            {result.guardrails?.map(item => <span key={item} className="badge-accepted">{item}</span>)}
          </div>
        </div>
      </div>
    )
  }

  // Generic
  return (
    <pre className="text-xs font-mono text-slate-300 bg-bg-950 rounded-xl p-4 overflow-x-auto whitespace-pre-wrap max-h-80 mt-3">
      {JSON.stringify(result, null, 2)}
    </pre>
  )
}

// ─── Tool card wrapper ────────────────────────────────────────
function ToolCard({ id, title, icon: Icon, color = 'accent', group = 'all', activeGroup = 'all', scopeFilter = 'all', available = true, children, result, target, projectId }) {
  const [saveModal, setSaveModal] = useState(false)
  if (activeGroup !== 'all' && group !== activeGroup) return null
  if (scopeFilter === 'mvp' && !MVP_TOOLS.has(id)) return null
  if (scopeFilter === 'complementary' && MVP_TOOLS.has(id)) return null

  return (
    <div className="card-glow space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="section-title">
          <div className={`w-7 h-7 rounded-lg bg-${color}-glow border border-${color} flex items-center justify-center`}>
            <Icon size={14} className={`text-${color}`} />
          </div>
          {title}
        </h3>
        <div className="flex items-center gap-2">
          {MVP_TOOLS.has(id)
            ? <span className="badge-low text-xs">núcleo MVP</span>
            : <span className="badge-info text-xs">complementaria</span>}
          {!available && <span className="badge-accepted text-xs">no disponible</span>}
        </div>
      </div>

      {children}

      <EvidenceProvenance tool={id} result={result} />

      {result && result.status === 'ok' && (
        <div className="flex gap-2 pt-2 border-t border-bg-700">
          <button onClick={() => setSaveModal(true)}
            className="btn-ghost flex items-center gap-2 text-xs flex-1 justify-center">
            <FolderPlus size={13} /> Guardar copia manual
          </button>
        </div>
      )}

      {result?.status === 'ok' && (
        <TacticalAnalysis tool={id} target={target || ''} results={result} />
      )}

      {saveModal && (
        <SaveToProjectModal
          tool={id} target={target || ''} results={result}
          projectId={projectId}
          onClose={() => setSaveModal(false)}
        />
      )}
    </div>
  )
}

// ─── Main page ───────────────────────────────────────────────
export default function Tools() {
  const [searchParams] = useSearchParams()
  const [avail, setAvail]     = useState({})
  const [projects, setProjects] = useState([])
  const [selectedProject, setSelectedProject] = useState(() => searchParams.get('project_id') || localStorage.getItem('sp_active_project') || '')
  const [projectReadiness, setProjectReadiness] = useState(null)
  const [openvasStatus, setOpenvasStatus] = useState(null)
  const [bloodhoundStatus, setBloodhoundStatus] = useState(null)
  const [toolDiagnostics, setToolDiagnostics] = useState(null)
  const [diagnosticLoading, setDiagnosticLoading] = useState(false)
  const [diagnosticError, setDiagnosticError] = useState('')
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState({})
  const [results, setResults] = useState({})
  const [targets, setTargets] = useState({})
  const [activeGroup, setActiveGroup] = useState('all')
  const [toolScope, setToolScope] = useState('all')
  const [toast, setToast]     = useState(null)
  const [policyBlock, setPolicyBlock] = useState(null)

  const showToast = (msg, type='ok') => { setToast({msg,type}); setTimeout(()=>setToast(null),3000) }

  useEffect(() => {
    fetch(`${API}/available`, { headers: { Authorization: `Bearer ${getToken()}` } })
      .then(r => r.json()).then(d => { setAvail(d.tools||{}); setLoading(false) })
      .catch(() => setLoading(false))
    fetch(`${API}/openvas/status`, { headers: { Authorization: `Bearer ${getToken()}` } })
      .then(r => r.json()).then(setOpenvasStatus)
      .catch(() => setOpenvasStatus(null))
    fetch(`${API}/bloodhound/status`, { headers: { Authorization: `Bearer ${getToken()}` } })
      .then(r => r.json()).then(setBloodhoundStatus)
      .catch(() => setBloodhoundStatus(null))
    projectsApi.list().then(setProjects).catch(() => {})
  }, [])

  useEffect(() => {
    if (!selectedProject) {
      setProjectReadiness(null)
      return
    }
    roeApi.readiness(selectedProject).then(setProjectReadiness).catch(() => setProjectReadiness(null))
  }, [selectedProject])

  useEffect(() => {
    if (selectedProject) localStorage.setItem('sp_active_project', selectedProject)
    else localStorage.removeItem('sp_active_project')
  }, [selectedProject])

  const run = async (key, endpoint, body, targetVal) => {
    // El identificador de UI puede diferir del slug oficial de RoE/resultados.
    const toolId = key === 'webRecon' ? 'web-recon' : key
    setPolicyBlock(null)
    if (!PASSIVE_OR_LOCAL_TOOLS.has(key) && !selectedProject) {
      showToast('Seleccioná un proyecto con alcance y RoE antes de ejecutar una técnica activa', 'warn')
      return
    }

    if (selectedProject && !PASSIVE_OR_LOCAL_TOOLS.has(key)) {
      try {
        const policy = await roeApi.toolPolicy(selectedProject, { tool: toolId, target: targetVal })
        if (!policy?.policy?.allowed) {
          const codes = [...new Set([...(policy?.policy?.missing_checks || []), ...(policy?.policy?.warnings || [])])]
          setPolicyBlock({ tool: key, target: targetVal, codes, policy: policy.policy })
          showToast(`Ejecución bloqueada: revisa ${codes.length || 1} control${codes.length === 1 ? '' : 'es'}`, 'warn')
          return
        }
      } catch {
        showToast('No se pudo validar la política del engagement para esta técnica', 'warn')
        return
      }
    }

    setRunning(r => ({...r, [key]: true}))
    setResults(r => ({...r, [key]: null}))
    setTargets(t => ({...t, [key]: targetVal}))
    try {
      const res = await callTool(endpoint, body, selectedProject, targetVal)
      setResults(r => ({...r, [key]: res}))
      if (selectedProject) {
        try {
          const completed = res.status === 'ok'
          const saved = await fetch('/api/results/save-to-project', {
            method: 'POST',
            headers: {'Content-Type':'application/json',Authorization:`Bearer ${getToken()}`},
            body: JSON.stringify({
              project_id: selectedProject, tool: toolId, target: targetVal || '',
              results: res, save_as_assets: completed, save_as_vulnerabilities: completed,
              create_alert_if_critical: completed,
            }),
          })
          if (!saved.ok) {
            const text = await saved.text()
            let detail = text
            try {
              const parsed = JSON.parse(text)
              detail = parsed.detail || parsed.message || text
            } catch {}
            throw new Error(detail || `HTTP ${saved.status}`)
          }
          showToast(completed
            ? 'Completado y evidencia guardada en el proyecto activo ✓'
            : 'Evaluación incompleta conservada como evidencia, sin generar hallazgos.', 'warn')
        } catch (saveError) { showToast(`Finalizó la ejecución, pero falló el guardado: ${saveError.message}`, 'warn') }
      } else if (res.status !== 'ok') showToast(res.error || 'Evaluación incompleta', 'warn')
      else showToast('Completado ✓')
    } catch(e) { showToast(e.message, 'error') }
    finally { setRunning(r => ({...r, [key]: false})) }
  }

  const refreshToolDiagnostics = async () => {
    setDiagnosticLoading(true)
    setDiagnosticError('')
    try {
      const response = await fetch(`${API}/diagnostics`, {
        headers: { Authorization: `Bearer ${getToken()}` },
      })
      if (!response.ok) throw new Error(`Error HTTP ${response.status} al consultar el contenedor`)
      setToolDiagnostics(await response.json())
    } catch (error) {
      setDiagnosticError(error.message || 'Diagnóstico no disponible')
    } finally {
      setDiagnosticLoading(false)
    }
  }

  const exportToolDiagnostics = () => {
    if (!toolDiagnostics) return
    const payload = JSON.stringify(toolDiagnostics, null, 2)
    const url = URL.createObjectURL(new Blob([payload], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'AuditFabric_Diagnostico_Herramientas.json'
    link.click()
    URL.revokeObjectURL(url)
  }

  const isAvail = n => avail[n]?.available
  const serviceUrl = (status, port) => status?.url || `${window.location.protocol}//${window.location.hostname}:${port}`
  const readinessMissing = projectReadiness?.readiness?.missing || []
  const readinessReady = Boolean(projectReadiness?.readiness?.ready)
  const readinessStatus = !selectedProject
    ? 'Seleccioná un proyecto para validar alcance'
    : readinessReady
      ? 'Apto para técnicas sensibles'
      : `Falta completar ${readinessMissing.length || 1} control${readinessMissing.length === 1 ? '' : 'es'} de RoE/alcance`
  const activePhase = TOOL_GROUP_META[activeGroup] || TOOL_GROUP_META.all
  const professionalTools = Object.entries(avail)
    .filter(([, info]) => ['vuln', 'web', 'ad', 'exploit', 'network', 'cracking', 'osint', 'mail', 'supply-chain', 'crypto'].includes(info.category))
    .sort((a, b) => (a[1].category || '').localeCompare(b[1].category || '') || a[0].localeCompare(b[0]))

  // Form states
  const [nmap,      setNmap]      = useState({ target: '', profile: 'quick' })
  const [subdomain, setSubdomain] = useState({ domain: '' })
  const [webRecon,  setWebRecon]  = useState({ url: '' })
  const [osint,     setOsint]     = useState({ target: '', type: 'domain' })
  const [ffuf,      setFfuf]      = useState({ url: '', wordlist: 'common', extensions: '', threads: 50 })
  const [nuclei,    setNuclei]    = useState({ target: '', severity: 'medium,high,critical', profile: 'pro' })
  const [zap,       setZap]       = useState({ target: '' })
  const [httpx,     setHttpx]     = useState({ targets: '' })
  const [hydra,     setHydra]     = useState({ target: '', service: 'ssh', userlist: 'admin,root,administrator', passlist: 'admin,password,123456,root,toor', port: '' })
  const [sslscan,   setSslscan]   = useState({ target: '' })
  const [banner,    setBanner]    = useState({ host: '', port: 80 })
  const [sqlmap,    setSqlmap]    = useState({ url: '', data: '', level: 1, risk: 1 })
  const [whatweb,   setWhatweb]   = useState({ url: '' })
  const [wafw00f,   setWafw00f]   = useState({ url: '' })
  const [searchsploit, setSearchsploit] = useState({ query: '', type: 'all' })
  const [exploitValidation, setExploitValidation] = useState({ target: '', finding: '', cve_id: '', service: '', mode: 'safe' })
  const [masscan,   setMasscan]   = useState({ target: '', ports: '1-10000', rate: 1000 })
  const [hashcat,   setHashcat]   = useState({ hash: '', mode: '0', wordlist: '/opt/wordlists/rockyou.txt' })
  const [john,      setJohn]      = useState({ hash: '', format: 'auto', wordlist: '/opt/wordlists/rockyou.txt' })
  const [kerbrute,  setKerbrute]  = useState({ domain: '', dc_ip: '', action: 'userenum', wordlist: '/opt/wordlists/rockyou.txt', user: '', password: '' })
  const [netexec,   setNetexec]   = useState({ target: '', domain: '', username: '', password: '' })
  const [mailsec,   setMailsec]   = useState({ domain: '' })
  const [testssl,   setTestssl]   = useState({ target: '' })
  const [trivy,     setTrivy]     = useState({ target: '', scan_type: 'image' })
  const [harvester, setHarvester] = useState({ domain: '', sources: 'google,bing,crtsh,dnsdumpster', limit: 200 })
  const [shodan,    setShodan]    = useState({ target: '', mode: 'auto', history: false })
  const [gobuster,  setGobuster]  = useState({ url: '', wordlist: 'common', extensions: '', threads: 50 })
  const [katana,    setKatana]    = useState({ url: '', depth: 2 })
  const [arjun,     setArjun]     = useState({ url: '', method: 'GET' })
  const [dalfox,    setDalfox]    = useState({ url: '' })
  const [enum4linux, setEnum4linux] = useState({ target: '', profile: 'quick' })
  const [semgrep,   setSemgrep]   = useState({ target: '/app', config: 'p/security-audit' })
  const [gitleaks,  setGitleaks]  = useState({ target: '/app' })

  if (loading) return <div className="flex items-center justify-center h-full"><Spinner size={32} /></div>

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <PageHeader title="Centro de Evidencia Técnica" subtitle="Flujo de auditoría · Recolección trazable · Validación controlada · Soporte para informes" />

      <div className="card-glow border border-accent/40">
        <div className="flex flex-col xl:flex-row xl:items-center gap-4 justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Shield size={16} className="text-accent" />
              <h3 className="section-title">Núcleo funcional del MVP</h3>
            </div>
            <p className="text-sm text-slate-300 mt-2">
              El MVP validado del proyecto está compuesto por <strong>Nmap</strong>, <strong>Nuclei</strong> y <strong>OWASP ZAP</strong>.
              Las demás herramientas amplían la cobertura operativa, pero se consideran capacidades complementarias y no forman parte de los criterios de aceptación del MVP.
            </p>
            <div className="flex flex-wrap gap-2 mt-3">
              {Object.entries(MVP_TOOL_LABELS).map(([id, label]) => (
                <span key={id} className={`badge ${isAvail(id) ? 'badge-low' : 'badge-accepted'}`}>
                  {isAvail(id) ? '✓' : '✗'} {label} · MVP
                </span>
              ))}
            </div>
          </div>
          <div className="flex flex-wrap gap-2 xl:justify-end">
            {[
              ['all', 'Todas'],
              ['mvp', 'Núcleo MVP'],
              ['complementary', 'Complementarias'],
            ].map(([value, label]) => (
              <button
                key={value}
                onClick={() => setToolScope(value)}
                className={`btn text-xs ${toolScope === value ? 'btn-primary' : 'btn-ghost'}`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="card-glow">
        <div className="flex flex-col lg:flex-row lg:items-center gap-4 justify-between">
          <div>
            <h3 className="section-title"><ClipboardCheck size={15} className="text-accent" /> Ruta de trabajo de auditoría</h3>
            <p className="text-xs text-slate-500 mt-1">
              Las herramientas están ordenadas por Cyber Kill Chain para producir evidencia defendible: recolección, preparación, entrega, validación, acceso, revisión C2 e impacto.
            </p>
          </div>
          <div className="rounded-lg border border-bg-600 bg-bg-950 px-4 py-3 min-w-[260px]">
            <div className="text-xs text-slate-500">Fase activa</div>
            <div className="text-sm font-semibold text-accent">{activePhase.label}</div>
          </div>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-2 mt-4">
          {TOOL_GROUPS.map(group => (
            <button
              key={group.id}
              className={`text-left rounded-lg border px-3 py-3 transition-all ${activeGroup === group.id ? 'border-accent bg-accent-glow' : 'border-bg-600 bg-bg-950 hover:border-accent/60'}`}
              onClick={() => setActiveGroup(group.id)}
            >
              <div className={`text-xs font-semibold ${activeGroup === group.id ? 'text-accent' : 'text-slate-200'}`}>{group.label}</div>
              <div className="text-xs text-slate-500 mt-1 leading-snug">{group.desc}</div>
            </button>
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 mt-4">
          <div className="rounded-lg border border-bg-700 bg-bg-950 p-4">
            <div className="text-xs uppercase tracking-wide text-slate-500 mb-1">Objetivo de la fase</div>
            <div className="text-sm text-slate-200">{activePhase.objective}</div>
          </div>
          <div className="rounded-lg border border-bg-700 bg-bg-950 p-4">
            <div className="text-xs uppercase tracking-wide text-slate-500 mb-1">Entregable esperado</div>
            <div className="text-sm text-slate-200">{activePhase.deliverable}</div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="card-glow">
          <div className="flex items-center gap-2 mb-2">
            <Shield size={15} className="text-accent" />
            <h3 className="section-title">Accesos directos</h3>
          </div>
          <p className="text-xs text-slate-500 mb-3">Abrí las consolas pesadas sin salir del panel.</p>
          <div className="flex flex-wrap gap-2">
            <button
              className="btn-primary flex items-center gap-2"
              onClick={() => window.open(serviceUrl(openvasStatus, 9392), '_blank', 'noopener,noreferrer')}
            >
              <ExternalLink size={13} /> OpenVAS
            </button>
            <button
              className="btn-ghost flex items-center gap-2"
              onClick={() => window.open(serviceUrl(bloodhoundStatus, 8081), '_blank', 'noopener,noreferrer')}
            >
              <ExternalLink size={13} /> BloodHound
            </button>
          </div>
        </div>
        <div className="card-glow">
          <div className="flex items-center gap-2 mb-2">
            <Brain size={15} className="text-accent" />
            <h3 className="section-title">Cobertura activa</h3>
          </div>
          <p className="text-xs text-slate-500 mb-3">
            Inventario detectado en el contenedor o declarado como servicio externo. Estar instalado no garantiza que la ejecución ni las evidencias funcionen: requiere prueba sobre un entorno autorizado.
          </p>
          <div className="flex flex-wrap gap-2 max-h-32 overflow-y-auto">
            {professionalTools.slice(0, 36).map(([name, info]) => (
              <span key={name} title={`${info.desc} · ${info.integration || 'sin clasificar'} · ${info.readiness || 'sin comprobación'}`} className={`badge ${info.available ? 'badge-low' : 'badge-accepted'}`}>
                {MVP_TOOLS.has(name) ? 'MVP · ' : ''}{info.available ? 'detectada' : 'no detectada'} · {name}
              </span>
            ))}
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <button type="button" className="btn-ghost text-xs" disabled={diagnosticLoading} onClick={refreshToolDiagnostics}>
              {diagnosticLoading ? 'Comprobando entorno...' : 'Diagnóstico de las 33 herramientas'}
            </button>
            {toolDiagnostics && <button type="button" className="btn-ghost text-xs" onClick={exportToolDiagnostics}>Exportar JSON</button>}
          </div>
          {diagnosticError && <p role="alert" className="text-xs text-danger mt-2">{diagnosticError}</p>}
          {toolDiagnostics && (
            <div className="mt-3 rounded-lg border border-bg-600 bg-bg-950 p-3 space-y-2">
              <div className="text-xs font-semibold text-slate-200">Inventario del contenedor</div>
              <div className="text-xs text-slate-400">
                {toolDiagnostics.counts.detected_or_configured} herramientas principales detectadas,
                {toolDiagnostics.counts.using_fallback || 0} con alternativa limitada y
                {toolDiagnostics.counts.missing} sin ejecución ·
                {toolDiagnostics.counts.wrappers_present}/{toolDiagnostics.counts.wrappers_expected} scripts presentes.
                Esta comprobación <strong>no sustituye pruebas reales</strong>.
              </div>
              {toolDiagnostics.essential_missing?.length > 0 && (
                <p className="text-xs text-warn">Motores esenciales ausentes: {toolDiagnostics.essential_missing.join(', ')}</p>
              )}
              <div className="grid grid-cols-2 gap-1 max-h-52 overflow-y-auto">
                {(toolDiagnostics.tools || []).map(item => (
                  <div key={item.name} className="flex items-center gap-2 text-[11px] py-1 min-w-0">
                    <span className={item.detected ? 'text-ok' : 'text-warn'} aria-hidden="true">{item.detected ? '●' : item.available ? '◐' : '○'}</span>
                    <span className="truncate text-slate-300" title={item.fallback || ''}>{item.name}</span>
                    <span className="ml-auto text-[10px] text-slate-500">{item.detected ? 'detectada' : item.available ? 'alternativa' : 'ausente'}</span>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-slate-500">El informe exportado permite diagnosticar instalaciones, dependencias y faltantes sin escanear sistemas externos.</p>
            </div>
          )}
        </div>
        <div className={`card-glow md:col-span-2 border ${openvasStatus?.available ? 'border-ok' : 'border-warn'}`}>
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 justify-between">
            <div>
              <div className="flex items-center gap-2 mb-2">
                <Shield size={15} className={openvasStatus?.available ? 'text-ok' : 'text-warn'} />
                <h3 className="section-title">OpenVAS / GVM</h3>
                <span className={openvasStatus?.available ? 'badge-low' : 'badge-high'}>
                  {openvasStatus?.available ? 'conectado' : 'sin respuesta'}
                </span>
              </div>
              <p className="text-xs text-slate-500">
                Scanner pesado para evaluación autenticada/no autenticada, CVEs y exposición. Primer arranque: 10-30 min por sincronización de feeds.
              </p>
              <div className="mt-3 grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
                <div className="bg-bg-950 rounded-lg p-3">
                  <div className="text-slate-500">URL</div>
                  <div className="font-mono text-slate-200 truncate">{serviceUrl(openvasStatus, 9392)}</div>
                </div>
                <div className="bg-bg-950 rounded-lg p-3">
                  <div className="text-slate-500">Usuario</div>
                  <div className="font-mono text-slate-200">{openvasStatus?.username || 'admin'}</div>
                </div>
                <div className="bg-bg-950 rounded-lg p-3">
                  <div className="text-slate-500">Arranque</div>
                  <div className="font-mono text-slate-200">./startsistema.sh --openvas</div>
                </div>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 lg:justify-end">
              <button
                className="btn-primary flex items-center gap-2"
                onClick={() => window.open(serviceUrl(openvasStatus, 9392), '_blank', 'noopener,noreferrer')}
              >
                <ExternalLink size={13} /> Abrir consola
              </button>
              <button
                className="btn-ghost flex items-center gap-2"
                onClick={() => navigator.clipboard.writeText(openvasStatus?.commands?.logs || 'docker compose --profile heavy logs -f openvas')}
              >
                <ClipboardCheck size={13} /> Copiar logs
              </button>
            </div>
          </div>
        </div>
        <div className={`card-glow md:col-span-2 border ${bloodhoundStatus?.available ? 'border-ok' : 'border-warn'}`}>
          <div className="flex flex-col lg:flex-row lg:items-center gap-4 justify-between">
            <div>
              <div className="flex items-center gap-2 mb-2">
                <Database size={15} className={bloodhoundStatus?.available ? 'text-ok' : 'text-warn'} />
                <h3 className="section-title">BloodHound CE</h3>
                <span className={bloodhoundStatus?.available ? 'badge-low' : 'badge-high'}>
                  {bloodhoundStatus?.available ? 'conectado' : 'sin respuesta'}
                </span>
              </div>
              <p className="text-xs text-slate-500">
                Análisis profesional de rutas de ataque Active Directory, privilegios, sesiones y control paths. Requiere ingesta de datos BloodHound/SharpHound.
              </p>
              <div className="mt-3 grid grid-cols-1 md:grid-cols-3 gap-2 text-xs">
                <div className="bg-bg-950 rounded-lg p-3">
                  <div className="text-slate-500">URL</div>
                  <div className="font-mono text-slate-200 truncate">{serviceUrl(bloodhoundStatus, 8081)}</div>
                </div>
                <div className="bg-bg-950 rounded-lg p-3">
                  <div className="text-slate-500">Usuario</div>
                  <div className="font-mono text-slate-200">{bloodhoundStatus?.username || 'admin'}</div>
                </div>
                <div className="bg-bg-950 rounded-lg p-3">
                  <div className="text-slate-500">Arranque</div>
                  <div className="font-mono text-slate-200">./startsistema.sh --heavy</div>
                </div>
              </div>
            </div>
            <div className="flex flex-wrap gap-2 lg:justify-end">
              <button
                className="btn-primary flex items-center gap-2"
                onClick={() => window.open(serviceUrl(bloodhoundStatus, 8081), '_blank', 'noopener,noreferrer')}
              >
                <ExternalLink size={13} /> Abrir consola
              </button>
              <button
                className="btn-ghost flex items-center gap-2"
                onClick={() => navigator.clipboard.writeText(bloodhoundStatus?.commands?.logs || 'docker compose --profile heavy logs -f bloodhound')}
              >
                <ClipboardCheck size={13} /> Copiar logs
              </button>
            </div>
          </div>
        </div>
      </div>

      <div className="card-glow">
        <div className="flex items-center gap-2 mb-3">
          <ClipboardCheck size={15} className="text-accent" />
          <h3 className="section-title">Contexto operativo del engagement</h3>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div>
            <label className="label">Proyecto activo para validación</label>
            <select className="select" value={selectedProject} onChange={e => setSelectedProject(e.target.value)}>
              <option value="">Sin proyecto seleccionado</option>
              {projects.map(p => <option key={p.id} value={p.id}>{p.name}{p.client ? ` (${p.client})` : ''}</option>)}
            </select>
          </div>
          <div className="bg-bg-950 rounded-xl p-4">
            <div className="text-xs text-slate-500 mb-1">Readiness</div>
            <div className="text-2xl font-mono font-bold text-accent">
              {projectReadiness?.readiness?.score ?? 0}%
            </div>
          </div>
          <div className={`rounded-xl p-4 border ${selectedProject ? (readinessReady ? 'bg-ok-glow border-ok' : 'bg-warn-glow border-warn') : 'bg-bg-950 border-bg-700'}`}>
            <div className="text-xs text-slate-500 mb-1">Estado</div>
            <div className={`text-sm font-medium ${selectedProject ? (readinessReady ? 'text-ok' : 'text-warn') : 'text-slate-400'}`}>
              {readinessStatus}
            </div>
          </div>
        </div>
        <div className="mt-4 flex flex-wrap gap-2">
          {readinessMissing.map(item => <span key={item} className="badge-high">{READINESS_LABELS[item] || item}</span>)}
          {!selectedProject && <span className="badge-accepted">Toda técnica activa exige proyecto, alcance y RoE</span>}
          {projectReadiness?.roe?.testing_hours && (
            <span className="badge-info">
              Ventana: {projectReadiness.roe.testing_hours}
            </span>
          )}
        </div>
        <div className="mt-4 rounded-xl border p-3 bg-bg-950 border-bg-700">
          <div className="text-sm font-medium text-slate-200">Guardrail de servidor activo</div>
          <div className="text-xs text-slate-500 mt-1">El backend valida proyecto, propietario, alcance, exclusiones y ventana. No puede desactivarse desde la interfaz.</div>
          {selectedProject && <div className="mt-2 text-xs text-ok">Todo resultado exitoso se guarda automáticamente en el proyecto activo junto con objetivo, salida y procedencia.</div>}
        </div>
        {policyBlock && (
          <div className="mt-4 rounded-xl border border-warn bg-warn-glow p-4" role="alert">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="text-sm font-semibold text-warn">Ejecución de {policyBlock.tool} bloqueada</div>
                <div className="mt-1 text-xs text-slate-400">Objetivo: <span className="font-mono text-slate-200">{policyBlock.target || 'sin objetivo'}</span>. Resuelve estos controles y vuelve a ejecutar; la configuración no se pierde.</div>
              </div>
              <button className="btn-primary text-xs" onClick={() => window.location.assign(`/projects/${selectedProject}?edit=roe&return=tools`)}>
                Corregir controles ahora
              </button>
            </div>
            <div className="mt-4 grid grid-cols-1 lg:grid-cols-2 gap-3">
              {(policyBlock.codes.length ? policyBlock.codes : ['scope_defined']).map(code => {
                const guide = POLICY_GUIDANCE[code] || { title: code, why: 'Este control forma parte de las reglas autorizadas del engagement.', fix: 'Revisa el alcance y las RoE del proyecto.' }
                return <div key={code} className="rounded-lg border border-warn/40 bg-bg-950 p-3">
                  <div className="text-sm font-semibold text-slate-100">{guide.title}</div>
                  <div className="mt-2 text-xs text-slate-400"><span className="text-slate-300">Por qué:</span> {guide.why}</div>
                  <div className="mt-1 text-xs text-slate-400"><span className="text-accent">Cómo resolverlo:</span> {guide.fix}</div>
                  {code === 'fuera_de_ventana_horaria' && <div className="mt-2 text-xs font-mono text-slate-300">Ventana: {projectReadiness?.roe?.testing_hours || 'no definida'} · servidor UTC: {policyBlock.policy?.hours_status?.current_utc || '--:--'}</div>}
                </div>
              })}
            </div>
          </div>
        )}
      </div>

      {/* Tool status */}
      <div className="card-glow">
        <h3 className="section-title mb-3"><Shield size={15} className="text-accent"/> Estado de herramientas</h3>
        <div className="flex flex-wrap gap-2">
          {Object.entries(avail).map(([name, info]) => (
            <span key={name} title={info.desc}
              className={`badge ${info.available ? 'badge-low' : 'badge-accepted'}`}>
              {info.available ? '✓' : '✗'} {name}
            </span>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">

        {/* NMAP */}
        <ToolCard id="nmap" title="Nmap — Port Scanner" icon={Wifi} color="accent" group="recon" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('nmap')} result={results.nmap} target={nmap.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Target</label>
              <input className="input font-mono" value={nmap.target} onChange={e => setNmap(f=>({...f,target:e.target.value}))} placeholder="192.0.2.0/24 | example.com" />
            </div>
            <div>
              <label className="label">Perfil</label>
              <select className="select" value={nmap.profile} onChange={e => setNmap(f=>({...f,profile:e.target.value}))}>
                <option value="quick">Quick — Top 100 puertos</option>
                <option value="full">Full — Todos + versiones</option>
                <option value="stealth">Stealth — SYN scan</option>
                <option value="vuln">Vuln — Scripts NSE</option>
                <option value="udp">UDP — Top 100 UDP</option>
              </select>
            </div>
            <OptionGuide info={NMAP_PROFILE_HELP[nmap.profile]} note="El perfil no modifica el alcance autorizado: el target siempre debe pasar los controles de RoE antes de ejecutarse."/>
            <div className="text-[11px] text-slate-400">
              Plazo máximo por ejecución: <strong className="text-slate-200">{({quick:420,full:900,stealth:600,vuln:900,udp:600})[nmap.profile]} segundos</strong>. No es una estimación de duración; puede finalizar antes.
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!nmap.target || running.nmap || !isAvail('nmap')}
              onClick={() => run('nmap', '/nmap', nmap, nmap.target)}>
              {running.nmap ? <><Spinner size={14}/> Escaneando...</> : <><Play size={14}/> Ejecutar Nmap</>}
            </button>
          </div>
          <ResultBlock result={results.nmap} tool="nmap" />
        </ToolCard>

        {/* Subdomain */}
        <ToolCard id="subdomain" title="Subdomain Enumeration" icon={Search} color="purple" group="recon" activeGroup={activeGroup} scopeFilter={toolScope}
          result={results.subdomain} target={subdomain.domain}>
          <div className="space-y-3">
            <div>
              <label className="label">Dominio</label>
              <input className="input font-mono" value={subdomain.domain} onChange={e => setSubdomain({domain:e.target.value})} placeholder="example.com" />
            </div>
            <p className="text-xs text-slate-500">subfinder + DNS brute (5000 subdominios)</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!subdomain.domain || running.subdomain}
              onClick={() => run('subdomain', '/subdomain', subdomain, subdomain.domain)}>
              {running.subdomain ? <><Spinner size={14}/> Enumerando...</> : <><Play size={14}/> Enumerar</>}
            </button>
          </div>
          <ResultBlock result={results.subdomain} tool="subdomain" />
        </ToolCard>

        {/* Web Recon */}
        <ToolCard id="web-recon" title="Web Recon — CDN/WAF + Evidencia" icon={Globe} color="ok" group="delivery" activeGroup={activeGroup} scopeFilter={toolScope}
          result={results.webRecon} target={webRecon.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL objetivo</label>
              <input className="input font-mono" value={webRecon.url} onChange={e => setWebRecon({url:e.target.value})} placeholder="https://example.com" />
            </div>
            <p className="text-xs text-slate-500">Cloudflare/CDN · Headers · TLS · Tecnologias · Nikto (~60s)</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!webRecon.url || running.webRecon}
              onClick={() => run('webRecon', '/web-recon', webRecon, webRecon.url)}>
              {running.webRecon ? <><Spinner size={14}/> Analizando...</> : <><Play size={14}/> Web Recon</>}
            </button>
          </div>
          <ResultBlock result={results.webRecon} tool="web-recon" />
        </ToolCard>

        {/* WhatWeb */}
        <ToolCard id="whatweb" title="WhatWeb — Fingerprinting" icon={Globe} color="accent" group="delivery" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('whatweb')} result={results.whatweb} target={whatweb.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL objetivo</label>
              <input className="input font-mono" value={whatweb.url} onChange={e => setWhatweb({url:e.target.value})} placeholder="https://example.com" />
            </div>
            <p className="text-xs text-slate-500">Fingerprint de frameworks, CMS, banners y tecnologías web</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!whatweb.url || running.whatweb || !isAvail('whatweb')}
              onClick={() => run('whatweb', '/whatweb', whatweb, whatweb.url)}>
              {running.whatweb ? <><Spinner size={14}/> Fingerprinting...</> : <><Play size={14}/> WhatWeb</>}
            </button>
          </div>
          <ResultBlock result={results.whatweb} tool="whatweb" />
        </ToolCard>

        {/* Wafw00f */}
        <ToolCard id="wafw00f" title="Wafw00f — Detección de WAF" icon={Shield} color="warn" group="delivery" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('wafw00f')} result={results.wafw00f} target={wafw00f.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL objetivo</label>
              <input className="input font-mono" value={wafw00f.url} onChange={e => setWafw00f({url:e.target.value})} placeholder="https://example.com" />
            </div>
            <p className="text-xs text-slate-500">Identifica WAF, CDN y controles de filtrado visibles</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!wafw00f.url || running.wafw00f || !isAvail('wafw00f')}
              onClick={() => run('wafw00f', '/wafw00f', wafw00f, wafw00f.url)}>
              {running.wafw00f ? <><Spinner size={14}/> Detectando...</> : <><Play size={14}/> Wafw00f</>}
            </button>
          </div>
          <ResultBlock result={results.wafw00f} tool="wafw00f" />
        </ToolCard>

        {/* OSINT */}
        <ToolCard id="osint" title="OSINT — Reconocimiento Pasivo" icon={Search} color="warn" group="recon" activeGroup={activeGroup} scopeFilter={toolScope}
          result={results.osint} target={osint.target}>
          <div className="space-y-3">
            <div className="grid grid-cols-3 gap-2">
              {['domain','ip','email'].map(t => (
                <button key={t} onClick={() => setOsint(f=>({...f,type:t}))}
                  className={`btn text-xs ${osint.type===t ? 'btn-primary' : 'btn-ghost'}`}>{t}</button>
              ))}
            </div>
            <input className="input font-mono" value={osint.target} onChange={e => setOsint(f=>({...f,target:e.target.value}))}
              placeholder={osint.type==='email' ? 'user@example.com' : osint.type==='ip' ? '1.2.3.4' : 'example.com'} />
            <p className="text-xs text-slate-500">WHOIS · DNS · Certificados · Geo · Reverse DNS</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!osint.target || running.osint}
              onClick={() => run('osint', '/osint', osint, osint.target)}>
              {running.osint ? <><Spinner size={14}/> Recopilando...</> : <><Play size={14}/> OSINT</>}
            </button>
          </div>
          <ResultBlock result={results.osint} tool="osint" />
        </ToolCard>

        {/* Nuclei */}
        <ToolCard id="nuclei" title="Nuclei — Vulnerability Scanner" icon={Zap} color="danger" group="exploitation" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('nuclei')} result={results.nuclei} target={nuclei.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Target URL</label>
              <input className="input font-mono" value={nuclei.target} onChange={e => setNuclei(f=>({...f,target:e.target.value}))} placeholder="https://example.com" />
            </div>
            <div>
              <label className="label">Severidad</label>
              <select className="select" value={nuclei.severity} onChange={e => setNuclei(f=>({...f,severity:e.target.value}))}>
                <option value="critical">Solo Critical</option>
                <option value="high,critical">High + Critical</option>
                <option value="medium,high,critical">Medium en adelante</option>
                <option value="info,low,medium,high,critical">Todo</option>
              </select>
              <div className="mt-2 text-[11px] leading-relaxed text-slate-500">{NUCLEI_SEVERITY_HELP[nuclei.severity]}</div>
            </div>
            <div>
              <label className="label">Perfil</label>
              <select className="select" value={nuclei.profile} onChange={e => setNuclei(f=>({...f,profile:e.target.value}))}>
                <option value="pro">Pro — CVE, exposure, misconfig, takeover, ssl</option>
                <option value="standard">Standard — severidad solamente</option>
              </select>
            </div>
            <OptionGuide info={NUCLEI_PROFILE_HELP[nuclei.profile]} note="Una coincidencia de Nuclei sigue siendo un candidato V0 hasta que Proof Engine la revise y documente."/>
            <button className="btn-danger w-full flex items-center justify-center gap-2"
              disabled={!nuclei.target || running.nuclei || !isAvail('nuclei')}
              onClick={() => run('nuclei', '/nuclei', nuclei, nuclei.target)}>
              {running.nuclei ? <><Spinner size={14}/> Escaneando...</> : <><Zap size={14}/> Nuclei Scan</>}
            </button>
          </div>
          <ResultBlock result={results.nuclei} tool="nuclei" />
        </ToolCard>

        {/* OWASP ZAP */}
        <ToolCard id="zap" title="OWASP ZAP — Web DAST" icon={Shield} color="warn" group="exploitation" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('zap')} result={results.zap} target={zap.target} projectId={selectedProject}>
          <div className="space-y-3">
            <div>
              <label className="label">Target URL</label>
              <input className="input font-mono" value={zap.target} onChange={e => setZap({target:e.target.value})} placeholder="https://example.com" />
            </div>
            <p className="text-xs text-slate-500">DAST web con salida JSON. La ejecucion respeta proyecto, alcance y RoE, y los alertas se guardan con procedencia.</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!zap.target || running.zap || !isAvail('zap')}
              onClick={() => run('zap', '/zap', zap, zap.target)}>
              {running.zap ? <><Spinner size={14}/> Ejecutando ZAP...</> : <><Shield size={14}/> Ejecutar OWASP ZAP</>}
            </button>
          </div>
          <ResultBlock result={results.zap} tool="zap" />
        </ToolCard>

        {/* Mail security */}
        <ToolCard id="mailsec" title="Mail Security — SPF/DMARC/MX" icon={Mail} color="accent" group="delivery" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('mailsec')} result={results.mailsec} target={mailsec.domain}>
          <div className="space-y-3">
            <div>
              <label className="label">Dominio</label>
              <input className="input font-mono" value={mailsec.domain} onChange={e => setMailsec({domain:e.target.value})} placeholder="empresa.com" />
            </div>
            <p className="text-xs text-slate-500">MX · SPF · DMARC · MTA-STS · TLS-RPT · STARTTLS</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!mailsec.domain || running.mailsec || !isAvail('mailsec')}
              onClick={() => run('mailsec', '/mailsec', mailsec, mailsec.domain)}>
              {running.mailsec ? <><Spinner size={14}/> Analizando correo...</> : <><Mail size={14}/> Analizar correo</>}
            </button>
          </div>
          <ResultBlock result={results.mailsec} tool="mailsec" />
        </ToolCard>

        {/* testssl */}
        <ToolCard id="testssl" title="testssl.sh — TLS Profundo" icon={Lock} color="purple" group="exploitation" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('testssl')} result={results.testssl} target={testssl.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Host o URL</label>
              <input className="input font-mono" value={testssl.target} onChange={e => setTestssl({target:e.target.value})} placeholder="example.com:443" />
            </div>
            <p className="text-xs text-slate-500">Ciphers, protocolos, vulnerabilidades TLS y configuración</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!testssl.target || running.testssl || !isAvail('testssl')}
              onClick={() => run('testssl', '/testssl', testssl, testssl.target)}>
              {running.testssl ? <><Spinner size={14}/> Analizando TLS...</> : <><Play size={14}/> testssl.sh</>}
            </button>
          </div>
          <ResultBlock result={results.testssl} tool="testssl" />
        </ToolCard>

        {/* Trivy */}
        <ToolCard id="trivy" title="Trivy — Supply Chain" icon={PackageSearch} color="ok" group="impact" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('trivy')} result={results.trivy} target={trivy.target}>
          <div className="space-y-3">
            <div className="grid grid-cols-3 gap-2">
              {['image','fs','repo'].map(t => (
                <button key={t} onClick={() => setTrivy(f=>({...f,scan_type:t}))}
                  className={`btn text-xs ${trivy.scan_type===t ? 'btn-primary' : 'btn-ghost'}`}>{t}</button>
              ))}
            </div>
            <OptionGuide info={TRIVY_SCAN_HELP[trivy.scan_type]}/>
            <input className="input font-mono" value={trivy.target} onChange={e => setTrivy(f=>({...f,target:e.target.value}))}
              placeholder={trivy.scan_type === 'image' ? 'nginx:latest' : '/app'} />
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!trivy.target || running.trivy || !isAvail('trivy')}
              onClick={() => run('trivy', '/trivy', trivy, trivy.target)}>
              {running.trivy ? <><Spinner size={14}/> Escaneando...</> : <><PackageSearch size={14}/> Trivy</>}
            </button>
          </div>
          <ResultBlock result={results.trivy} tool="trivy" />
        </ToolCard>

        {/* SSL Scan */}
        <ToolCard id="sslscan" title="SSLScan — Análisis SSL/TLS" icon={Lock} color="purple" group="exploitation" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('sslscan')} result={results.sslscan} target={sslscan.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Host (o host:puerto)</label>
              <input className="input font-mono" value={sslscan.target} onChange={e => setSslscan({target:e.target.value})} placeholder="example.com o example.com:8443" />
            </div>
            <p className="text-xs text-slate-500">Protocolos · Ciphers · Heartbleed · POODLE · DROWN · Certificado</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!sslscan.target || running.sslscan || !isAvail('sslscan')}
              onClick={() => run('sslscan', '/sslscan', sslscan, sslscan.target)}>
              {running.sslscan ? <><Spinner size={14}/> Analizando SSL...</> : <><Play size={14}/> SSLScan</>}
            </button>
          </div>
          <ResultBlock result={results.sslscan} tool="sslscan" />
        </ToolCard>

        {/* Hydra */}
        <ToolCard id="hydra" title="Hydra — Brute Force" icon={Key} color="danger" group="access" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('hydra')} result={results.hydra} target={hydra.target}>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Target</label>
                <input className="input font-mono" value={hydra.target} onChange={e => setHydra(f=>({...f,target:e.target.value}))} placeholder="192.0.2.10" />
              </div>
              <div>
                <label className="label">Servicio</label>
                <select className="select" value={hydra.service} onChange={e => setHydra(f=>({...f,service:e.target.value}))}>
                  {['ssh','ftp','telnet','smtp','rdp','vnc','http-get','mysql','mssql'].map(s => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
            </div>
            <div>
              <label className="label">Usuarios (separados por coma)</label>
              <input className="input font-mono text-xs" value={hydra.userlist} onChange={e => setHydra(f=>({...f,userlist:e.target.value}))} />
            </div>
            <div>
              <label className="label">Contraseñas (separadas por coma)</label>
              <input className="input font-mono text-xs" value={hydra.passlist} onChange={e => setHydra(f=>({...f,passlist:e.target.value}))} />
            </div>
            <div className="bg-warn-glow border border-warn rounded-lg p-2 text-xs text-warn">
              ⚠ Solo usar en sistemas autorizados. Quedan registros en logs del target.
            </div>
            <button className="btn-danger w-full flex items-center justify-center gap-2"
              disabled={!hydra.target || running.hydra || !isAvail('hydra')}
              onClick={() => run('hydra', '/hydra', hydra, hydra.target)}>
              {running.hydra ? <><Spinner size={14}/> Forzando...</> : <><Key size={14}/> Hydra Brute Force</>}
            </button>
          </div>
          <ResultBlock result={results.hydra} tool="hydra" />
        </ToolCard>

        {/* Masscan */}
        <ToolCard id="masscan" title="Exposure Discovery — Puertos + Evidencia" icon={Wifi} color="warn" group="recon" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('masscan')} result={results.masscan} target={masscan.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Target</label>
              <input className="input font-mono" value={masscan.target} onChange={e => setMasscan(f=>({...f,target:e.target.value}))} placeholder="192.0.2.0/24 | 1.2.3.4 | example.com" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Puertos</label>
                <input className="input font-mono text-xs" value={masscan.ports} onChange={e => setMasscan(f=>({...f,ports:e.target.value}))} placeholder="1-1000,8080,8443" />
              </div>
              <div>
                <label className="label">Rate</label>
                <input className="input" type="number" min="100" step="100" value={masscan.rate} onChange={e => setMasscan(f=>({...f,rate:parseInt(e.target.value || '1000')}))} />
              </div>
            </div>
            <div className="bg-warn-glow border border-warn rounded-lg p-2 text-xs text-warn">
              Usa Masscan cuando aplica y confirma con Naabu/Nmap. En dominios con CDN/WAF informa limitaciones para reporte.
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!masscan.target || running.masscan || !isAvail('masscan')}
              onClick={() => run('masscan', '/masscan', masscan, masscan.target)}>
              {running.masscan ? <><Spinner size={14}/> Analizando exposición...</> : <><Play size={14}/> Descubrir exposición</>}
            </button>
          </div>
          <ResultBlock result={results.masscan} tool="masscan" />
        </ToolCard>

        {/* ffuf */}
        <ToolCard id="ffuf" title="ffuf — Web Fuzzer" icon={Terminal} color="purple" group="delivery" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('ffuf')} result={results.ffuf} target={ffuf.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL con FUZZ</label>
              <input className="input font-mono" value={ffuf.url} onChange={e => setFfuf(f=>({...f,url:e.target.value}))} placeholder="https://example.com/FUZZ" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Wordlist</label>
                <select className="select" value={ffuf.wordlist} onChange={e => setFfuf(f=>({...f,wordlist:e.target.value}))}>
                  <option value="common">Common (4.6k)</option>
                  <option value="directory-list-small">Dir list</option>
                </select>
              </div>
              <div>
                <label className="label">Extensiones</label>
                <input className="input font-mono text-xs" value={ffuf.extensions} onChange={e => setFfuf(f=>({...f,extensions:e.target.value}))} placeholder="php,html,js" />
              </div>
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!ffuf.url || running.ffuf || !isAvail('ffuf')}
              onClick={() => run('ffuf', '/ffuf', ffuf, ffuf.url)}>
              {running.ffuf ? <><Spinner size={14}/> Fuzzing...</> : <><Play size={14}/> ffuf</>}
            </button>
          </div>
          <ResultBlock result={results.ffuf} tool="ffuf" />
        </ToolCard>

        {/* httpx */}
        <ToolCard id="httpx" title="httpx — HTTP Probing" icon={Globe} color="accent" group="recon" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('httpx')} result={results.httpx} target="multiple">
          <div className="space-y-3">
            <div>
              <label className="label">Targets (uno por línea)</label>
              <textarea className="input h-20 resize-none font-mono text-xs" value={httpx.targets}
                onChange={e => setHttpx({targets:e.target.value})} placeholder={"example.com\nsub.example.com\n1.2.3.4"} />
            </div>
            <p className="text-xs text-slate-500">Título · Tecnologías · Status · Server · Content-Length</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!httpx.targets || running.httpx || !isAvail('httpx')}
              onClick={() => run('httpx', '/httpx', {targets: httpx.targets.split('\n').filter(Boolean)}, httpx.targets)}>
              {running.httpx ? <><Spinner size={14}/> Probando...</> : <><Play size={14}/> httpx</>}
            </button>
          </div>
          <ResultBlock result={results.httpx} tool="httpx" />
        </ToolCard>

        {/* Banner Grabbing */}
        <ToolCard id="banner" title="Banner Grabbing — Netcat" icon={Terminal} color="warn" group="recon" activeGroup={activeGroup} scopeFilter={toolScope}
          result={results.banner} target={`${banner.host}:${banner.port}`}>
          <div className="space-y-3">
            <div className="grid grid-cols-3 gap-3">
              <div className="col-span-2">
                <label className="label">Host</label>
                <input className="input font-mono" value={banner.host} onChange={e => setBanner(f=>({...f,host:e.target.value}))} placeholder="192.0.2.10" />
              </div>
              <div>
                <label className="label">Puerto</label>
                <input className="input font-mono" type="number" value={banner.port} onChange={e => setBanner(f=>({...f,port:parseInt(e.target.value)}))} />
              </div>
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!banner.host || running.banner}
              onClick={() => run('banner', '/banner', banner, `${banner.host}:${banner.port}`)}>
              {running.banner ? <><Spinner size={14}/> Grabbing...</> : <><Play size={14}/> Banner Grab</>}
            </button>
          </div>
          <ResultBlock result={results.banner} tool="banner" />
        </ToolCard>

        {/* SQLMap */}
        <ToolCard id="sqlmap" title="SQLMap — SQL Injection" icon={Database} color="danger" group="exploitation" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('sqlmap')} result={results.sqlmap} target={sqlmap.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL objetivo</label>
              <input className="input font-mono" value={sqlmap.url} onChange={e => setSqlmap(f=>({...f,url:e.target.value}))} placeholder="https://example.com/page?id=1" />
            </div>
            <div>
              <label className="label">POST data (opcional)</label>
              <input className="input font-mono text-xs" value={sqlmap.data} onChange={e => setSqlmap(f=>({...f,data:e.target.value}))} placeholder="user=admin&pass=test" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Level (1-5)</label>
                <input className="input" type="number" min="1" max="5" value={sqlmap.level} onChange={e => setSqlmap(f=>({...f,level:parseInt(e.target.value)}))} />
              </div>
              <div>
                <label className="label">Risk (1-3)</label>
                <input className="input" type="number" min="1" max="3" value={sqlmap.risk} onChange={e => setSqlmap(f=>({...f,risk:parseInt(e.target.value)}))} />
              </div>
            </div>
            <div className="bg-warn-glow border border-warn rounded-lg p-2 text-xs text-warn">
              ⚠ Solo usar en sistemas con autorización explícita.
            </div>
            <button className="btn-danger w-full flex items-center justify-center gap-2"
              disabled={!sqlmap.url || running.sqlmap || !isAvail('sqlmap')}
              onClick={() => run('sqlmap', '/sqlmap', sqlmap, sqlmap.url)}>
              {running.sqlmap ? <><Spinner size={14}/> Detectando SQLi...</> : <><Database size={14}/> SQLMap</>}
            </button>
          </div>
          <ResultBlock result={results.sqlmap} tool="sqlmap" />
        </ToolCard>

        {/* Exploitability validation */}
        <ToolCard id="exploit-validation" title="Validación de Explotabilidad — Evidencia Controlada" icon={ClipboardCheck} color="danger" group="exploitation" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('exploit-validation')} result={results['exploit-validation']} target={exploitValidation.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Target autorizado</label>
              <input className="input font-mono" value={exploitValidation.target}
                onChange={e => setExploitValidation(f=>({...f,target:e.target.value}))}
                placeholder="https://target-autorizado.local" />
            </div>
            <div>
              <label className="label">Hallazgo a validar</label>
              <textarea className="input h-20 resize-none text-xs" value={exploitValidation.finding}
                onChange={e => setExploitValidation(f=>({...f,finding:e.target.value}))}
                placeholder="Apache 2.4.49 expuesto / path traversal reportado / banner vulnerable" />
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="label">CVE</label>
                <input className="input font-mono" value={exploitValidation.cve_id}
                  onChange={e => setExploitValidation(f=>({...f,cve_id:e.target.value}))}
                  placeholder="CVE-2021-41773" />
              </div>
              <div>
                <label className="label">Servicio</label>
                <input className="input font-mono" value={exploitValidation.service}
                  onChange={e => setExploitValidation(f=>({...f,service:e.target.value}))}
                  placeholder="apache httpd" />
              </div>
              <div>
                <label className="label">Modo</label>
                <select className="select" value={exploitValidation.mode} onChange={e => setExploitValidation(f=>({...f,mode:e.target.value}))}>
                  <option value="safe">Seguro / no destructivo</option>
                  <option value="controlled">PoC controlada / asistida</option>
                </select>
              </div>
            </div>
            <p className="text-xs text-slate-500">
              Seguro ejecuta evidencia pasiva. PoC controlada agrega fingerprinting y un playbook asistido con comandos de impacto medio/alto sin ejecución ciega.
            </p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!exploitValidation.target || !exploitValidation.finding || running['exploit-validation'] || !isAvail('exploit-validation')}
              onClick={() => run('exploit-validation', '/exploit-validation', exploitValidation, exploitValidation.target)}>
              {running['exploit-validation'] ? <><Spinner size={14}/> Validando...</> : <><ClipboardCheck size={14}/> Validar explotabilidad</>}
            </button>
          </div>
          <ResultBlock result={results['exploit-validation']} tool="exploit-validation" />
        </ToolCard>

        {/* SearchSploit */}
        <ToolCard id="searchsploit" title="SearchSploit — Correlación de Exploits" icon={Search} color="accent" group="weaponization" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('searchsploit')} result={results.searchsploit} target={searchsploit.query}>
          <div className="space-y-3">
            <div>
              <label className="label">Consulta</label>
              <input className="input font-mono" value={searchsploit.query} onChange={e => setSearchsploit(f=>({...f,query:e.target.value}))} placeholder="apache 2.4.49 | openssh 7.4 | wordpress 5.8" />
            </div>
            <div>
              <label className="label">Tipo</label>
              <select className="select" value={searchsploit.type} onChange={e => setSearchsploit(f=>({...f,type:e.target.value}))}>
                <option value="all">Todo</option>
                <option value="remote">Remote</option>
                <option value="local">Local</option>
                <option value="webapps">Webapps</option>
                <option value="dos">DoS</option>
              </select>
            </div>
            <p className="text-xs text-slate-500">Correlaciona banners/versiones con PoCs públicas conocidas</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!searchsploit.query || running.searchsploit || !isAvail('searchsploit')}
              onClick={() => run('searchsploit', '/searchsploit', searchsploit, searchsploit.query)}>
              {running.searchsploit ? <><Spinner size={14}/> Correlacionando...</> : <><Play size={14}/> SearchSploit</>}
            </button>
          </div>
          <ResultBlock result={results.searchsploit} tool="searchsploit" />
        </ToolCard>

        {/* Hashcat */}
        <ToolCard id="hashcat" title="Hashcat — Password Cracking" icon={Key} color="danger" group="access" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('hashcat')} result={results.hashcat} target={hashcat.hash}>
          <div className="space-y-3">
            <div>
              <label className="label">Hash</label>
              <textarea className="input h-20 resize-none font-mono text-xs" value={hashcat.hash}
                onChange={e => setHashcat(f=>({...f, hash: e.target.value}))} placeholder="5f4dcc3b5aa765d61d8327deb882cf99" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Modo</label>
                <input className="input font-mono text-xs" value={hashcat.mode}
                  onChange={e => setHashcat(f=>({...f, mode: e.target.value}))} placeholder="0, 1000, 1800..." />
              </div>
              <div>
                <label className="label">Wordlist</label>
                <input className="input font-mono text-xs" value={hashcat.wordlist}
                  onChange={e => setHashcat(f=>({...f, wordlist: e.target.value}))} placeholder="/opt/wordlists/rockyou.txt" />
              </div>
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!hashcat.hash || running.hashcat || !isAvail('hashcat')}
              onClick={() => run('hashcat', '/hashcat', hashcat, hashcat.hash)}>
              {running.hashcat ? <><Spinner size={14}/> Cracking...</> : <><Key size={14}/> Hashcat</>}
            </button>
          </div>
          <ResultBlock result={results.hashcat} tool="hashcat" />
        </ToolCard>

        {/* John */}
        <ToolCard id="john" title="John — Hash Cracking" icon={Lock} color="warn" group="access" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('john')} result={results.john} target={john.hash}>
          <div className="space-y-3">
            <div>
              <label className="label">Hash</label>
              <textarea className="input h-20 resize-none font-mono text-xs" value={john.hash}
                onChange={e => setJohn(f=>({...f, hash: e.target.value}))} placeholder="$1$saltsalt$hash..." />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Formato</label>
                <input className="input font-mono text-xs" value={john.format}
                  onChange={e => setJohn(f=>({...f, format: e.target.value}))} placeholder="auto, raw-md5, nt, bcrypt..." />
              </div>
              <div>
                <label className="label">Wordlist</label>
                <input className="input font-mono text-xs" value={john.wordlist}
                  onChange={e => setJohn(f=>({...f, wordlist: e.target.value}))} placeholder="/opt/wordlists/rockyou.txt" />
              </div>
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!john.hash || running.john || !isAvail('john')}
              onClick={() => run('john', '/john', john, john.hash)}>
              {running.john ? <><Spinner size={14}/> Cracking...</> : <><Lock size={14}/> John</>}
            </button>
          </div>
          <ResultBlock result={results.john} tool="john" />
        </ToolCard>

        {/* Kerbrute */}
        <ToolCard id="kerbrute" title="Kerbrute — Kerberos Recon" icon={Shield} color="accent" group="access" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('kerbrute')} result={results.kerbrute} target={kerbrute.domain}>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Dominio</label>
                <input className="input font-mono" value={kerbrute.domain}
                  onChange={e => setKerbrute(f=>({...f, domain: e.target.value}))} placeholder="empresa.local" />
              </div>
              <div>
                <label className="label">DC IP</label>
                <input className="input font-mono" value={kerbrute.dc_ip}
                  onChange={e => setKerbrute(f=>({...f, dc_ip: e.target.value}))} placeholder="198.51.100.10" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Acción</label>
                <select className="select" value={kerbrute.action} onChange={e => setKerbrute(f=>({...f, action: e.target.value}))}>
                  <option value="userenum">userenum</option>
                  <option value="bruteuser">bruteuser</option>
                  <option value="passwordspray">passwordspray</option>
                </select>
              </div>
              <div>
                <label className="label">Wordlist</label>
                <input className="input font-mono text-xs" value={kerbrute.wordlist}
                  onChange={e => setKerbrute(f=>({...f, wordlist: e.target.value}))} placeholder="/opt/wordlists/rockyou.txt" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Usuario</label>
                <input className="input font-mono text-xs" value={kerbrute.user}
                  onChange={e => setKerbrute(f=>({...f, user: e.target.value}))} placeholder="usuario" />
              </div>
              <div>
                <label className="label">Password</label>
                <input className="input font-mono text-xs" value={kerbrute.password}
                  onChange={e => setKerbrute(f=>({...f, password: e.target.value}))} placeholder="Password o spray" />
              </div>
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!kerbrute.domain || !kerbrute.dc_ip || running.kerbrute || !isAvail('kerbrute')}
              onClick={() => run('kerbrute', '/kerbrute', kerbrute, kerbrute.domain)}>
              {running.kerbrute ? <><Spinner size={14}/> Enumerando...</> : <><Shield size={14}/> Kerbrute</>}
            </button>
          </div>
          <ResultBlock result={results.kerbrute} tool="kerbrute" />
        </ToolCard>

        {/* NetExec */}
        <ToolCard id="netexec" title="NetExec — Active Directory" icon={Database} color="purple" group="access" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('netexec')} result={results.netexec} target={netexec.target}>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Target</label>
                <input className="input font-mono" value={netexec.target}
                  onChange={e => setNetexec(f=>({...f, target: e.target.value}))} placeholder="198.51.100.10" />
              </div>
              <div>
                <label className="label">Dominio</label>
                <input className="input font-mono" value={netexec.domain}
                  onChange={e => setNetexec(f=>({...f, domain: e.target.value}))} placeholder="empresa.local" />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Usuario</label>
                <input className="input font-mono" value={netexec.username}
                  onChange={e => setNetexec(f=>({...f, username: e.target.value}))} placeholder="usuario" />
              </div>
              <div>
                <label className="label">Password</label>
                <input className="input font-mono" value={netexec.password}
                  onChange={e => setNetexec(f=>({...f, password: e.target.value}))} placeholder="password" />
              </div>
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!netexec.target || !netexec.username || !netexec.password || running.netexec || !isAvail('netexec')}
              onClick={() => run('netexec', '/netexec', netexec, netexec.target)}>
              {running.netexec ? <><Spinner size={14}/> Consultando...</> : <><Database size={14}/> NetExec</>}
            </button>
          </div>
          <ResultBlock result={results.netexec} tool="netexec" />
        </ToolCard>

        {/* theHarvester */}
        <ToolCard id="harvester" title="theHarvester — OSINT Evidenciable" icon={Search} color="warn" group="recon" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('theHarvester') || isAvail('theharvester')} result={results.harvester} target={harvester.domain}>
          <div className="space-y-3">
            <div>
              <label className="label">Dominio</label>
              <input className="input font-mono" value={harvester.domain}
                onChange={e => setHarvester(f=>({...f, domain: e.target.value}))}
                placeholder="empresa.com" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Fuentes</label>
                <input className="input font-mono text-xs" value={harvester.sources}
                  onChange={e => setHarvester(f=>({...f, sources: e.target.value}))}
                  placeholder="google,bing,crtsh" />
              </div>
              <div>
                <label className="label">Límite</label>
                <input className="input" type="number" min="20" max="1000" value={harvester.limit}
                  onChange={e => setHarvester(f=>({...f, limit: parseInt(e.target.value || '200')}))} />
              </div>
            </div>
            <p className="text-xs text-slate-500">Recolecta emails, hosts y subdominios para justificar superficie expuesta.</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!harvester.domain || running.harvester || !(isAvail('theHarvester') || isAvail('theharvester'))}
              onClick={() => run('harvester', '/harvester', harvester, harvester.domain)}>
              {running.harvester ? <><Spinner size={14}/> Recolectando...</> : <><Search size={14}/> Ejecutar OSINT</>}
            </button>
          </div>
          <ResultBlock result={results.harvester} tool="harvester" />
        </ToolCard>

        {/* Shodan */}
        <ToolCard id="shodan" title="Shodan — Inteligencia Pasiva" icon={Search} color="accent" group="recon" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('shodan')} result={results.shodan} target={shodan.target}>
          <div className="space-y-3">
            <div>
              <label className="label">IP, dominio o query Shodan</label>
              <input className="input font-mono" value={shodan.target}
                onChange={e => setShodan(f=>({...f, target: e.target.value}))}
                placeholder="8.8.8.8 | example.com | ssl.cert.subject.cn:example.com" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Tipo de consulta</label>
                <select className="select" value={shodan.mode} onChange={e => setShodan(f=>({...f, mode: e.target.value}))}>
                  <option value="auto">Auto</option>
                  <option value="host">Host por IP (API con respaldo InternetDB)</option>
                  <option value="internetdb">InternetDB gratis (IP pública, sin clave)</option>
                  <option value="domain">Dominio DNS (API o DNS + InternetDB gratis)</option>
                  <option value="count">Conteo de query</option>
                </select>
              </div>
              <label className="rounded-lg border border-bg-700 bg-bg-950 px-3 py-2 flex items-center gap-2 text-xs text-slate-300 mt-6">
                <input type="checkbox" checked={shodan.history} onChange={e => setShodan(f=>({...f, history: e.target.checked}))} />
                Incluir histórico
              </label>
            </div>
            <div className="bg-bg-950 border border-bg-700 rounded-lg p-3 text-xs text-slate-300 space-y-2">
              <div className="font-semibold text-slate-200">Cómo funciona Shodan en Audit Fabric</div>
              <p><strong>InternetDB gratis:</strong> consulta IP públicas IPv4 sin API key. Devuelve puertos, hostnames, CPE, etiquetas y CVE indexadas, si existen.</p>
              <p><strong>Host por IP:</strong> intenta Shodan API; si no hay clave o la cuenta responde 401/403, utiliza InternetDB como alternativa y muestra la fuente efectiva.</p>
              <p><strong>Dominio DNS:</strong> intenta la API de Shodan; si no hay clave o faltan permisos, resuelve hasta 4 IPv4 públicas por DNS y consulta InternetDB por cada una. Puede mostrar IPs de CDN o proxies.</p>
              <p><strong>Conteo avanzado:</strong> requiere permisos de Shodan API, sin alternativa gratuita equivalente.</p>
              <p><strong>Limitación:</strong> son datos pasivos que pueden estar desactualizados. Los CVE indexados son indicios, no vulnerabilidades verificadas por Audit Fabric.</p>
            </div>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!shodan.target || running.shodan}
              onClick={() => run('shodan', '/shodan/lookup', shodan, shodan.target)}>
              {running.shodan ? <><Spinner size={14}/> Consultando Shodan...</> : <><Search size={14}/> Consultar Shodan</>}
            </button>
          </div>
          <ResultBlock result={results.shodan} tool="shodan" />
        </ToolCard>

        {/* Gobuster */}
        <ToolCard id="gobuster" title="Gobuster — Discovery Web" icon={FolderPlus} color="purple" group="delivery" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('gobuster')} result={results.gobuster} target={gobuster.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL base</label>
              <input className="input font-mono" value={gobuster.url}
                onChange={e => setGobuster(f=>({...f, url: e.target.value}))}
                placeholder="https://example.com" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Wordlist</label>
                <select className="select" value={gobuster.wordlist} onChange={e => setGobuster(f=>({...f, wordlist: e.target.value}))}>
                  <option value="common">Common</option>
                  <option value="directory-list-small">Directory list</option>
                </select>
              </div>
              <div>
                <label className="label">Threads</label>
                <input className="input" type="number" min="1" max="100" value={gobuster.threads}
                  onChange={e => setGobuster(f=>({...f, threads: parseInt(e.target.value || '50')}))} />
              </div>
            </div>
            <p className="text-xs text-slate-500">Útil para evidenciar paneles, backups, rutas sensibles y superficie no enlazada.</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!gobuster.url || running.gobuster || !isAvail('gobuster')}
              onClick={() => run('gobuster', '/gobuster/dir', gobuster, gobuster.url)}>
              {running.gobuster ? <><Spinner size={14}/> Descubriendo...</> : <><FolderPlus size={14}/> Gobuster dir</>}
            </button>
          </div>
          <ResultBlock result={results.gobuster} tool="gobuster" />
        </ToolCard>

        {/* Katana */}
        <ToolCard id="katana" title="Katana — Crawling y Rutas" icon={Globe} color="accent" group="delivery" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('katana')} result={results.katana} target={katana.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL objetivo</label>
              <input className="input font-mono" value={katana.url}
                onChange={e => setKatana(f=>({...f, url: e.target.value}))}
                placeholder="https://example.com" />
            </div>
            <div>
              <label className="label">Profundidad</label>
              <input className="input" type="number" min="1" max="5" value={katana.depth}
                onChange={e => setKatana(f=>({...f, depth: parseInt(e.target.value || '2')}))} />
            </div>
            <p className="tool-copy text-xs">Crawling para descubrir rutas, parámetros y endpoints que alimentan fuzzing, XSS y validación controlada.</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!katana.url || running.katana || !isAvail('katana')}
              onClick={() => run('katana', '/katana', katana, katana.url)}>
              {running.katana ? <><Spinner size={14}/> Crawleando...</> : <><Globe size={14}/> Ejecutar Katana</>}
            </button>
          </div>
          <ResultBlock result={results.katana} tool="katana" />
        </ToolCard>

        {/* Arjun */}
        <ToolCard id="arjun" title="Arjun — Parameter Discovery" icon={Search} color="purple" group="exploitation" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('arjun')} result={results.arjun} target={arjun.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL objetivo</label>
              <input className="input font-mono" value={arjun.url}
                onChange={e => setArjun(f=>({...f, url: e.target.value}))}
                placeholder="https://example.com/search" />
            </div>
            <div>
              <label className="label">Método</label>
              <select className="select" value={arjun.method} onChange={e => setArjun(f=>({...f, method: e.target.value}))}>
                <option value="GET">GET</option>
                <option value="POST">POST</option>
              </select>
            </div>
            <p className="tool-copy text-xs">Encuentra parámetros ocultos para justificar pruebas de inyección, XSS, IDOR y controles de entrada.</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!arjun.url || running.arjun || !isAvail('arjun')}
              onClick={() => run('arjun', '/arjun', arjun, arjun.url)}>
              {running.arjun ? <><Spinner size={14}/> Buscando parámetros...</> : <><Search size={14}/> Ejecutar Arjun</>}
            </button>
          </div>
          <ResultBlock result={results.arjun} tool="arjun" />
        </ToolCard>

        {/* Dalfox */}
        <ToolCard id="dalfox" title="Dalfox — XSS Validation" icon={Zap} color="danger" group="exploitation" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('dalfox')} result={results.dalfox} target={dalfox.url}>
          <div className="space-y-3">
            <div>
              <label className="label">URL con parámetros</label>
              <input className="input font-mono" value={dalfox.url}
                onChange={e => setDalfox({ url: e.target.value })}
                placeholder="https://example.com/page?q=test" />
            </div>
            <p className="tool-copy text-xs">Valida XSS de forma controlada sobre URLs autorizadas y genera evidencia técnica exportable.</p>
            <button className="btn-danger w-full flex items-center justify-center gap-2"
              disabled={!dalfox.url || running.dalfox || !isAvail('dalfox')}
              onClick={() => run('dalfox', '/dalfox', dalfox, dalfox.url)}>
              {running.dalfox ? <><Spinner size={14}/> Validando XSS...</> : <><Zap size={14}/> Ejecutar Dalfox</>}
            </button>
          </div>
          <ResultBlock result={results.dalfox} tool="dalfox" />
        </ToolCard>

        {/* Enum4linux */}
        <ToolCard id="enum4linux" title="Enum4linux — Evidencia SMB" icon={Database} color="accent" group="access" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('enum4linux')} result={results.enum4linux} target={enum4linux.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Target SMB</label>
              <input className="input font-mono" value={enum4linux.target}
                onChange={e => setEnum4linux(f => ({ ...f, target: e.target.value }))}
                placeholder="198.51.100.10" />
            </div>
            <div>
              <label className="label">Perfil de enumeración SMB</label>
              <select className="select" value={enum4linux.profile}
                onChange={e => setEnum4linux(f => ({ ...f, profile: e.target.value }))}>
                <option value="quick">Quick — Identificación SMB</option>
                <option value="shares">Shares — Recursos compartidos</option>
                <option value="users">Users — Usuarios y grupos</option>
                <option value="full">Full — Enumeración completa</option>
              </select>
              <p className="text-[11px] text-slate-400 mt-2">
                Tiempo máximo: <strong className="text-slate-200">{({quick:60,shares:135,users:135,full:255})[enum4linux.profile]} segundos</strong>.
              </p>
            </div>
            <OptionGuide info={SMB_PROFILE_HELP[enum4linux.profile]} note="Enumera sólo el objetivo incluido en el alcance y RoE. Los resultados dependen de herramientas instaladas y permisos; no confirma vulnerabilidades."/>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!enum4linux.target || running.enum4linux || !isAvail('enum4linux')}
              onClick={() => run('enum4linux', '/enum4linux', enum4linux, enum4linux.target)}>
              {running.enum4linux ? <><Spinner size={14}/> Enumerando...</> : <><Database size={14}/> Enumerar SMB</>}
            </button>
          </div>
          <ResultBlock result={results.enum4linux} tool="enum4linux" />
        </ToolCard>

        {/* Semgrep */}
        <ToolCard id="semgrep" title="Semgrep — SAST para Evidencia" icon={PackageSearch} color="ok" group="impact" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('semgrep')} result={results.semgrep} target={semgrep.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Ruta a analizar</label>
              <input className="input font-mono" value={semgrep.target}
                onChange={e => setSemgrep(f=>({...f, target: e.target.value}))}
                placeholder="/app" />
            </div>
            <div>
              <label className="label">Config</label>
              <input className="input font-mono text-xs" value={semgrep.config}
                onChange={e => setSemgrep(f=>({...f, config: e.target.value}))}
                placeholder="p/security-audit" />
            </div>
            <p className="text-xs text-slate-500">SAST para justificar hallazgos de código, malas prácticas y patrones vulnerables.</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!semgrep.target || running.semgrep || !isAvail('semgrep')}
              onClick={() => run('semgrep', '/semgrep', semgrep, semgrep.target)}>
              {running.semgrep ? <><Spinner size={14}/> Analizando...</> : <><PackageSearch size={14}/> Semgrep</>}
            </button>
          </div>
          <ResultBlock result={results.semgrep} tool="semgrep" />
        </ToolCard>

        {/* Gitleaks */}
        <ToolCard id="gitleaks" title="Gitleaks — Secret Scanning" icon={Key} color="warn" group="impact" activeGroup={activeGroup} scopeFilter={toolScope}
          available={isAvail('gitleaks')} result={results.gitleaks} target={gitleaks.target}>
          <div className="space-y-3">
            <div>
              <label className="label">Ruta o repo</label>
              <input className="input font-mono" value={gitleaks.target}
                onChange={e => setGitleaks({ target: e.target.value })}
                placeholder="/app" />
            </div>
            <p className="text-xs text-slate-500">Detecta secretos y credenciales expuestas para anexar evidencia en informes.</p>
            <button className="btn-primary w-full flex items-center justify-center gap-2"
              disabled={!gitleaks.target || running.gitleaks || !isAvail('gitleaks')}
              onClick={() => run('gitleaks', '/gitleaks', gitleaks, gitleaks.target)}>
              {running.gitleaks ? <><Spinner size={14}/> Buscando secretos...</> : <><Key size={14}/> Gitleaks</>}
            </button>
          </div>
          <ResultBlock result={results.gitleaks} tool="gitleaks" />
        </ToolCard>

      </div>

      {toast && <Toast msg={toast.msg} type={toast.type} onClose={() => setToast(null)} />}
    </div>
  )
}

import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { projects as projectsApi, frameworks as frameworksApi, governance } from '../services/api'
import { PageHeader, Spinner, Empty, SeverityBadge } from '../components/ui'
import { Shield, ExternalLink, ChevronDown, ChevronUp, Search, FileText, BookOpen, Download, Copy, AlertCircle, ClipboardCheck, SlidersHorizontal, Network, Library, Target } from 'lucide-react'

const FRAMEWORK_COLORS = {
  mitre:    { color: 'danger',  label: 'MITRE ATT&CK' },
  nist_csf: { color: 'accent',  label: 'NIST CSF 2.0' },
  cis:      { color: 'ok',      label: 'CIS Controls v8' },
  iso27001: { color: 'purple',  label: 'ISO 27001:2022' },
  owasp:    { color: 'warn',    label: 'OWASP Top 10' },
  pci_dss:  { color: 'accent',  label: 'PCI DSS v4.0' },
}

function FrameworkCard({ id, data }) {
  const [open, setOpen] = useState(false)
  const meta = FRAMEWORK_COLORS[id] || { color: 'accent', label: id }

  // Obtener las entries del framework
  const entries = Object.entries(
    data.tactics || data.functions || data.controls ||
    data.categories || data.requirements || {}
  )

  return (
    <div className="card-glow">
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-3">
          <div className={`w-10 h-10 rounded-xl bg-${meta.color}-glow border border-${meta.color} flex items-center justify-center flex-shrink-0`}>
            <Shield size={18} className={`text-${meta.color}`} />
          </div>
          <div>
            <h3 className="text-sm font-bold text-slate-100">{data.name}</h3>
            <p className="text-xs text-slate-500 mt-0.5">{data.description}</p>
          </div>
        </div>
        <a href={data.url} target="_blank" rel="noopener noreferrer"
          className="text-slate-500 hover:text-accent transition-colors flex-shrink-0 ml-2">
          <ExternalLink size={14} />
        </a>
      </div>

      <button onClick={() => setOpen(o => !o)}
        className="w-full flex items-center justify-between text-xs text-slate-400 hover:text-slate-200 transition-colors py-2 border-t border-bg-700">
        <span>{entries.length} {id === 'mitre' ? 'tácticas' : id === 'nist_csf' ? 'funciones' : 'controles/categorías'}</span>
        {open ? <ChevronUp size={13}/> : <ChevronDown size={13}/>}
      </button>

      {open && (
        <div className="mt-2 space-y-1 max-h-72 overflow-y-auto pr-1">
          {entries.map(([code, name]) => (
            <div key={code} className="flex gap-3 bg-bg-900 rounded-lg px-3 py-2 hover:bg-bg-800 transition-colors">
              <span className={`font-mono text-xs text-${meta.color} flex-shrink-0 w-24`}>{code}</span>
              <span className="text-xs text-slate-300">{name}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function VulnMapper() {
  const [vulnType, setVulnType] = useState('sql_injection')
  const [title, setTitle]       = useState('')
  const [result, setResult]     = useState(null)
  const [loading, setLoading]   = useState(false)

  const VULN_TYPES = [
    'sql_injection', 'xss', 'open_port', 'weak_credentials',
    'ssl_weakness', 'missing_patch', 'information_disclosure', 'default'
  ]

  const runMapping = async () => {
    setLoading(true)
    try {
      const token = localStorage.getItem('sp_token')
      const res = await fetch('/api/frameworks/map', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ vuln_type: vulnType, title }),
      })
      setResult(await res.json())
    } catch(e) { console.error(e) }
    finally { setLoading(false) }
  }

  const FW_LABELS = {
    mitre: 'MITRE ATT&CK', nist_csf: 'NIST CSF', cis: 'CIS Controls',
    iso27001: 'ISO 27001', owasp: 'OWASP Top 10', pci_dss: 'PCI DSS',
  }

  return (
    <div className="card-glow space-y-4">
      <h3 className="section-title"><Search size={15} className="text-accent" /> Mapper de Vulnerabilidades</h3>
      <p className="text-xs text-slate-500">Ingresá el tipo de vulnerabilidad y obtenés el mapeo a todos los frameworks automáticamente.</p>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="label">Tipo de vulnerabilidad</label>
          <select className="select" value={vulnType} onChange={e => setVulnType(e.target.value)}>
            {VULN_TYPES.map(t => <option key={t} value={t}>{t.replace(/_/g,' ')}</option>)}
          </select>
        </div>
        <div>
          <label className="label">Título (opcional)</label>
          <input className="input" value={title} onChange={e => setTitle(e.target.value)} placeholder="SQL Injection en /login" />
        </div>
      </div>

      <button className="btn-primary flex items-center gap-2" onClick={runMapping} disabled={loading}>
        {loading ? <><Spinner size={14}/> Mapeando...</> : <><Shield size={14}/> Mapear a frameworks</>}
      </button>

      {result && (
        <div className="space-y-3 pt-2 border-t border-bg-700">
          <h4 className="text-sm font-semibold text-slate-200">Mapeo: <span className="text-accent">{result.vuln_type}</span></h4>
          {Object.entries(result.frameworks || {}).map(([fw, data]) => (
            <div key={fw} className="bg-bg-900 rounded-xl p-3 border border-bg-700">
              <div className="text-xs font-semibold text-slate-300 mb-2">{FW_LABELS[fw] || fw}</div>
              {data.techniques?.map((t, i) => (
                <div key={i} className="flex gap-2 text-xs mb-1">
                  <span className="font-mono text-accent">{t.id}</span>
                  <span className="text-slate-300">{t.name}</span>
                  <span className="text-slate-500">({t.tactic})</span>
                </div>
              ))}
              {data.categories?.map((c, i) => (
                <div key={i} className="flex gap-2 text-xs mb-1">
                  <span className="font-mono text-warn">{c.code || c.category}</span>
                  <span className="text-slate-300">{c.name || c.function}</span>
                </div>
              ))}
              {data.controls?.map((c, i) => (
                <div key={i} className="flex gap-2 text-xs mb-1">
                  <span className="font-mono text-ok">{c.control}</span>
                  <span className="text-slate-300">{c.name}</span>
                </div>
              ))}
              {data.requirements?.map((r, i) => (
                <div key={i} className="flex gap-2 text-xs mb-1">
                  <span className="font-mono text-purple">{r.requirement}</span>
                  <span className="text-slate-300">{r.name}</span>
                </div>
              ))}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}


function ControlGuide({ frameworkId }) {
  const [guide, setGuide] = useState(null)
  const [loading, setLoading] = useState(false)
  const [open, setOpen] = useState(null)

  useEffect(() => {
    setLoading(true)
    frameworksApi.guide(frameworkId).then(setGuide).finally(() => setLoading(false))
  }, [frameworkId])

  if (loading) return <div className="flex justify-center py-8"><Spinner /></div>
  if (!guide) return null

  return (
    <div className="card-glow space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h3 className="section-title"><BookOpen size={15} className="text-accent"/> Cómo aplicar {guide.name}</h3>
          <p className="text-xs text-slate-500 mt-1">{guide.description}</p>
        </div>
      </div>
      <div className="grid gap-2 md:grid-cols-5">
        {(guide.how_to_use || []).map((step, i) => (
          <div key={i} className="bg-bg-900 border border-bg-700 rounded-lg p-3 text-xs text-slate-300">
            <div className="font-mono text-accent mb-1">Paso {i + 1}</div>{step}
          </div>
        ))}
      </div>
      <div className="space-y-2 max-h-[560px] overflow-y-auto pr-1">
        {(guide.controls || []).map(ctrl => (
          <div key={ctrl.code} className="bg-bg-900 border border-bg-700 rounded-lg">
            <button className="w-full text-left p-3 flex items-start justify-between gap-3" onClick={() => setOpen(open === ctrl.code ? null : ctrl.code)}>
              <div>
                <div className="font-mono text-xs text-accent">{ctrl.code}</div>
                <div className="text-sm font-medium text-slate-100 mt-1">{ctrl.name}</div>
                <div className="text-xs text-slate-500 mt-1">{ctrl.objective}</div>
              </div>
              {open === ctrl.code ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}
            </button>
            {open === ctrl.code && (
              <div className="border-t border-bg-700 p-3 grid gap-3 md:grid-cols-2 text-xs">
                <div>
                  <div className="text-slate-500 uppercase mb-2">Implementación</div>
                  <div className="space-y-1">{ctrl.implementation_steps.map(s => <div key={s} className="text-slate-300">• {s}</div>)}</div>
                </div>
                <div>
                  <div className="text-slate-500 uppercase mb-2">Evidencia esperada</div>
                  <div className="space-y-1">{ctrl.evidence_expected.map(s => <div key={s} className="text-slate-300">• {s}</div>)}</div>
                </div>
                <div>
                  <div className="text-slate-500 uppercase mb-2">Roles</div>
                  <div className="flex flex-wrap gap-1">{ctrl.roles.map(r => <span key={r} className="badge-info">{r}</span>)}</div>
                </div>
                <div>
                  <div className="text-slate-500 uppercase mb-2">Métricas</div>
                  <div className="space-y-1">{ctrl.metrics.map(s => <div key={s} className="text-slate-300">• {s}</div>)}</div>
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}

function PolicyGenerator({ projects, frameworkId, setFrameworkId, frameworksData, initialSetup }) {
  const [form, setForm] = useState({
    project_id: '',
    framework: frameworkId,
    organization_name: '',
    policy_type: 'information_security',
    policy_mode: 'recommended',
    maturity: 'baseline',
    document_owner: 'Seguridad de la Información',
    approver: 'Dirección / Comité de Riesgo',
    review_frequency: 'Anual o ante cambios significativos',
    selected_controls: null,
    include_argentina_data_law: false,
    industry: '', country: 'Argentina', organization_size: '', locations: '',
    critical_processes: '', information_types: '', technology_environment: '', cloud_services: '',
    third_parties: '', regulatory_requirements: '', security_contact: '', risk_appetite: 'Bajo para pérdida de datos, accesos no autorizados e indisponibilidad de procesos críticos', exclusions: '', remote_work: true,
    include_public_version: true, website: '', privacy_contact: '', public_security_contact: '',
    brand_name: 'AuditFabric',
    classification: 'CONFIDENCIAL',
    logo_url: '',
  })
  const [policy, setPolicy] = useState(null)
  const [persistedPolicy,setPersistedPolicy]=useState(null)
  const [persistedPublic,setPersistedPublic]=useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [controlSearch, setControlSearch] = useState('')
  const [logoUploading, setLogoUploading] = useState(false)
  const [quickProfile,setQuickProfile]=useState('pyme')
  useEffect(() => setForm(f => ({ ...f, framework: frameworkId })), [frameworkId])
  useEffect(()=>{if(initialSetup)setForm(f=>({...f,...initialSetup,framework:initialSetup.framework||f.framework,policy_type:'information_security',policy_mode:'recommended',selected_controls:null}))},[initialSetup])
  useEffect(() => {
    const token = localStorage.getItem('sp_token')
    fetch('/api/settings/', { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : null)
      .then(s => {
        if (!s?.reports) return
        setForm(f => ({
          ...f,
          brand_name: s.reports.report_company?.value || f.brand_name,
          classification: s.reports.report_classification?.value || f.classification,
          logo_url: s.reports.report_logo_url?.value || f.logo_url,
        }))
      })
      .catch(() => {})
  }, [])

  const policyTypes = {
    information_security: 'Seguridad de la información',
    vulnerability_management: 'Gestión de vulnerabilidades',
    access_control: 'Control de acceso',
    incident_response: 'Respuesta a incidentes',
    secure_development: 'Desarrollo seguro',
    data_protection: 'Protección de datos',
  }
  const policyControlMap = {
    information_security: {
      cis: Array.from({length:18},(_,i)=>`CIS-${String(i+1).padStart(2,'0')}`),
      iso27001: [],
      nist_csf: ['GV', 'ID', 'PR', 'DE', 'RS', 'RC'],
      pci_dss: Array.from({length:12},(_,i)=>`REQ-${String(i+1).padStart(2,'0')}`),
      owasp: Array.from({length:10},(_,i)=>`A${String(i+1).padStart(2,'0')}`),
      mitre: ['TA0001','TA0002','TA0003','TA0004','TA0005','TA0006','TA0007','TA0008','TA0009','TA0010','TA0011','TA0040'],
    },
    vulnerability_management: {
      cis: ['CIS-07'], iso27001: ['A.8.8'], nist_csf: ['ID.RA', 'PR.IP'], pci_dss: ['REQ-06', 'REQ-11'], owasp: ['A05', 'A06'], mitre: ['TA0001', 'TA0007'],
    },
    access_control: {
      cis: ['CIS-05', 'CIS-06'], iso27001: ['A.5', 'A.8'], nist_csf: ['PR.AA'], pci_dss: ['REQ-07', 'REQ-08'], owasp: ['A01', 'A07'], mitre: ['TA0006'],
    },
    incident_response: {
      cis: ['CIS-17'], iso27001: ['A.5.24', 'A.5.25', 'A.5.26'], nist_csf: ['RS', 'RC'], pci_dss: ['REQ-12'], owasp: ['A09'], mitre: ['TA0040'],
    },
    secure_development: {
      cis: ['CIS-16'], iso27001: ['A.8.25', 'A.8.28'], nist_csf: ['PR.PS'], pci_dss: ['REQ-06'], owasp: ['A03', 'A04', 'A08'], mitre: ['TA0001'],
    },
    data_protection: {
      cis: ['CIS-03'], iso27001: ['A.5', 'A.8'], nist_csf: ['PR.DS'], pci_dss: ['REQ-03', 'REQ-04'], owasp: ['A02'], mitre: ['TA0010'],
    },
  }
  const frameworkEntries = frameworksData?.[frameworkId]?.tactics || frameworksData?.[frameworkId]?.functions || frameworksData?.[frameworkId]?.controls || frameworksData?.[frameworkId]?.categories || frameworksData?.[frameworkId]?.requirements || {}
  const allFrameworkControls = Object.entries(frameworkEntries).map(([code, name]) => ({ code, name }))
  const allControlCodes = allFrameworkControls.map(c => c.code)
  const recommendedControls = form.policy_type==='information_security'&&frameworkId==='iso27001' ? allControlCodes : (policyControlMap[form.policy_type]?.[frameworkId] || [])
  const activeSelectedControls = form.policy_mode === 'recommended' ? recommendedControls.filter(c => allControlCodes.includes(c)) : (form.selected_controls || [])
  const filteredControls = allFrameworkControls.filter(ctrl => {
    const q = controlSearch.trim().toLowerCase()
    if (!q) return true
    return `${ctrl.code} ${ctrl.name}`.toLowerCase().includes(q)
  })
  const maturityHelp = {
    baseline: 'Base: define reglas mínimas, responsables, evidencia y revisión.',
    intermediate: 'Intermedio: suma métricas, SLAs más exigentes y seguimiento por riesgo.',
    advanced: 'Avanzado: orientado a control continuo, automatización y auditoría frecuente.',
  }
  const optionHelp = [
    ['Proyecto', 'Si elegís un proyecto, el documento se alinea con hallazgos, severidades y controles afectados.'],
    ['Tipo de política', 'Define qué proceso corporativo querés documentar: vulnerabilidades, accesos, incidentes, desarrollo o datos.'],
    ['Madurez', 'Ajusta profundidad, SLAs y nivel de exigencia del documento.'],
    ['Framework', 'Lo elegís dentro del generador. Determina los controles que se citan como referencia.'],
    ['Controles', 'Podés incluir todos los propuestos o seleccionar solo los que aplican al alcance.'],
    ['Ley argentina', 'Opcional: agrega referencia a Ley 25.326 cuando aplique protección de datos personales en Argentina.'],
  ]
  const securityPolicySetup = [
    'Definir alcance: procesos, sedes, activos, sistemas, datos y terceros incluidos.',
    'Elegir framework rector: ISO 27001 para SGSI, NIST CSF para gobierno de riesgo, CIS para controles técnicos priorizados.',
    'Asignar responsables: dueño de la política, aprobador, seguridad, owners técnicos, auditoría y proveedores.',
    'Definir controles mínimos: accesos, datos, vulnerabilidades, configuración, logs, incidentes y continuidad.',
    'Establecer evidencia: registros, tickets, reportes, revisiones, excepciones y aprobaciones.',
    'Aprobar, comunicar, medir cumplimiento y revisar la política al menos anualmente.',
  ]
  const quickProfiles={
    pyme:{label:'Empresa general / PyME',framework:'cis',maturity:'baseline',industry:'Comercio, servicios o industria',information_types:'Datos de clientes, personal, proveedores e información comercial'},
    regulated:{label:'Empresa regulada',framework:'iso27001',maturity:'intermediate',industry:'Actividad regulada',regulatory_requirements:'Normativa sectorial, protección de datos, contratos y requisitos de auditoría'},
    digital:{label:'Servicios digitales / cloud',framework:'nist_csf',maturity:'intermediate',industry:'Servicios digitales y tecnología',technology_environment:'Aplicaciones web, APIs, endpoints, infraestructura cloud y servicios SaaS'},
    payments:{label:'Pagos / tarjetas',framework:'pci_dss',maturity:'advanced',industry:'Pagos, comercio electrónico o servicios financieros',information_types:'Datos personales, transaccionales y datos de cuenta',regulatory_requirements:'PCI DSS, protección de datos y requisitos financieros aplicables'},
    software:{label:'Desarrollo de software',framework:'owasp',maturity:'intermediate',industry:'Desarrollo de software y servicios tecnológicos',technology_environment:'Repositorios, CI/CD, aplicaciones, APIs, dependencias y servicios cloud'},
  }
  const applyQuickSetup=()=>{const {label,...p}=quickProfiles[quickProfile];setFrameworkId(p.framework);setControlSearch('');setForm(f=>({...f,...p,framework:p.framework,policy_type:'information_security',policy_mode:'recommended',selected_controls:null,include_public_version:true}))}

  const downloadText = (content, filename, type = 'text/markdown') => {
    const blob = new Blob([content], { type: `${type};charset=utf-8` })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  const imageToDataUrl = async (url) => {
    if (!url) return null
    try {
      const res = await fetch(url)
      if (!res.ok) return null
      const blob = await res.blob()
      return await new Promise(resolve => {
        const reader = new FileReader()
        reader.onload = () => resolve(reader.result)
        reader.onerror = () => resolve(null)
        reader.readAsDataURL(blob)
      })
    } catch {
      return null
    }
  }

  const uploadLogo = async (file) => {
    if (!file) return
    setLogoUploading(true)
    setError('')
    try {
      const fd = new FormData()
      fd.append('file', file)
      const token = localStorage.getItem('sp_token')
      const res = await fetch('/api/settings/upload-logo', {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        body: fd,
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(data.detail || 'No se pudo subir el logo')
      setForm(f => ({ ...f, logo_url: data.url }))
    } catch (e) {
      setError(e.message || 'No se pudo subir el logo')
    } finally {
      setLogoUploading(false)
    }
  }

  const markdownToDocumentHtml = (markdown) => {
    const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    const lines = markdown.split('\n')
    const out = []
    let inTable = false
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      if (/^\|.*\|$/.test(line) && !/^\|\s*-/.test(line)) {
        if (!inTable) { out.push('<table>'); inTable = true }
        const cells = line.split('|').slice(1, -1).map(c => `<td>${escape(c.trim()).replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')}</td>`).join('')
        out.push(`<tr>${cells}</tr>`)
        continue
      }
      if (inTable && !/^\|\s*-/.test(line)) { out.push('</table>'); inTable = false }
      if (!line.trim()) continue
      if (line.startsWith('# ')) out.push(`<h1>${escape(line.slice(2))}</h1>`)
      else if (line.startsWith('## ')) out.push(`<h2>${escape(line.slice(3))}</h2>`)
      else if (line.startsWith('- ')) out.push(`<p class="bullet">• ${escape(line.slice(2))}</p>`)
      else out.push(`<p>${escape(line).replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')}</p>`)
    }
    if (inTable) out.push('</table>')
    return out.join('\n')
  }

  const markdownToHtml = (markdown) => {
    const body = markdownToDocumentHtml(markdown)
    const logo = form.logo_url ? `<img src="${form.logo_url}" class="logo" alt="Logo"/>` : ''
    return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>${policy?.title || 'Política de seguridad'}</title>
  <style>
    @page{size:A4;margin:18mm 16mm}
    *{box-sizing:border-box}
    body{font-family:Arial,Helvetica,sans-serif;line-height:1.5;color:#172033;margin:0;max-width:980px;overflow-wrap:anywhere}
    .cover{border-bottom:4px solid #2446a8;margin-bottom:24px;padding-bottom:14px}
    .logo{max-height:52px;max-width:190px;margin-bottom:14px}
    .brand{font-size:13px;text-transform:uppercase;color:#64748b;font-weight:bold}
    .classification{float:right;color:#b42318;font-size:12px;font-weight:bold}
    h1{font-size:28px;border-bottom:3px solid #2446a8;padding-bottom:12px}
    h2{font-size:20px;margin-top:28px;color:#2446a8}
    table{border-collapse:collapse;width:100%;margin:12px 0}
    th,td{border:1px solid #c8d0df;padding:8px;text-align:left;vertical-align:top}
    tr:first-child td{background:#eef3ff;font-weight:bold}
    p{margin:6px 0}
    .bullet{margin-left:18px}
  </style>
</head>
<body><div class="cover">${logo}<div><span class="brand">${form.brand_name || 'AuditFabric'}</span><span class="classification">${form.classification || 'CONFIDENCIAL'}</span></div></div>${body}</body>
</html>`
  }

  const downloadWord = () => {
    if (!policy) return
    const html = markdownToHtml(policy.markdown)
    downloadText(html, (policy.filename || 'politica-seguridad.md').replace(/\.md$/, '.doc'), 'application/msword')
  }

  const downloadPdf = async () => {
    if (!policy) return
    const { jsPDF } = await import('jspdf')
    const { default: autoTable } = await import('jspdf-autotable')
    const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' })
    const pageW = doc.internal.pageSize.getWidth()
    const pageH = doc.internal.pageSize.getHeight()
    const margin = 18
    const contentW = pageW - margin * 2
    const dark = [23, 32, 52]
    const accent = [31, 90, 166]
    const muted = [100, 116, 139]
    const border = [210, 218, 230]
    const soft = [241, 245, 249]
    const brandName = form.brand_name || 'AuditFabric'
    const classification = form.classification || 'CONFIDENCIAL'
    const logoData = await imageToDataUrl(form.logo_url)
    let y = 24

    const strip = (text = '') => String(text).replace(/\*\*/g, '').replace(/<[^>]*>/g, '').trim()
    const addFooter = () => {
      const pages = doc.internal.getNumberOfPages()
      for (let i = 1; i <= pages; i++) {
        doc.setPage(i)
        doc.setDrawColor(...border)
        doc.line(margin, pageH - 15, pageW - margin, pageH - 15)
        doc.setFont('helvetica', 'normal')
        doc.setFontSize(7.5)
        doc.setTextColor(...muted)
        doc.text(`${brandName} · Documento de política · ${classification}`, margin, pageH - 9)
        doc.text(`Página ${i} de ${pages}`, pageW - margin, pageH - 9, { align: 'right' })
      }
    }
    const newPage = () => {
      doc.addPage()
      y = 22
    }
    const ensure = (needed = 20) => {
      if (y + needed > pageH - 22) newPage()
    }
    const addText = (text, opts = {}) => {
      const size = opts.size || 9.5
      const gap = opts.gap || 4.6
      const color = opts.color || dark
      const bold = opts.bold || false
      const indent = opts.indent || 0
      const width = contentW - indent
      doc.setFont('helvetica', bold ? 'bold' : 'normal')
      doc.setFontSize(size)
      doc.setTextColor(...color)
      const lines = doc.splitTextToSize(strip(text), width)
      lines.forEach(line => {
        ensure(gap + 2)
        doc.text(line, margin + indent, y)
        y += gap
      })
      y += opts.after ?? 1.5
    }
    const addSection = (title) => {
      ensure(18)
      y += 2
      doc.setFillColor(...accent)
      doc.rect(margin, y - 5, 2.2, 8, 'F')
      addText(title, { size: 13, bold: true, color: dark, indent: 5, gap: 5.5, after: 2 })
      doc.setDrawColor(...border)
      doc.line(margin, y, pageW - margin, y)
      y += 5
    }
    const parseTables = (lines, start) => {
      const rows = []
      let i = start
      while (i < lines.length && /^\|.*\|$/.test(lines[i].trim())) {
        const line = lines[i].trim()
        if (!/^\|\s*-/.test(line)) rows.push(line.split('|').slice(1, -1).map(c => strip(c)))
        i += 1
      }
      return { rows, next: i }
    }

    // Cover
    doc.setFillColor(...dark)
    doc.rect(0, 0, pageW, pageH, 'F')
    doc.setFillColor(...accent)
    doc.rect(0, 0, 9, pageH, 'F')
    if (logoData) {
      try {
        doc.setFillColor(255, 255, 255)
        doc.roundedRect(margin, 20, 48, 18, 2, 2, 'F')
        const logoFormat = String(logoData).includes('image/jpeg') ? 'JPEG' : 'PNG'
        doc.addImage(logoData, logoFormat, margin + 4, 23, 40, 12, undefined, 'FAST')
      } catch {}
    }
    doc.setTextColor(255, 255, 255)
    doc.setFont('helvetica', 'bold')
    doc.setFontSize(11)
    doc.text(brandName.toUpperCase(), margin, logoData ? 50 : 28)
    doc.setFontSize(24)
    doc.text(strip(policy.title || 'Política de Seguridad'), margin, 68, { maxWidth: contentW })
    doc.setFont('helvetica', 'normal')
    doc.setFontSize(11)
    doc.setTextColor(210, 220, 235)
    doc.text(`${policy.framework_name || form.framework} · ${policy.policy_type_label || ''} · Madurez ${policy.maturity_label || form.maturity}`, margin, 88, { maxWidth: contentW })
    doc.setFillColor(255, 255, 255)
    doc.roundedRect(margin, 112, contentW, 54, 2, 2, 'F')
    doc.setTextColor(...dark)
    doc.setFont('helvetica', 'bold')
    doc.setFontSize(10)
    doc.text('Resumen del documento', margin + 7, 124)
    const metaRows = [
      ['Organización', form.organization_name || 'No especificada'],
      ['Framework', policy.framework_name || form.framework],
      ['Dueño', policy.document_owner || form.document_owner],
      ['Aprobador', policy.approver || form.approver],
      ['Fecha de vigencia', policy.effective_date || new Date().toISOString().slice(0, 10)],
    ]
    autoTable(doc, {
      startY: 130,
      body: metaRows,
      theme: 'plain',
      margin: { left: margin + 6, right: margin + 6 },
      styles: { fontSize: 8.5, cellPadding: 1.8, textColor: dark },
      columnStyles: { 0: { fontStyle: 'bold', textColor: accent, cellWidth: 38 }, 1: { cellWidth: contentW - 50 } },
    })
    doc.setFont('helvetica', 'normal')
    doc.setFontSize(8)
    doc.setTextColor(210, 220, 235)
    doc.text(`${classification} · Documento generado para revisión y aprobación interna`, margin, pageH - 24)

    newPage()
    doc.setTextColor(...dark)
    doc.setFont('helvetica', 'bold')
    doc.setFontSize(16)
    doc.text('Contenido de la política', margin, y)
    y += 10

    const lines = policy.markdown.split('\n')
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim()
      if (!line || /^\|\s*-/.test(line) || line.startsWith('# ')) continue
      if (line.startsWith('## ')) {
        addSection(line.slice(3))
        continue
      }
      if (/^\|.*\|$/.test(line)) {
        const { rows, next } = parseTables(lines, i)
        if (rows.length) {
          ensure(28)
          autoTable(doc, {
            startY: y,
            head: [rows[0]],
            body: rows.slice(1),
            theme: 'grid',
            margin: { left: margin, right: margin, top: 20, bottom: 22 },
            styles: { fontSize: 7.4, cellPadding: 2.1, overflow: 'linebreak', valign: 'top', textColor: dark, lineColor: border, lineWidth: 0.1 },
            headStyles: { fillColor: accent, textColor: [255, 255, 255], fontStyle: 'bold' },
            alternateRowStyles: { fillColor: soft },
          })
          y = doc.lastAutoTable.finalY + 6
        }
        i = next - 1
        continue
      }
      if (line.startsWith('- ')) addText(`• ${line.slice(2)}`, { size: 9, indent: 4, color: dark })
      else if (/^\d+\./.test(line)) addText(line, { size: 9.2, indent: 2, color: dark })
      else addText(line, { size: 9.5, color: dark })
    }
    addFooter()
    doc.save((policy.filename || 'politica-seguridad.md').replace(/\.md$/, '.pdf'))
  }

  const generate = async () => {
    if (!activeSelectedControls.length) {
      setError('Seleccioná al menos un control para generar el documento.')
      return
    }
    setLoading(true)
    setError('')
    try {
      setPolicy(await frameworksApi.policy({ ...form, selected_controls: form.policy_mode === 'selective' ? activeSelectedControls : null })); setPersistedPolicy(null);setPersistedPublic(null)
    } catch (e) {
      setError(e.message || 'No se pudo generar la política')
    } finally {
      setLoading(false)
    }
  }

  const saveControlledPolicy=async()=>{if(!form.project_id){setError('Seleccioná un proyecto para guardar la política controlada.');return}setLoading(true);try{const saved=await governance.savePolicy(form.project_id,{framework:policy.framework,policy_type:policy.policy_type,policy_mode:policy.policy_mode,title:policy.title,content:policy.markdown,owner:form.document_owner,approver:form.approver,review_date:null});setPersistedPolicy(saved);if(policy.public_markdown){const pub=await governance.savePolicy(form.project_id,{framework:policy.framework,policy_type:'public_security_statement',policy_mode:'public_sanitized',title:policy.public_title,content:policy.public_markdown,owner:form.document_owner,approver:form.approver,review_date:null});setPersistedPublic(pub)}}catch(e){setError(e.message)}finally{setLoading(false)}}
  const approveControlledPolicy=async()=>{const saved=await governance.updatePolicy(persistedPolicy.id,{status:'approved'});setPersistedPolicy(saved)}
  const approvePublicPolicy=async()=>{const saved=await governance.updatePolicy(persistedPublic.id,{status:'approved'});setPersistedPublic(saved)}
  const downloadControlled=async(type,document=persistedPolicy)=>{const token=localStorage.getItem('sp_token');const r=await fetch(`/api/governance/policies/${document.id}/${type}`,{headers:{Authorization:`Bearer ${token}`}});const b=await r.blob();const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=`politica_${document.id}.${type}`;a.click();URL.revokeObjectURL(a.href)}

  return (
    <div className="card-glow space-y-4">
      <div>
        <h3 className="section-title"><FileText size={15} className="text-accent"/> Generador de políticas</h3>
        <p className="text-xs text-slate-500 mt-1">
          Crea un documento formal listo para revisión interna: portada, objetivo, alcance, controles, RACI, SLAs,
          evidencia, excepciones, métricas y alineación con hallazgos del proyecto.
        </p>
      </div>

      <div className="bg-bg-950 border border-accent/40 rounded-xl p-4"><div className="flex items-start gap-3"><div className="w-8 h-8 rounded-lg bg-accent-glow border border-accent flex items-center justify-center"><Target size={15} className="text-accent"/></div><div><div className="text-sm font-semibold text-slate-100">Setup rápido basado en riesgo</div><div className="text-xs text-slate-500 mt-1">Elegí el perfil más cercano. AuditFabric recomienda framework, madurez, controles y los dos entregables: política interna y versión pública.</div></div></div><div className="grid gap-3 md:grid-cols-[1fr_auto] mt-4"><select className="select" value={quickProfile} onChange={e=>setQuickProfile(e.target.value)}>{Object.entries(quickProfiles).map(([id,p])=><option key={id} value={id}>{p.label}</option>)}</select><button type="button" className="btn-primary" onClick={applyQuickSetup}>Aplicar setup recomendado</button></div><div className="mt-3 grid gap-2 md:grid-cols-4 text-[11px]"><div className="bg-bg-900 rounded-lg p-2"><span className="text-slate-500">1.</span> Perfil y alcance</div><div className="bg-bg-900 rounded-lg p-2"><span className="text-slate-500">2.</span> Framework y controles</div><div className="bg-bg-900 rounded-lg p-2"><span className="text-slate-500">3.</span> Riesgo y responsabilidades</div><div className="bg-bg-900 rounded-lg p-2"><span className="text-slate-500">4.</span> Política interna + pública</div></div></div>

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        {optionHelp.map(([title, text]) => (
          <div key={title} className="bg-bg-900 border border-bg-700 rounded-lg p-3">
            <div className="text-xs font-semibold text-slate-200">{title}</div>
            <div className="text-xs text-slate-500 mt-1">{text}</div>
          </div>
        ))}
      </div>

      {form.policy_type === 'information_security' && (
        <div className="bg-bg-950 border border-accent/30 rounded-lg p-4">
          <div className="text-sm font-semibold text-slate-100 mb-2">Setup breve para armar la política</div>
          <div className="grid gap-2 md:grid-cols-2">
            {securityPolicySetup.map((step, i) => (
              <div key={step} className="flex gap-2 text-xs text-slate-300">
                <span className="font-mono text-accent flex-shrink-0">{i + 1}.</span>
                <span>{step}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
        <div>
          <label className="label">Framework</label>
          <select className="select" value={frameworkId} onChange={e=>{ setFrameworkId(e.target.value); setControlSearch(''); setForm(f=>({...f, framework:e.target.value, selected_controls:null})) }}>
            {Object.entries(FRAMEWORK_COLORS).map(([id, meta]) => <option key={id} value={id}>{meta.label}</option>)}
          </select>
        </div>
        <div>
          <label className="label">Proyecto</label>
          <select className="select" value={form.project_id} onChange={e=>setForm(f=>({...f,project_id:e.target.value}))}>
            <option value="">Documento general, sin proyecto</option>
            {projects.map(p=><option key={p.id} value={p.id}>{p.name}{p.client ? ` (${p.client})` : ''}</option>)}
          </select>
        </div>
        <div>
          <label className="label">Organización</label>
          <input className="input" value={form.organization_name} onChange={e=>setForm(f=>({...f,organization_name:e.target.value}))} placeholder="Nombre de la empresa" />
        </div>
        <div>
          <label className="label">Tipo de política</label>
          <select className="select" value={form.policy_type} onChange={e=>setForm(f=>({...f,policy_type:e.target.value, selected_controls:null}))}>
            {Object.entries(policyTypes).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
        <div>
          <label className="label">Madurez</label>
          <select className="select" value={form.maturity} onChange={e=>setForm(f=>({...f,maturity:e.target.value}))}>
            <option value="baseline">Base</option>
            <option value="intermediate">Intermedia</option>
            <option value="advanced">Avanzada</option>
          </select>
        </div>
        <div>
          <label className="label">Dueño del documento</label>
          <input className="input" value={form.document_owner} onChange={e=>setForm(f=>({...f,document_owner:e.target.value}))} />
        </div>
        <div>
          <label className="label">Aprobador</label>
          <input className="input" value={form.approver} onChange={e=>setForm(f=>({...f,approver:e.target.value}))} />
        </div>
        <div className="md:col-span-2">
          <label className="label">Frecuencia de revisión</label>
          <input className="input" value={form.review_frequency} onChange={e=>setForm(f=>({...f,review_frequency:e.target.value}))} />
        </div>
      </div>

      {form.policy_type==='information_security'&&<div className="bg-bg-900 border border-accent/30 rounded-lg p-4 space-y-3"><div><div className="text-sm font-semibold text-slate-100">Perfil de la organización</div><div className="text-xs text-slate-500 mt-1">Estos datos permiten redactar una política corporativa completa y adaptada. Si un campo queda vacío, el documento indicará qué debe completar la empresa.</div></div><div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4"><label className="label">Industria / actividad<input className="input mt-1" value={form.industry} onChange={e=>setForm(f=>({...f,industry:e.target.value}))} placeholder="Finanzas, salud, industria…"/></label><label className="label">País / jurisdicción<input className="input mt-1" value={form.country} onChange={e=>setForm(f=>({...f,country:e.target.value}))}/></label><label className="label">Tamaño<input className="input mt-1" value={form.organization_size} onChange={e=>setForm(f=>({...f,organization_size:e.target.value}))} placeholder="Empleados, facturación o categoría"/></label><label className="label">Sedes y ubicaciones<input className="input mt-1" value={form.locations} onChange={e=>setForm(f=>({...f,locations:e.target.value}))} placeholder="Casa central, sucursales, datacenter"/></label><label className="label md:col-span-2">Procesos críticos<textarea className="input mt-1" value={form.critical_processes} onChange={e=>setForm(f=>({...f,critical_processes:e.target.value}))} placeholder="Operación, producción, atención, pagos…"/></label><label className="label md:col-span-2">Información tratada<textarea className="input mt-1" value={form.information_types} onChange={e=>setForm(f=>({...f,information_types:e.target.value}))} placeholder="Datos personales, financieros, salud, propiedad intelectual…"/></label><label className="label md:col-span-2">Entorno tecnológico<textarea className="input mt-1" value={form.technology_environment} onChange={e=>setForm(f=>({...f,technology_environment:e.target.value}))} placeholder="Windows/Linux, redes, ERP, aplicaciones, OT…"/></label><label className="label md:col-span-2">Servicios cloud<textarea className="input mt-1" value={form.cloud_services} onChange={e=>setForm(f=>({...f,cloud_services:e.target.value}))} placeholder="Microsoft 365, AWS, Azure, SaaS…"/></label><label className="label md:col-span-2">Proveedores y terceros<textarea className="input mt-1" value={form.third_parties} onChange={e=>setForm(f=>({...f,third_parties:e.target.value}))}/></label><label className="label md:col-span-2">Normas, contratos y regulaciones<textarea className="input mt-1" value={form.regulatory_requirements} onChange={e=>setForm(f=>({...f,regulatory_requirements:e.target.value}))} placeholder="Ley de datos, BCRA, PCI DSS, contratos…"/></label><label className="label">Contacto de seguridad<input className="input mt-1" value={form.security_contact} onChange={e=>setForm(f=>({...f,security_contact:e.target.value}))} placeholder="security@empresa.local"/></label><label className="label">Apetito de riesgo<input className="input mt-1" value={form.risk_appetite} onChange={e=>setForm(f=>({...f,risk_appetite:e.target.value}))}/></label><label className="label md:col-span-2">Exclusiones justificadas<textarea className="input mt-1" value={form.exclusions} onChange={e=>setForm(f=>({...f,exclusions:e.target.value}))}/></label><label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={form.remote_work} onChange={e=>setForm(f=>({...f,remote_work:e.target.checked}))}/> La empresa permite trabajo remoto</label></div></div>}

      {form.policy_type==='information_security'&&<div className="bg-bg-900 border border-bg-700 rounded-lg p-4 space-y-3"><div><div className="text-sm font-semibold text-slate-100">Versión pública sanitizada</div><div className="text-xs text-slate-500 mt-1">Genera una declaración separada para el sitio web, sin arquitectura, vulnerabilidades ni procedimientos internos.</div></div><label className="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" checked={form.include_public_version} onChange={e=>setForm(f=>({...f,include_public_version:e.target.checked}))}/> Generar política interna y declaración pública</label>{form.include_public_version&&<div className="grid gap-3 md:grid-cols-3"><label className="label">Sitio web<input className="input mt-1" value={form.website} onChange={e=>setForm(f=>({...f,website:e.target.value}))} placeholder="https://empresa.com"/></label><label className="label">Contacto de privacidad<input className="input mt-1" value={form.privacy_contact} onChange={e=>setForm(f=>({...f,privacy_contact:e.target.value}))} placeholder="privacidad@empresa.com"/></label><label className="label">Reporte público de seguridad<input className="input mt-1" value={form.public_security_contact} onChange={e=>setForm(f=>({...f,public_security_contact:e.target.value}))} placeholder="security@empresa.com"/></label></div>}</div>}

      <div className="bg-bg-900 border border-bg-700 rounded-lg p-4 space-y-3">
        <div>
          <div className="text-sm font-semibold text-slate-100">Marca del documento</div>
          <div className="text-xs text-slate-500 mt-1">Estos valores se usan en la portada, Word, HTML imprimible, PDF y pie de página. Se precargan desde Configuración → Informes si existen.</div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="label">Nombre / marca</label>
            <input className="input" value={form.brand_name} onChange={e=>setForm(f=>({...f,brand_name:e.target.value}))} placeholder="Nombre de empresa" />
          </div>
          <div>
            <label className="label">Clasificación</label>
            <select className="select" value={form.classification} onChange={e=>setForm(f=>({...f,classification:e.target.value}))}>
              {['CONFIDENCIAL','RESTRINGIDO','USO INTERNO','PÚBLICO','SECRETO'].map(x => <option key={x} value={x}>{x}</option>)}
            </select>
          </div>
          <div>
            <label className="label">URL del logo</label>
            <input className="input" value={form.logo_url} onChange={e=>setForm(f=>({...f,logo_url:e.target.value}))} placeholder="https://..." />
          </div>
        </div>
        <div className="grid gap-3 md:grid-cols-[1fr_220px] items-end">
          <div>
            <label className="label">Subir logo</label>
            <input
              className="input file:mr-3 file:rounded-md file:border-0 file:bg-bg-700 file:px-3 file:py-1 file:text-xs file:text-slate-200"
              type="file"
              accept="image/png,image/jpeg,image/webp,image/svg+xml"
              onChange={e => uploadLogo(e.target.files?.[0])}
              disabled={logoUploading}
            />
            <div className="text-xs text-slate-500 mt-1">PNG, JPG, WEBP o SVG. Máximo 2 MB.</div>
          </div>
          <div className="bg-bg-950 border border-bg-700 rounded-lg p-3 min-h-[72px] flex items-center justify-center">
            {form.logo_url ? <img src={form.logo_url} alt="Logo" className="max-h-12 max-w-full object-contain" /> : <span className="text-xs text-slate-500">Sin logo</span>}
          </div>
        </div>
        {logoUploading && <div className="text-xs text-accent">Subiendo logo...</div>}
      </div>

      <div className="bg-bg-900 border border-bg-700 rounded-lg p-4 space-y-3">
        <div>
          <div className="text-sm font-semibold text-slate-100 mb-2">Modalidad de la política</div>
          <div className="grid gap-2 md:grid-cols-2">
            <button type="button" onClick={()=>setForm(f=>({...f,policy_mode:'recommended',selected_controls:null}))} className={`text-left rounded-lg border p-3 ${form.policy_mode==='recommended'?'border-accent bg-accent/10':'border-bg-700'}`}><div className="text-xs font-semibold text-slate-100">Política recomendada</div><div className="text-xs text-slate-500 mt-1">AuditFabric aplica el conjunto de controles recomendado para el tipo de política y el framework elegido.</div></button>
            <button type="button" onClick={()=>setForm(f=>({...f,policy_mode:'selective',selected_controls:recommendedControls.filter(c=>allControlCodes.includes(c))}))} className={`text-left rounded-lg border p-3 ${form.policy_mode==='selective'?'border-accent bg-accent/10':'border-bg-700'}`}><div className="text-xs font-semibold text-slate-100">Política selectiva</div><div className="text-xs text-slate-500 mt-1">Permite marcar exactamente qué controles del framework se incorporan al documento.</div></button>
          </div>
        </div>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="text-sm font-semibold text-slate-100">Controles del framework</div>
            <div className="text-xs text-slate-500 mt-1">
              {form.policy_mode==='recommended'?'AuditFabric seleccionó los controles recomendados para este documento. Elegí “Selectiva” para personalizarlos.':`Se muestran todos los controles de ${FRAMEWORK_COLORS[frameworkId]?.label || frameworkId}. La política se redacta solo con los seleccionados.`}
            </div>
          </div>
          {form.policy_mode==='selective'&&<div className="flex gap-2">
            <button type="button" className="btn-ghost text-xs" onClick={() => setForm(f=>({...f, selected_controls:allControlCodes}))}>Todos</button>
            <button type="button" className="btn-ghost text-xs" onClick={() => setForm(f=>({...f, selected_controls:recommendedControls.filter(c => allControlCodes.includes(c))}))}>Recomendados</button>
            <button type="button" className="btn-ghost text-xs" onClick={() => setForm(f=>({...f, selected_controls:[]}))}>Limpiar</button>
          </div>}
        </div>
        <div className="grid gap-3 md:grid-cols-[1fr_180px]">
          <input className="input" value={controlSearch} onChange={e=>setControlSearch(e.target.value)} placeholder="Buscar control por código o descripción" />
          <div className="bg-bg-950 border border-bg-700 rounded-lg px-3 py-2 text-xs text-slate-400">
            {activeSelectedControls.length} de {allControlCodes.length} seleccionados
          </div>
        </div>
        <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3 max-h-72 overflow-y-auto pr-1">
          {filteredControls.map(ctrl => {
            const checked = activeSelectedControls.includes(ctrl.code)
            const recommended = recommendedControls.includes(ctrl.code)
            return (
              <label key={ctrl.code} className={`rounded-lg border p-3 text-xs cursor-pointer ${checked ? 'border-accent bg-accent/10 text-slate-100' : 'border-bg-700 text-slate-500'}`}>
                <input
                  type="checkbox"
                  className="mr-2"
                  checked={checked}
                  disabled={form.policy_mode==='recommended'}
                  onChange={e => setForm(f => {
                    const base = f.selected_controls === null ? allControlCodes : f.selected_controls
                    return { ...f, selected_controls: e.target.checked ? [...new Set([...base, ctrl.code])] : base.filter(c => c !== ctrl.code) }
                  })}
                />
                <span className="font-mono text-accent">{ctrl.code}</span>
                {recommended && <span className="ml-2 badge-info">sugerido</span>}
                <div className="mt-1 text-slate-400 leading-snug">{ctrl.name}</div>
              </label>
            )
          })}
          {!filteredControls.length && <span className="text-xs text-slate-500">No hay controles para ese filtro.</span>}
        </div>
        <label className="flex items-start gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={form.include_argentina_data_law}
            onChange={e=>setForm(f=>({...f, include_argentina_data_law:e.target.checked}))}
          />
          <span>Agregar referencia a Ley 25.326 de Protección de los Datos Personales de Argentina cuando la política alcance datos personales.</span>
        </label>
      </div>

      <div className="bg-bg-950 border border-bg-700 rounded-lg p-3 text-xs text-slate-400">
        {maturityHelp[form.maturity]} El framework elegido para esta política es <span className="text-slate-200">{FRAMEWORK_COLORS[frameworkId]?.label || frameworkId}</span>.
      </div>

      {error && (
        <div className="bg-danger/10 border border-danger/40 rounded-lg p-3 text-sm text-danger flex items-center gap-2">
          <AlertCircle size={16}/> {error}
        </div>
      )}

      <button type="button" className="btn-primary flex items-center gap-2" onClick={generate} disabled={loading}>
        {loading ? <><Spinner size={14}/> Generando...</> : <><FileText size={14}/> Generar documento</>}
      </button>

      {policy && (
        <div className="grid gap-4 lg:grid-cols-[1fr_320px]">
          <div className="bg-bg-950 rounded-lg border border-bg-700 p-4 max-h-[620px] overflow-auto">
            <pre className="text-xs text-slate-300 whitespace-pre-wrap">{policy.markdown}</pre>
          </div>
          <div className="space-y-3">
            <div className="bg-bg-900 border border-bg-700 rounded-lg p-3">
              <div className="text-xs text-slate-500">Documento</div>
              <div className="text-sm text-slate-100 font-semibold mt-1">{policy.title}</div>
              <div className="text-xs text-slate-500 mt-1">{policy.framework_name} · {policy.policy_type_label} · Madurez {policy.maturity_label}</div>
            </div>
            <div className="bg-bg-900 border border-bg-700 rounded-lg p-3">
              <div className="text-xs text-slate-500">Alineación con análisis</div>
              <div className="grid grid-cols-3 gap-2 mt-2 text-center">
                <div><div className="text-lg font-mono text-accent">{policy.analysis_alignment?.findings_total || 0}</div><div className="text-[10px] text-slate-500">Hallazgos</div></div>
                <div><div className="text-lg font-mono text-danger">{policy.analysis_alignment?.severity_summary?.critical || 0}</div><div className="text-[10px] text-slate-500">Críticos</div></div>
                <div><div className="text-lg font-mono text-warn">{policy.analysis_alignment?.severity_summary?.high || 0}</div><div className="text-[10px] text-slate-500">Altos</div></div>
              </div>
            </div>
            <div className="bg-bg-900 border border-bg-700 rounded-lg p-3">
              <div className="text-xs text-slate-500">Controles citados</div>
              <div className="flex flex-wrap gap-1 mt-2">{(policy.controls || []).map(c=><span key={c} className="badge-info">{c}</span>)}</div>
            </div>
            <div className="bg-bg-900 border border-bg-700 rounded-lg p-3">
              <div className="text-xs text-slate-500 mb-2">Siguientes pasos</div>
              {(policy.next_steps || []).map(s=><div key={s} className="text-xs text-slate-300 mb-1">• {s}</div>)}
            </div>
            <div className="bg-bg-900 border border-accent/40 rounded-lg p-3 space-y-2"><div className="text-xs font-semibold text-slate-100">Documento controlado</div><div className="text-[11px] text-slate-500">Guardalo en el proyecto para conservar versiones, hash, estado y aprobación.</div><button type="button" className="btn-primary w-full" onClick={saveControlledPolicy} disabled={!form.project_id||loading}>{persistedPolicy?`Versión ${persistedPolicy.version} guardada`:'Guardar en el proyecto'}</button>{persistedPolicy&&<><div className="flex justify-between text-xs"><span>Estado</span><span className="text-accent">{persistedPolicy.status}</span></div>{persistedPolicy.status!=='approved'&&<button type="button" className="btn-ok w-full" onClick={approveControlledPolicy}>Aprobar política</button>}<div className="grid grid-cols-2 gap-2"><button className="btn-ghost text-xs" onClick={()=>downloadControlled('pdf')}>PDF servidor</button><button className="btn-ghost text-xs" onClick={()=>downloadControlled('docx')}>Word servidor</button></div></>}</div>
            {policy.public_markdown&&<div className="bg-bg-900 border border-ok/40 rounded-lg p-3 space-y-2"><div className="text-xs font-semibold text-slate-100">Versión pública sanitizada</div><div className="text-[11px] text-slate-500">Lista para revisión; no contiene detalles técnicos sensibles. Debe aprobarse antes de publicarla.</div><button className="btn-ghost w-full text-xs" onClick={()=>downloadText(policy.public_markdown,'declaracion-publica-seguridad.md')}>Descargar borrador público</button>{persistedPublic&&<>{persistedPublic.status!=='approved'&&<button className="btn-ok w-full text-xs" onClick={approvePublicPolicy}>Aprobar versión pública</button>}<div className="grid grid-cols-2 gap-2"><button className="btn-ghost text-xs" onClick={()=>downloadControlled('pdf',persistedPublic)}>PDF público</button><button className="btn-ghost text-xs" onClick={()=>downloadControlled('docx',persistedPublic)}>Word público</button></div></>}</div>}
            <button type="button" className="btn-primary w-full flex items-center justify-center gap-2" onClick={() => downloadText(policy.markdown, policy.filename || 'politica-seguridad.md')}>
              <Download size={14}/> Descargar Markdown
            </button>
            <button type="button" className="btn-ghost w-full flex items-center justify-center gap-2" onClick={() => downloadText(markdownToHtml(policy.markdown), (policy.filename || 'politica-seguridad.md').replace(/\.md$/, '.html'), 'text/html')}>
              <Download size={14}/> Descargar HTML imprimible
            </button>
            <button type="button" className="btn-ghost w-full flex items-center justify-center gap-2" onClick={downloadWord}>
              <Download size={14}/> Descargar Word
            </button>
            <button type="button" className="btn-ghost w-full flex items-center justify-center gap-2" onClick={downloadPdf}>
              <Download size={14}/> Descargar PDF
            </button>
            <button type="button" className="btn-ghost w-full flex items-center justify-center gap-2" onClick={() => navigator.clipboard.writeText(policy.markdown)}>
              <Copy size={14}/> Copiar documento
            </button>
          </div>
        </div>
      )}
    </div>
  )
}

function QuickRiskSetup({projects,onUsePolicy}) {
  const [projectId,setProjectId]=useState(''),[result,setResult]=useState(null),[loading,setLoading]=useState(false),[error,setError]=useState('')
  const [form,setForm]=useState({organization_name:'',industry:'',organization_size:'small',business_model:'general',critical_assets:['Información','Aplicaciones'],main_threats:['phishing','ransomware'],existing_controls:[],confidentiality_impact:3,integrity_impact:3,availability_impact:3,likelihood:3,internet_exposure:true,remote_work:true,cloud_use:true,critical_third_parties:false,personal_data:true,payment_data:false,health_data:false,regulated:false,regulatory_requirements:''})
  const controls=[['inventory','Inventario'],['iam','MFA y accesos'],['data','Protección de datos'],['vulnerability','Vulnerabilidades'],['logging','Logs y monitoreo'],['incident','Respuesta a incidentes'],['backup','Backups probados'],['supplier','Proveedores'],['training','Capacitación'],['sdlc','Desarrollo seguro']]
  const toggle=(key,value)=>setForm(f=>({...f,[key]:f[key].includes(value)?f[key].filter(x=>x!==value):[...f[key],value]}))
  const assess=async()=>{if(!projectId||!form.organization_name){setError('Seleccioná proyecto e indicá el nombre de la organización.');return}setLoading(true);setError('');try{setResult(await governance.quickRisk(projectId,form))}catch(e){setError(e.message)}finally{setLoading(false)}}
  const apply=async()=>{setLoading(true);try{const applied=await governance.applyQuickRisk(result.assessment_id,{create_treatment_plan:true,initialize_soa:true});onUsePolicy({...applied.policy_setup,project_id:projectId});}catch(e){setError(e.message)}finally{setLoading(false)}}
  return <div className="space-y-4"><div className="card-glow"><div className="flex items-start gap-3"><div className="w-9 h-9 rounded-xl bg-accent-glow border border-accent flex items-center justify-center"><Target size={17} className="text-accent"/></div><div><h3 className="section-title">Diagnóstico rápido de riesgo</h3><p className="text-xs text-slate-500 mt-1">Cuatro bloques breves: contexto, activos, exposición y controles. El resultado recomienda el camino completo.</p></div></div></div>
  <div className="grid gap-4 lg:grid-cols-2"><div className="card-glow space-y-4"><div className="text-xs font-mono text-accent">1 · CONTEXTO</div><div className="grid gap-3 md:grid-cols-2"><label className="label">Proyecto<select className="select mt-1" value={projectId} onChange={e=>setProjectId(e.target.value)}><option value="">Seleccionar…</option>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select></label><label className="label">Organización<input className="input mt-1" value={form.organization_name} onChange={e=>setForm(f=>({...f,organization_name:e.target.value}))}/></label><label className="label">Actividad<input className="input mt-1" value={form.industry} onChange={e=>setForm(f=>({...f,industry:e.target.value}))}/></label><label className="label">Perfil<select className="select mt-1" value={form.business_model} onChange={e=>setForm(f=>({...f,business_model:e.target.value}))}><option value="general">Empresa general</option><option value="digital">Servicios digitales/cloud</option><option value="software">Desarrollo de software</option><option value="payments">Pagos</option></select></label></div><div className="text-xs font-mono text-accent">2 · ACTIVOS Y DATOS</div><div className="grid grid-cols-2 gap-2">{['Información','Aplicaciones','Infraestructura','Personas','Procesos','Proveedores'].map(x=><label key={x} className={`rounded-lg border p-2 text-xs ${form.critical_assets.includes(x)?'border-accent bg-accent-glow':'border-bg-700'}`}><input type="checkbox" checked={form.critical_assets.includes(x)} onChange={()=>toggle('critical_assets',x)} className="mr-2"/>{x}</label>)}</div><div className="flex flex-wrap gap-3 text-xs">{[['personal_data','Datos personales'],['payment_data','Datos de pago'],['health_data','Datos de salud'],['regulated','Actividad regulada']].map(([k,l])=><label key={k}><input type="checkbox" checked={form[k]} onChange={e=>setForm(f=>({...f,[k]:e.target.checked}))} className="mr-1"/>{l}</label>)}</div></div>
  <div className="card-glow space-y-4"><div className="text-xs font-mono text-accent">3 · IMPACTO Y EXPOSICIÓN</div><div className="grid grid-cols-2 gap-3">{[['confidentiality_impact','Confidencialidad'],['integrity_impact','Integridad'],['availability_impact','Disponibilidad'],['likelihood','Probabilidad']].map(([k,l])=><label key={k} className="label">{l}: <b className="text-accent">{form[k]}</b><input type="range" min="1" max="5" value={form[k]} onChange={e=>setForm(f=>({...f,[k]:Number(e.target.value)}))} className="w-full mt-2"/></label>)}</div><div className="grid grid-cols-2 gap-2 text-xs">{[['internet_exposure','Exposición Internet'],['remote_work','Trabajo remoto'],['cloud_use','Uso de cloud'],['critical_third_parties','Terceros críticos']].map(([k,l])=><label key={k} className="rounded-lg border border-bg-700 p-2"><input type="checkbox" checked={form[k]} onChange={e=>setForm(f=>({...f,[k]:e.target.checked}))} className="mr-2"/>{l}</label>)}</div><div className="text-xs font-mono text-accent">4 · CONTROLES EXISTENTES</div><div className="grid grid-cols-2 gap-2">{controls.map(([k,l])=><label key={k} className={`rounded-lg border p-2 text-xs ${form.existing_controls.includes(k)?'border-ok bg-ok-glow':'border-bg-700'}`}><input type="checkbox" checked={form.existing_controls.includes(k)} onChange={()=>toggle('existing_controls',k)} className="mr-2"/>{l}</label>)}</div><button className="btn-primary w-full" disabled={loading} onClick={assess}>{loading?'Evaluando…':'Evaluar y recomendar'}</button>{error&&<div className="text-xs text-danger">{error}</div>}</div></div>
  {result&&<div className="card-glow"><div className="flex flex-wrap justify-between gap-4"><div><div className="text-xs uppercase tracking-[.16em] text-accent">Resultado recomendado</div><h3 className="text-xl font-semibold mt-1">{result.summary}</h3><div className="text-xs text-slate-500 mt-2">Motivos: {result.reasons.join(' · ')}</div></div><div className="text-right"><div className={`text-4xl font-mono font-bold ${result.level==='critical'?'text-danger':result.level==='high'?'text-warn':'text-accent'}`}>{result.score}/25</div><div className="text-xs text-slate-500">riesgo inherente</div></div></div><div className="grid gap-3 md:grid-cols-3 mt-4"><div className="bg-bg-950 rounded-xl p-3"><div className="text-xs text-slate-500">Framework principal</div><div className="text-sm text-accent mt-1">{FRAMEWORK_COLORS[result.primary_framework]?.label||result.primary_framework}</div></div><div className="bg-bg-950 rounded-xl p-3"><div className="text-xs text-slate-500">Madurez</div><div className="text-sm mt-1">{result.maturity}</div></div><div className="bg-bg-950 rounded-xl p-3"><div className="text-xs text-slate-500">Brechas</div><div className="text-sm text-warn mt-1">{result.control_gaps.length} controles prioritarios</div></div></div><div className="mt-4 space-y-2">{result.control_gaps.map(g=><div key={g.id} className="flex gap-2 text-xs"><span className={g.priority==='P1'?'badge-critical':'badge-high'}>{g.priority}</span><span>{g.title}</span></div>)}</div><button className="btn-primary mt-4" disabled={loading} onClick={apply}>Crear plan + SoA y continuar a política</button></div>}</div>
}

function SoAConsole({projects, initialFramework='iso27001'}) {
  const [projectId,setProjectId]=useState(''),[framework,setFramework]=useState(initialFramework),[data,setData]=useState(null),[loading,setLoading]=useState(false)
  useEffect(()=>{setFramework(initialFramework);setData(null)},[initialFramework])
  const load=async(id=projectId)=>{if(!id)return;setLoading(true);try{setData(await governance.soa(id,framework))}finally{setLoading(false)}}
  const bootstrap=async()=>{if(!projectId)return;setLoading(true);try{await governance.bootstrapSoa(projectId,{framework,mode:'recommended'});await load()}finally{setLoading(false)}}
  const update=async(c,patch)=>{await governance.updateSoa(c.id,patch);await load()}
  const download=async(type)=>{const token=localStorage.getItem('sp_token');const r=await fetch(`/api/governance/projects/${projectId}/soa/${type}?framework=${framework}`,{headers:{Authorization:`Bearer ${token}`}});const b=await r.blob();const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=`soa_${framework}_${projectId}.${type}`;a.click();URL.revokeObjectURL(a.href)}
  return <div className="space-y-4"><div className="card-glow"><div className="flex flex-wrap justify-between gap-4"><div><h3 className="section-title"><ClipboardCheck size={15} className="text-accent"/> Declaración de Aplicabilidad</h3><p className="text-xs text-slate-500 mt-1">Decisión formal de aplicabilidad, justificación, implementación, responsable y evidencia por control.</p></div><div className="flex flex-wrap gap-2"><button className="btn-ghost text-xs" disabled={!projectId} onClick={()=>download('pdf')}><Download size={13}/> PDF</button><button className="btn-ghost text-xs" disabled={!projectId} onClick={()=>download('docx')}><Download size={13}/> Word</button></div></div><div className="grid gap-3 md:grid-cols-[1fr_1fr_auto_auto] mt-4"><select className="select" value={projectId} onChange={e=>{setProjectId(e.target.value);setData(null)}}><option value="">Seleccionar proyecto…</option>{projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select><select className="select" value={framework} onChange={e=>{setFramework(e.target.value);setData(null)}}>{Object.entries(FRAMEWORK_COLORS).map(([id,meta])=><option key={id} value={id}>{meta.label}</option>)}</select><button className="btn-primary" disabled={!projectId||loading} onClick={bootstrap}>Inicializar recomendada</button><button className="btn-ghost" disabled={!projectId||loading} onClick={()=>load()}>Actualizar</button></div></div>{data&&<><div className="grid grid-cols-4 gap-3"><div className="card"><b className="text-accent text-xl">{data.summary.total}</b><div className="text-xs text-slate-500">controles</div></div><div className="card"><b className="text-slate-100 text-xl">{data.summary.applicable}</b><div className="text-xs text-slate-500">aplicables</div></div><div className="card"><b className="text-ok text-xl">{data.summary.implemented}</b><div className="text-xs text-slate-500">implementados</div></div><div className="card"><b className="text-warn text-xl">{data.summary.coverage}%</b><div className="text-xs text-slate-500">cobertura</div></div></div><div className="card-glow overflow-x-auto p-0"><table className="w-full min-w-[1000px]"><thead><tr><th className="th">Control</th><th className="th">Aplicable</th><th className="th">Estado</th><th className="th">Responsable</th><th className="th">Justificación / evidencia</th></tr></thead><tbody>{data.controls.map(c=><tr key={c.id} className="border-t border-bg-700 align-top"><td className="td"><div className="font-mono text-accent">{c.control_code}</div><div className="text-xs mt-1">{c.control_name}</div></td><td className="td"><select className="select text-xs" value={String(c.applicable)} onChange={e=>{const applicable=e.target.value==='true';const justification=!applicable?prompt('Justificación obligatoria de no aplicabilidad:',c.justification||'') : c.justification;if(!applicable&&!justification)return;update(c,{applicable,justification})}}><option value="true">Sí</option><option value="false">No</option></select></td><td className="td"><select className="select text-xs" value={c.implementation_status} onChange={e=>update(c,{implementation_status:e.target.value})}>{['not_assessed','planned','partial','implemented','not_applicable'].map(x=><option key={x}>{x}</option>)}</select></td><td className="td"><button className="btn-ghost text-xs w-full" onClick={()=>{const owner=prompt('Responsable del control:',c.owner||'');if(owner!==null)update(c,{owner})}}>{c.owner||'Asignar'}</button></td><td className="td"><div className="text-xs text-slate-400">{c.justification||'Sin justificación'}</div><button className="text-xs text-accent mt-2" onClick={()=>{const evidence=prompt('Evidencia o referencia verificable:',c.evidence||'');if(evidence!==null)update(c,{evidence})}}>Evidencia: {c.evidence?'registrada':'agregar'}</button></td></tr>)}</tbody></table></div></>}</div>
}

export default function Frameworks() {
  const [searchParams] = useSearchParams()
  const [data, setData]     = useState(null)
  const [projects, setProjects] = useState([])
  const [projectId, setProjectId] = useState(()=>searchParams.get('project_id')||localStorage.getItem('sp_active_project')||'')
  const [frameworkId, setFrameworkId] = useState('cis')
  const [compliance, setCompliance] = useState(null)
  const [complianceLoading, setComplianceLoading] = useState(false)
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState('quick-risk')
  const [policySetup, setPolicySetup] = useState(null)

  useEffect(() => {
    const token = localStorage.getItem('sp_token')
    Promise.all([
      fetch('/api/frameworks/info/all', { headers: { Authorization: `Bearer ${token}` } }).then(r => r.json()),
      projectsApi.list().catch(() => []),
    ])
      .then(([d, ps]) => { setData(d); setProjects(ps); setLoading(false) })
      .catch(() => setLoading(false))
  }, [])

  useEffect(()=>{if(projectId)localStorage.setItem('sp_active_project',projectId)},[projectId])

  const loadCompliance = async () => {
    if (!projectId) return
    setComplianceLoading(true)
    try {
      const res = await frameworksApi.projectCompliance(projectId, frameworkId)
      setCompliance(res.frameworks?.[frameworkId])
    } finally {
      setComplianceLoading(false)
    }
  }

  if (loading) return <div className="flex items-center justify-center h-full"><Spinner size={32} /></div>

  const auditSections = [
    {id:'quick-risk',step:'01',label:'Diagnóstico y ruta',description:'Riesgo, framework y entregables recomendados.',icon:Target},
    {id:'guide',step:'02',label:'Aplicación de controles',description:'Objetivo, implementación, responsables y evidencia.',icon:Target},
    {id:'compliance',step:'03',label:'Evaluación de cumplimiento',description:'Brechas y cobertura por proyecto.',icon:ClipboardCheck},
    {id:'policies',step:'04',label:'Políticas y controles',description:'Documento recomendado o selección personalizada.',icon:FileText},
    {id:'soa',step:'05',label:'Declaración de Aplicabilidad',description:'Aplicabilidad, brechas, responsables y evidencia.',icon:ClipboardCheck},
    {id:'mapper',step:'06',label:'Mapeo de hallazgos',description:'Trazabilidad de vulnerabilidades contra controles.',icon:Network},
    {id:'reference',step:'07',label:'Referencia normativa',description:'Catálogo y fuente oficial del framework.',icon:Library},
  ]

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      <PageHeader
        title="Gobierno, Riesgo y Cumplimiento"
        subtitle="Consola de auditoría para seleccionar el marco rector, evaluar controles y emitir entregables verificables."
      />

      <div className="card-glow grid gap-4 lg:grid-cols-[1fr_320px] items-center">
        <div><div className="flex items-center gap-2 text-xs uppercase tracking-[.16em] text-accent"><SlidersHorizontal size={14}/> Contexto de auditoría</div><h2 className="text-lg font-semibold text-slate-100 mt-2">Seleccioná primero el framework rector</h2><p className="text-xs text-slate-500 mt-1">La guía, los controles recomendados, la evaluación y las políticas usarán esta selección como fuente de referencia.</p></div>
        <div><label className="label">Framework rector</label><select className="select" value={frameworkId} onChange={e=>{setFrameworkId(e.target.value);setCompliance(null)}}>{Object.entries(FRAMEWORK_COLORS).map(([id,meta])=><option key={id} value={id}>{meta.label}</option>)}</select></div>
      </div>

      <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-7">
        {auditSections.map(({id,step,label,description,icon:Icon})=><button key={id} onClick={()=>setActiveTab(id)} className={`text-left rounded-xl border p-4 transition-all ${activeTab===id?'border-accent bg-accent-glow shadow-lg':'border-bg-700 bg-bg-900 hover:border-bg-600'}`}><div className="flex items-center justify-between"><span className="font-mono text-[10px] text-slate-500">PASO {step}</span><Icon size={15} className={activeTab===id?'text-accent':'text-slate-500'}/></div><div className="text-xs font-semibold text-slate-100 mt-3">{label}</div><div className="text-[11px] leading-relaxed text-slate-500 mt-1">{description}</div></button>)}
      </div>

      {activeTab === 'quick-risk' && <QuickRiskSetup projects={projects} onUsePolicy={setup=>{setPolicySetup(setup);setFrameworkId(setup.framework);setActiveTab('policies')}} />}
      {activeTab === 'guide' && <ControlGuide frameworkId={frameworkId} />}
      {activeTab === 'policies' && <PolicyGenerator projects={projects} frameworkId={frameworkId} setFrameworkId={setFrameworkId} frameworksData={data} initialSetup={policySetup} />}
      {activeTab === 'soa' && <SoAConsole projects={projects} initialFramework={frameworkId}/>} 
      {activeTab === 'mapper' && <VulnMapper />}

      {activeTab === 'compliance' && <div className="card-glow space-y-4">
        <h3 className="section-title"><Shield size={15} className="text-accent" /> Compliance por proyecto</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="label">Proyecto</label>
            <select className="select" value={projectId} onChange={e => setProjectId(e.target.value)}>
              <option value="">— Seleccioná proyecto —</option>
              {projects.map(p => <option key={p.id} value={p.id}>{p.name}{p.client ? ` (${p.client})` : ''}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Framework</label>
            <select className="select" value={frameworkId} onChange={e => setFrameworkId(e.target.value)}>
              {Object.entries(FRAMEWORK_COLORS).map(([id, meta]) => <option key={id} value={id}>{meta.label}</option>)}
            </select>
          </div>
          <div className="flex items-end">
            <button className="btn-primary w-full" disabled={!projectId || complianceLoading} onClick={loadCompliance}>
              {complianceLoading ? <Spinner size={14} /> : 'Evaluar cumplimiento'}
            </button>
          </div>
        </div>

        {compliance && (
          <div className="space-y-4 pt-2 border-t border-bg-700">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <div className="bg-bg-900 rounded-xl p-3 text-center">
                <div className="text-2xl font-mono text-danger font-bold">{compliance.summary?.non_compliant || 0}</div>
                <div className="text-xs text-slate-500">No cumple</div>
              </div>
              <div className="bg-bg-900 rounded-xl p-3 text-center">
                <div className="text-2xl font-mono text-warn font-bold">{compliance.summary?.partially_compliant || 0}</div>
                <div className="text-xs text-slate-500">Parcial</div>
              </div>
              <div className="bg-bg-900 rounded-xl p-3 text-center">
                <div className="text-2xl font-mono text-ok font-bold">{compliance.summary?.without_findings || 0}</div>
                <div className="text-xs text-slate-500">Sin hallazgos</div>
              </div>
              <div className="bg-bg-900 rounded-xl p-3 text-center">
                <div className="text-2xl font-mono text-accent font-bold">{compliance.summary?.controls_total || 0}</div>
                <div className="text-xs text-slate-500">Controles</div>
              </div>
            </div>

            <div className="grid gap-3 lg:grid-cols-2">
              {[...(compliance.non_compliant || []), ...(compliance.partially_compliant || [])].slice(0, 20).map(ctrl => (
                <div key={ctrl.code} className="bg-bg-900 border border-bg-700 rounded-xl p-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="font-mono text-xs text-accent">{ctrl.code}</div>
                      <div className="text-sm text-slate-200 font-medium mt-1">{ctrl.name}</div>
                    </div>
                    <span className={ctrl.status === 'no_cumple' ? 'badge-critical' : 'badge-high'}>{ctrl.status}</span>
                  </div>
                  <div className="mt-3 space-y-2">
                    {(ctrl.findings || []).slice(0, 4).map((f, i) => (
                      <div key={i} className="flex items-center gap-2 text-xs text-slate-400">
                        <SeverityBadge severity={f.severity || 'info'} />
                        <span className="truncate">{f.title}</span>
                        {f.cve_id && <span className="font-mono text-accent">{f.cve_id}</span>}
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            <div className="bg-bg-950 rounded-xl p-4">
              <div className="text-xs uppercase tracking-wide text-slate-500 mb-3">Todos los controles del framework</div>
              <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3 max-h-80 overflow-y-auto">
                {(compliance.all_controls || []).map(ctrl => (
                  <div key={ctrl.code} className="bg-bg-900 rounded-lg px-3 py-2 text-xs">
                    <span className="font-mono text-accent mr-2">{ctrl.code}</span>
                    <span className="text-slate-300">{ctrl.name}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>}

      {/* Framework cards */}
      {activeTab === 'reference' && <div>
        <h2 className="text-sm font-semibold text-slate-400 uppercase tracking-wider mb-4">Referencia de Frameworks</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {data && Object.entries(data).map(([id, fw]) => (
            <FrameworkCard key={id} id={id} data={fw} />
          ))}
        </div>
      </div>}
    </div>
  )
}

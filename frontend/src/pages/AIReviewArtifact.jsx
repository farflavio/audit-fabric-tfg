import { useMemo, useState } from 'react'
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from 'recharts'
import { X, Sparkles, ShieldCheck, AlertTriangle, FileText, RotateCcw, ClipboardCopy, CheckCircle2, Info, CalendarClock, Layers3 } from 'lucide-react'
import './AIReviewArtifact.css'

const COLORS = { correctas: '#2dd4bf', incidencias: '#fb7185', pendientes: '#fbbf24' }
const GOOD = new Set(['ok', 'completed', 'success'])
const BAD = new Set(['error', 'failed', 'timeout'])

function safeText(value) {
  return typeof value === 'string' ? value : String(value ?? '')
}

function reportSections(raw) {
  // Compatibilidad con revisiones antiguas en Markdown: no mostrar marcadores
  // literales de formato ni exponer HTML sin sanitizar.
  return safeText(raw).split(/\n\s*\n/).map(part => {
    const cleaned = part.trim()
      .replace(/\*\*([^*]+)\*\*/g, '$1')
      .replace(/^\s*#{1,6}\s+/gm, '')
      .replace(/^\s*[-*]\s+/gm, '• ')
    return cleaned
  }).filter(Boolean)
}

function ListLines({ entries, empty }) {
  if (!Array.isArray(entries) || !entries.length) return <p className="aiart-muted">{empty}</p>
  return <div className="aiart-stack">{entries.map((entry, index) => (
    <div className="aiart-line" key={index}>
      <span className="aiart-line-number">{String(index + 1).padStart(2, '0')}</span>
      <p>{safeText(entry)}</p>
    </div>
  ))}</div>
}

function Recommendation({ finding, index }) {
  const [expanded, setExpanded] = useState(index === 0)
  const priority = safeText(finding.priority || 'Por validar')
  return <article className="aiart-recommendation">
    <button type="button" className="aiart-recommendation-toggle" onClick={() => setExpanded(v => !v)} aria-expanded={expanded}>
      <span className="aiart-rec-number">{String(index + 1).padStart(2, '0')}</span>
      <span className="aiart-rec-title">{safeText(finding.title || 'Recomendación de seguridad')}</span>
      <span className="aiart-priority">{priority}</span>
      <span className="aiart-chevron">{expanded ? '−' : '+'}</span>
    </button>
    {expanded && <div className="aiart-rec-details">
      <div><strong>Evidencia disponible</strong><p>{safeText(finding.evidence || 'No especificada; requiere validación humana.')}</p></div>
      <div><strong>Acción sugerida</strong><p>{safeText(finding.recommendation || 'Revisión técnica pendiente.')}</p></div>
      <div><strong>Criterio de retest</strong><p>{safeText(finding.verification || 'Confirmar el control con una comprobación autorizada.')}</p></div>
      <div className="aiart-note">{safeText(finding.certainty || 'Sugerencia para revisión, no hallazgo verificado.')}</div>
    </div>}
  </article>
}

export default function AIReviewArtifact({ run, job, onClose, onRegenerate, regenerating, onCopy }) {
  const [tab, setTab] = useState('executive')
  const review = run?.result_data?.ai_review || {}
  const document = review.document && typeof review.document === 'object' ? review.document : null
  const items = Array.isArray(run?.tools_executed) ? run.tools_executed : []
  const stats = useMemo(() => {
    const correctas = items.filter(item => GOOD.has(item.status)).length
    const incidencias = items.filter(item => BAD.has(item.status)).length
    const pendientes = Math.max(0, items.length - correctas - incidencias)
    return { correctas, incidencias, pendientes, total: items.length }
  }, [items])
  const chart = [
    { name: 'Correctas', value: stats.correctas, color: COLORS.correctas },
    { name: 'Fallidas o timeout', value: stats.incidencias, color: COLORS.incidencias },
    { name: 'Sin completar', value: stats.pendientes, color: COLORS.pendientes },
  ].filter(item => item.value > 0)
  const findings = Array.isArray(document?.recommendations) ? document.recommendations : []
  const phases = Array.isArray(document?.action_plan) ? document.action_plan : []
  const limitations = Array.isArray(document?.limitations) ? document.limitations : []
  const snapshot = Array.isArray(document?.observations) ? document.observations : []
  const tabs = [
    ['executive', 'Visión ejecutiva'],
    ['evidence', 'Evidencias'],
    ['mitigation', 'Plan de mitigación'],
    ['retest', 'Retest y límites'],
  ]

  return <div className="aiart-overlay" role="dialog" aria-modal="true" aria-label="Informe interactivo de evaluación de seguridad">
    <div className="aiart-toolbar">
      <div className="aiart-brand"><ShieldCheck size={17}/> AUDITFABRIC <span>/ AI SECURITY REVIEW</span></div>
      <div className="aiart-toolbar-actions">
        <button type="button" onClick={onCopy}><ClipboardCopy size={15}/> Copiar análisis</button>
        <button type="button" disabled={regenerating} onClick={onRegenerate}><RotateCcw size={15}/>{regenerating ? 'Analizando…' : 'Actualizar IA'}</button>
        <button type="button" onClick={() => window.print()}><FileText size={15}/> Imprimir / PDF</button>
        <button type="button" className="aiart-close" onClick={onClose} aria-label="Cerrar informe"><X size={18}/></button>
      </div>
    </div>
    <main className="aiart-content">
      <header className="aiart-hero">
        <div className="aiart-hero-orb" aria-hidden="true"/>
        <div className="aiart-kicker"><Sparkles size={14}/> EVALUACIÓN DE SEGURIDAD ASISTIDA POR INTELIGENCIA ARTIFICIAL</div>
        <h1>Informe interactivo de seguridad y mitigación</h1>
        <p>{safeText(job?.target_value || run?.target_value)} · {run?.triggered_by === 'retest' ? 'Revalidación (Retest)' : 'Evaluación técnica'}</p>
        <div className="aiart-meta">
          <span><CalendarClock size={13}/> {review.generated_at ? new Date(review.generated_at).toLocaleString('es-AR') : 'Fecha no disponible'}</span>
          <span><Layers3 size={13}/> Proveedor: {safeText(review.provider || 'No indicado')}</span>
          <span className="aiart-draft">BORRADOR · REVISIÓN HUMANA</span>
        </div>
      </header>
      <div className="aiart-kpis">
        {[
          ['Herramientas procesadas', stats.total, 'Alcance de esta ejecución'],
          ['Finalizadas', stats.correctas, 'Ejecución técnica correcta'],
          ['Incidencias técnicas', stats.incidencias, 'Errores o tiempo agotado'],
          ['Otras situaciones', stats.pendientes, 'Omitidas o bloqueadas'],
        ].map(([label, number, subtitle], index) =>
          <div className="aiart-kpi" key={label} style={{ animationDelay: `${index * 90}ms` }}>
            <small>{label}</small><strong>{number}</strong><span>{subtitle}</span>
          </div>
        )}
      </div>
      <div className="aiart-tabs" role="tablist" aria-label="Secciones del informe">
        {tabs.map(([id, label]) => <button type="button" role="tab" aria-selected={tab === id} className={tab === id ? 'selected' : ''} onClick={() => setTab(id)} key={id}>{label}</button>)}
      </div>
      {tab === 'executive' && <section className="aiart-section">
        <div className="aiart-split">
          <article className="aiart-panel">
            <div className="aiart-section-kicker">01 / DIAGNÓSTICO</div>
            <h2>Lectura ejecutiva</h2>
            <p className="aiart-intro">{safeText(document?.executive_summary || 'El análisis anterior se conserva en su formato original; podés regenerarlo para obtener recomendaciones estructuradas.')}</p>
            {document ? <ListLines entries={snapshot} empty="El modelo no identificó observaciones sustentadas en los datos disponibles." /> :
              <div className="aiart-legacy">{reportSections(review.analysis).map((paragraph, i) => <p key={i}>{paragraph}</p>)}</div>}
          </article>
          <article className="aiart-panel aiart-chart-panel">
            <div className="aiart-section-kicker">02 / COBERTURA</div>
            <h2>Resultado de herramientas</h2>
            <div className="aiart-chart">
              {chart.length ? <ResponsiveContainer width="100%" height={205}>
                <PieChart><Pie data={chart} cx="50%" cy="50%" innerRadius={67} outerRadius={91} dataKey="value" paddingAngle={4} isAnimationActive={true} animationDuration={900}>
                  {chart.map((segment, index) => <Cell fill={segment.color} key={index}/>)}
                </Pie><Tooltip contentStyle={{background: '#101d30', color: '#e2e8f0', border: '1px solid #263b51'}}/></PieChart>
              </ResponsiveContainer> : <p className="aiart-muted">Sin datos de herramientas.</p>}
              <div className="aiart-chart-center"><strong>{stats.total}</strong><small>herramientas</small></div>
            </div>
            <div className="aiart-legend">{chart.map(item => <div key={item.name}><i style={{background:item.color}}/>{item.name}<strong>{item.value}</strong></div>)}</div>
            <p className="aiart-note">Este gráfico representa estados de ejecución, no cantidad ni criticidad de vulnerabilidades.</p>
          </article>
        </div>
      </section>}
      {tab === 'evidence' && <section className="aiart-section">
        <div className="aiart-section-kicker">03 / TRAZABILIDAD</div><h2>Resultados observados</h2>
        <div className="aiart-stack">
          {items.map((item, index) => <article className="aiart-evidence" key={index} style={{animationDelay: `${index * 65}ms`}}>
            <div className="aiart-evidence-head"><span>{String(index + 1).padStart(2, '0')} / {safeText(item.tool)}</span><span>{safeText(item.status)}</span></div>
            <p>{safeText(item.summary || 'Sin resumen verificable.').slice(0,350)}</p>
            <small>{item.treatment_status === 'processed' ? 'Evidencia incorporada' : item.treatment_status === 'pending_review' ? 'Pendiente de revisión' : 'Estado de evidencia no informado'}</small>
          </article>)}
        </div>
      </section>}
      {tab === 'mitigation' && <section className="aiart-section">
        <div className="aiart-section-kicker">04 / REDUCCIÓN DE RIESGOS</div><h2>Recomendaciones priorizadas</h2>
        {findings.length ? findings.map((finding, index) => <Recommendation key={index} index={index} finding={finding}/>) :
          <div className="aiart-panel"><p>El análisis almacenado no incluye recomendaciones estructuradas. En la visión ejecutiva podés leer el análisis original. Al regenerarlo se solicitará un plan estructurado.</p></div>}
      </section>}
      {tab === 'retest' && <section className="aiart-section">
        <div className="aiart-section-kicker">05 / PLAN DE ACCIÓN</div><h2>Hoja de ruta de mitigación</h2>
        {phases.length ? <div className="aiart-roadmap">{phases.map((phase,index) => <article key={index} className="aiart-phase">
          <div className="aiart-phase-index">{index + 1}</div>
          <div><small>{safeText(phase.priority || 'Prioridad por definir')}</small><h3>{safeText(phase.title || 'Actividad')}</h3>
          <ListLines entries={phase.actions} empty="Definir pasos y responsable tras revisión." /></div>
        </article>)}</div> : <p className="aiart-muted">No hay una hoja de ruta estructurada para esta ejecución.</p>}
        <div className="aiart-panel"><h2><AlertTriangle size={16}/> Limitaciones y comprobaciones</h2>
          <ListLines entries={limitations} empty="El modelo no describió limitaciones específicas; requerir revisión humana."/>
        </div>
      </section>}
      <footer className="aiart-footer"><Info size={16}/>{safeText(review.disclaimer || 'Análisis asistido por IA para revisión humana. No demuestra vulnerabilidades por sí solo.')}</footer>
    </main>
  </div>
}

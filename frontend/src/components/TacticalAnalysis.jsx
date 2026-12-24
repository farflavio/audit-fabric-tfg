// src/components/TacticalAnalysis.jsx
// Panel de análisis táctico con MITRE, cadena de ataque y frameworks

import { useState } from 'react'
import { Spinner } from './ui'
import { Brain, Shield, ChevronDown, ChevronUp, Zap, Target, Eye, ArrowRight } from 'lucide-react'

const SEVERITY_COLORS = {
  critical: 'text-danger border-danger bg-danger-glow',
  high:     'text-warn border-warn bg-warn-glow',
  medium:   'text-purple border-purple bg-purple-glow',
  low:      'text-ok border-ok bg-ok-glow',
}

const PHASE_COLORS = {
  'Reconocimiento':  'bg-blue-900/30 border-blue-700 text-blue-300',
  'Enumeración':     'bg-cyan-900/30 border-cyan-700 text-cyan-300',
  'Explotación':     'bg-red-900/30 border-red-700 text-red-300',
  'Post-Explotación':'bg-orange-900/30 border-orange-700 text-orange-300',
  'Persistencia':    'bg-purple-900/30 border-purple-700 text-purple-300',
  'Exfiltración':    'bg-yellow-900/30 border-yellow-700 text-yellow-300',
  'Initial Access':  'bg-blue-900/30 border-blue-700 text-blue-300',
  'Execution':       'bg-red-900/30 border-red-700 text-red-300',
  'Persistence':     'bg-purple-900/30 border-purple-700 text-purple-300',
  'Lateral Movement':'bg-orange-900/30 border-orange-700 text-orange-300',
}

export function TacticalAnalysis({ tool, target, results, projectName }) {
  const [analysis, setAnalysis] = useState(null)
  const [loading, setLoading]   = useState(false)
  const [error, setError]       = useState('')
  const [openSection, setOpen]  = useState('chain')

  const runAnalysis = async () => {
    setLoading(true)
    setError('')
    try {
      const token = localStorage.getItem('sp_token')
      const res = await fetch('/api/frameworks/tactical-analysis', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ scan_results: results, tool, target, project_name: projectName || '' }),
      })
      const data = await res.json()
      if (data.status === 'error') throw new Error(data.error)
      setAnalysis(data.analysis)
    } catch(e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  const toggle = (section) => setOpen(o => o === section ? null : section)

  if (!analysis && !loading) {
    return (
      <div className="mt-4 border-t border-bg-700 pt-4">
        <button onClick={runAnalysis}
          className="w-full flex items-center justify-center gap-2 py-3 rounded-xl border border-dashed border-accent/40 text-accent hover:bg-accent-glow transition-all text-sm">
          <Brain size={16} /> Análisis Táctico + Cadena de Ataque
        </button>
        {error && <p className="text-xs text-danger mt-2">{error}</p>}
      </div>
    )
  }

  if (loading) {
    return (
      <div className="mt-4 flex items-center gap-3 py-4 text-slate-400 text-sm">
        <Spinner size={18} /> Analizando con IA y mapeando a MITRE ATT&CK...
      </div>
    )
  }

  const a = analysis

  return (
    <div className="mt-4 space-y-3 border-t border-bg-700 pt-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Brain size={16} className="text-purple" />
          <span className="text-sm font-semibold text-slate-200">Análisis Táctico</span>
          {a.ai_powered !== false && <span className="badge-medium text-xs">IA</span>}
        </div>
        <span className={`badge border ${SEVERITY_COLORS[a.risk_level] || 'badge-info'}`}>
          Riesgo: {a.risk_level}
        </span>
      </div>

      {/* Summary */}
      <div className="bg-bg-900 rounded-xl p-3 text-sm text-slate-300 border border-bg-700">
        {a.summary}
      </div>

      {/* Attack Chain */}
      <div className="border border-bg-700 rounded-xl overflow-hidden">
        <button onClick={() => toggle('chain')}
          className="w-full flex items-center justify-between px-4 py-3 bg-bg-800 text-sm font-medium text-slate-200 hover:bg-bg-700 transition-colors">
          <div className="flex items-center gap-2"><Target size={14} className="text-danger" /> Cadena de Ataque</div>
          {openSection === 'chain' ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}
        </button>
        {openSection === 'chain' && a.attack_chain?.length > 0 && (
          <div className="p-3 space-y-2">
            {a.attack_chain.map((step, i) => (
              <div key={i} className="flex gap-3 items-start">
                <div className="w-6 h-6 rounded-full bg-accent text-bg-950 flex items-center justify-center text-xs font-bold flex-shrink-0 mt-0.5">
                  {step.step || i+1}
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap mb-1">
                    <span className={`text-xs px-2 py-0.5 rounded border ${PHASE_COLORS[step.phase] || 'bg-bg-800 border-bg-600 text-slate-400'}`}>
                      {step.phase}
                    </span>
                    {step.mitre && <span className="text-xs font-mono text-accent">{step.mitre}</span>}
                    {step.tool && <span className="text-xs text-slate-500">→ {step.tool}</span>}
                  </div>
                  <p className="text-xs text-slate-300">{step.action}</p>
                  {step.detection_opportunity && (
                    <p className="text-xs text-ok mt-1"><Eye size={10} className="inline mr-1" />{step.detection_opportunity}</p>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* MITRE Techniques */}
      {a.mitre_techniques?.length > 0 && (
        <div className="border border-bg-700 rounded-xl overflow-hidden">
          <button onClick={() => toggle('mitre')}
            className="w-full flex items-center justify-between px-4 py-3 bg-bg-800 text-sm font-medium text-slate-200 hover:bg-bg-700 transition-colors">
            <div className="flex items-center gap-2"><Zap size={14} className="text-warn" /> MITRE ATT&CK</div>
            {openSection === 'mitre' ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}
          </button>
          {openSection === 'mitre' && (
            <div className="p-3 space-y-2">
              {a.mitre_techniques.map((t, i) => (
                <div key={i} className="flex items-start gap-3 bg-bg-900 rounded-lg px-3 py-2">
                  <a href={`https://attack.mitre.org/techniques/${t.id?.replace('.','/')}/`}
                    target="_blank" rel="noopener noreferrer"
                    className="font-mono text-xs text-accent hover:underline flex-shrink-0"
                    onClick={e => e.stopPropagation()}>
                    {t.id}
                  </a>
                  <div className="flex-1 min-w-0">
                    <div className="text-xs font-medium text-slate-200">{t.name}</div>
                    <div className="text-xs text-slate-500">{t.tactic}</div>
                    {t.relevance && <div className="text-xs text-slate-400 mt-0.5">{t.relevance}</div>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Framework Highlights */}
      {a.framework_highlights && (
        <div className="border border-bg-700 rounded-xl overflow-hidden">
          <button onClick={() => toggle('frameworks')}
            className="w-full flex items-center justify-between px-4 py-3 bg-bg-800 text-sm font-medium text-slate-200 hover:bg-bg-700 transition-colors">
            <div className="flex items-center gap-2"><Shield size={14} className="text-ok" /> Frameworks de Compliance</div>
            {openSection === 'frameworks' ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}
          </button>
          {openSection === 'frameworks' && (
            <div className="p-3 grid grid-cols-1 gap-2">
              {Object.entries(a.framework_highlights).map(([fw, detail]) => (
                detail && (
                  <div key={fw} className="flex gap-3 bg-bg-900 rounded-lg px-3 py-2">
                    <span className="text-xs font-mono text-accent uppercase flex-shrink-0 w-16">{fw.replace('_',' ')}</span>
                    <span className="text-xs text-slate-300">{detail}</span>
                  </div>
                )
              ))}
            </div>
          )}
        </div>
      )}

      {/* Next Steps */}
      {a.next_steps?.length > 0 && (
        <div className="border border-bg-700 rounded-xl overflow-hidden">
          <button onClick={() => toggle('nextsteps')}
            className="w-full flex items-center justify-between px-4 py-3 bg-bg-800 text-sm font-medium text-slate-200 hover:bg-bg-700 transition-colors">
            <div className="flex items-center gap-2"><ArrowRight size={14} className="text-accent" /> Próximos pasos</div>
            {openSection === 'nextsteps' ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}
          </button>
          {openSection === 'nextsteps' && (
            <div className="p-3 space-y-2">
              {a.next_steps.map((ns, i) => (
                <div key={i} className="flex gap-3 items-start bg-bg-900 rounded-lg px-3 py-2">
                  <span className={`badge flex-shrink-0 ${ns.priority === 'high' ? 'badge-critical' : ns.priority === 'medium' ? 'badge-high' : 'badge-low'}`}>
                    {ns.priority}
                  </span>
                  <div>
                    <div className="text-xs font-medium text-slate-200">{ns.action}</div>
                    {ns.rationale && <div className="text-xs text-slate-500 mt-0.5">{ns.rationale}</div>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Defensive Gaps */}
      {a.defensive_gaps?.length > 0 && (
        <div className="bg-danger-glow border border-danger rounded-xl p-3">
          <div className="text-xs font-semibold text-danger mb-2">⚠ Brechas defensivas detectadas</div>
          {a.defensive_gaps.map((gap, i) => (
            <div key={i} className="text-xs text-slate-300 py-0.5">• {gap}</div>
          ))}
        </div>
      )}
    </div>
  )
}

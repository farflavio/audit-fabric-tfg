import { useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { HelpCircle, X, BookOpen } from 'lucide-react'
import { HELP_MODULES, HELP_FALLBACK } from '../data/helpContent'
import { Term } from './ui'

function moduleFor(path) {
  const p = path.split('/')[1]
  if (p === 'breach' || p === 'ioc' || p === 'cve') return 'intelligence'
  if (['frameworks','audit','reports','ai'].includes(p)) return 'governance'
  return p || 'dashboard'
}

export default function ContextHelp() {
  const [open, setOpen] = useState(false)
  const location = useLocation(); const navigate = useNavigate()
  const doc = HELP_MODULES[moduleFor(location.pathname)] || HELP_FALLBACK
  return <>
    <button onClick={() => setOpen(v => !v)} className="fixed right-5 bottom-5 z-40 w-11 h-11 rounded-full border border-accent/60 bg-bg-900 text-accent shadow-lg hover:bg-accent-glow" title="Ayuda contextual">
      {open ? <X size={18} className="mx-auto"/> : <HelpCircle size={18} className="mx-auto"/>}
    </button>
    {open && <aside className="fixed right-5 bottom-20 z-40 w-80 max-h-[70vh] overflow-y-auto card-glow shadow-2xl">
      <div className="flex items-center gap-2 mb-3"><BookOpen size={16} className="text-accent"/><h2 className="text-sm font-semibold">{doc.title}</h2></div>
      <p className="text-xs text-slate-400 leading-relaxed mb-4">{doc.summary}</p>
      <div className="text-[11px] uppercase tracking-wider text-slate-500 mb-2">Términos de este módulo</div>
      <div className="space-y-2">{doc.terms.map(([term, text]) => <div key={term} className="text-xs text-slate-300"><Term text={text}>{term}</Term><span className="text-slate-500"> — {text}</span></div>)}</div>
      <button className="btn-ghost text-xs mt-4 w-full" onClick={() => navigate('/help')}>Abrir Centro de ayuda completo</button>
    </aside>}
  </>
}

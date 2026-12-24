// src/components/ui.jsx — Componentes reutilizables

import { X, AlertTriangle, CheckCircle, Info, Loader2, HelpCircle } from 'lucide-react'

// Tooltip accesible para términos técnicos. También funciona con teclado.
export function Tooltip({ text, children }) {
  return <span className="group relative inline-flex items-center gap-1 cursor-help" tabIndex="0">
    {children}
    <span className="pointer-events-none absolute z-[70] hidden group-hover:block group-focus:block bottom-full left-1/2 -translate-x-1/2 mb-2 w-64 rounded-lg border border-bg-600 bg-bg-900 px-3 py-2 text-[11px] leading-relaxed text-slate-300 shadow-xl">
      {text}
    </span>
  </span>
}

export function Term({ children, text }) {
  return <Tooltip text={text}><span className="border-b border-dotted border-accent/60">{children}</span></Tooltip>
}

export function HelpTip({ text }) {
  return <Tooltip text={text}><HelpCircle size={13} className="text-accent/80" /></Tooltip>
}

// ─── Badge de severidad ───────────────────────────────────
export function SeverityBadge({ severity }) {
  return <span className={`badge-${severity?.toLowerCase() || 'info'}`}>{severity}</span>
}

export function StatusBadge({ status }) {
  const cls = {
    open:        'badge-open',
    in_progress: 'badge-in_progress',
    resolved:    'badge-resolved',
    accepted:    'badge-accepted',
    active:      'badge-low',
    completed:   'badge-resolved',
    archived:    'badge-accepted',
    pending:     'badge-accepted',
    running:     'badge-high',
    failed:      'badge-critical',
  }
  return <span className={`badge ${cls[status] || 'badge-info'}`}>{status?.replace('_', ' ')}</span>
}

// ─── Modal ────────────────────────────────────────────────
export function Modal({ title, onClose, children, wide = false }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-fade-in">
      <div className={`card-glow pro-modal-panel w-full ${wide ? 'max-w-3xl' : 'max-w-lg'} max-h-[90vh] overflow-y-auto relative`}>
        <div className="flex items-center justify-between mb-5">
          <h2 className="text-base font-semibold text-slate-100">{title}</h2>
          <button onClick={onClose} className="text-slate-500 hover:text-slate-200 transition-colors">
            <X size={18} />
          </button>
        </div>
        {children}
      </div>
    </div>
  )
}

// ─── Confirm dialog ───────────────────────────────────────
export function Confirm({ message, onConfirm, onCancel, busy = false, confirmLabel = 'Eliminar' }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 animate-fade-in">
      <div className="card w-full max-w-sm">
        <div className="flex items-center gap-3 mb-4">
          <AlertTriangle size={20} className="text-danger" />
          <p className="text-sm text-slate-200">{message}</p>
        </div>
        <div className="flex gap-3 justify-end">
          <button className="btn-ghost" onClick={onCancel} disabled={busy}>Cancelar</button>
          <button className="btn-danger" onClick={onConfirm} disabled={busy}>{busy ? 'Eliminando…' : confirmLabel}</button>
        </div>
      </div>
    </div>
  )
}

// ─── Empty state ──────────────────────────────────────────
export function Empty({ message = 'Sin datos', icon: Icon = Info }) {
  return (
    <div className="flex flex-col items-center justify-center py-16 text-slate-600">
      <Icon size={32} className="mb-3 opacity-40" />
      <p className="text-sm">{message}</p>
    </div>
  )
}

// ─── Spinner ─────────────────────────────────────────────
export function Spinner({ size = 20 }) {
  return <Loader2 size={size} className="animate-spin text-accent" />
}

// ─── Toast simple ─────────────────────────────────────────
export function Toast({ msg, type = 'ok', onClose }) {
  const normalized = type === 'success' ? 'ok' : (['ok','error','warn'].includes(type) ? type : 'ok')
  const colors = { ok: 'border-ok text-ok', error: 'border-danger text-danger', warn: 'border-warn text-warn' }
  const Icon = { ok: CheckCircle, error: AlertTriangle, warn: AlertTriangle }[normalized] || Info
  return (
    <div className={`fixed bottom-5 right-5 z-50 flex items-center gap-3 bg-bg-800 border ${colors[normalized]} rounded-xl px-4 py-3 shadow-lg pro-toast`}>
      <Icon size={16} />
      <span className="text-sm text-slate-200">{msg}</span>
      <button onClick={onClose} className="ml-2 opacity-50 hover:opacity-100"><X size={14} /></button>
    </div>
  )
}

// ─── Page header ──────────────────────────────────────────
export function PageHeader({ title, subtitle, action }) {
  return (
    <div className="flex items-start justify-between mb-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">{title}</h1>
        {subtitle && <p className="text-sm text-slate-500 mt-0.5">{subtitle}</p>}
      </div>
      {action}
    </div>
  )
}

// ─── Stat card ────────────────────────────────────────────
export function StatCard({ label, value, icon: Icon, color = 'accent', sub }) {
  const colors = {
    accent: 'text-accent border-accent bg-accent-glow',
    danger: 'text-danger border-danger bg-danger-glow',
    ok:     'text-ok border-ok bg-ok-glow',
    warn:   'text-warn border-warn bg-warn-glow',
    purple: 'text-purple border-purple bg-purple-glow',
  }
  return (
    <div className="card-glow flex items-center gap-4">
      <div className={`stat-icon w-11 h-11 rounded-xl border flex items-center justify-center flex-shrink-0 ${colors[color]}`}>
        <Icon size={20} />
      </div>
      <div>
        <div className="text-2xl font-bold text-slate-100 font-mono">{value}</div>
        <div className="text-xs text-slate-400">{label}</div>
        {sub && <div className="text-xs text-slate-600 mt-0.5">{sub}</div>}
      </div>
    </div>
  )
}

// ─── Severity color helpers ───────────────────────────────
export const SEVERITY_COLOR = {
  critical: '#ff3b5c',
  high:     '#ffb300',
  medium:   '#9c6fff',
  low:      '#00e676',
  info:     '#00d4ff',
}

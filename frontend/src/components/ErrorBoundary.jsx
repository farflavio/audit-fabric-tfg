import React from 'react'
import { AlertTriangle, RefreshCw, Route } from 'lucide-react'

export default class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false, error: null }
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, error }
  }

  componentDidCatch(error, info) {
    console.error('AuditFabric UI error:', error, info)
  }

  reset = () => this.setState({ hasError: false, error: null })

  render() {
    if (!this.state.hasError) return this.props.children
    const message = this.state.error?.message || 'Error inesperado de interfaz'
    return (
      <div className="min-h-[70vh] p-6 flex items-center justify-center">
        <div className="card-glow max-w-xl w-full">
          <div className="flex items-start gap-3">
            <div className="rounded-xl border border-danger/40 bg-danger-glow p-2 text-danger">
              <AlertTriangle size={20}/>
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[10px] uppercase tracking-[.18em] text-danger">Interfaz recuperable</div>
              <h2 className="mt-1 text-lg font-bold text-slate-100">La vista encontró un error</h2>
              <p className="mt-2 text-sm text-slate-400">AuditFabric sigue operativo. Podés reintentar esta vista o volver a la Ruta de auditoría.</p>
              <div className="mt-3 rounded-lg border border-bg-700 bg-bg-950 p-3 font-mono text-[11px] text-slate-500 break-words">{message}</div>
              <div className="mt-4 flex flex-wrap gap-2">
                <button className="btn-primary inline-flex items-center gap-2" onClick={this.reset}><RefreshCw size={14}/> Reintentar vista</button>
                <a className="btn-ghost inline-flex items-center gap-2" href="/setup"><Route size={14}/> Volver a Ruta de auditoría</a>
              </div>
            </div>
          </div>
        </div>
      </div>
    )
  }
}

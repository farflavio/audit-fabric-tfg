import { useState, useRef, useEffect } from 'react'
import { ai } from '../services/api'
import { Bot, Send, Trash2, User, Sparkles } from 'lucide-react'
import { Spinner } from '../components/ui'

const SUGGESTIONS = [
  'Explicame el impacto de una SQL Injection en una app bancaria',
  '¿Cuáles son los pasos de un pentest web básico según OWASP?',
  'Generame un checklist de hardening para un servidor Linux',
  '¿Qué es CVSS y cómo se interpreta el score?',
  'Dame las mejores técnicas de escalada de privilegios en Windows',
  '¿Cómo identificar si una IP es parte de una botnet?',
]

const COMPLEXITY_PRESETS = [
  { key: 'simple', label: 'Simple gratis', hint: 'Ollama local o fallback' },
  { key: 'deep', label: 'Profunda API', hint: 'Proveedor externo' },
]

function simpleProviderLabel(provider) {
  if (provider?.simple_provider === 'ollama') return `Ollama local · ${provider.local_model || provider.model || 'modelo local'}`
  if (provider?.simple_provider === 'gemini') return 'Gemini gratuito'
  return 'fallback local sin modelo'
}

function Message({ msg }) {
  const isUser = msg.role === 'user'
  return (
    <div className={`flex gap-3 ${isUser ? 'flex-row-reverse' : ''}`}>
      <div className={`w-8 h-8 rounded-xl flex items-center justify-center flex-shrink-0 ${
        isUser ? 'bg-accent-glow border border-accent' : 'bg-purple-glow border border-purple'
      }`}>
        {isUser ? <User size={14} className="text-accent" /> : <Bot size={14} className="text-purple" />}
      </div>
      <div className={`flex-1 max-w-[85%] ${isUser ? 'items-end flex flex-col' : ''}`}>
        <div className={`rounded-2xl px-4 py-3 text-sm leading-relaxed ${
          isUser
            ? 'bg-accent-glow border border-accent text-slate-200 rounded-tr-sm'
            : 'bg-bg-800 border border-bg-700 text-slate-300 rounded-tl-sm'
        }`}>
          <pre className="whitespace-pre-wrap font-sans text-sm">{msg.content}</pre>
        </div>
      </div>
    </div>
  )
}

export default function AIAssistant() {
  const [messages, setMessages] = useState([])
  const [input, setInput]       = useState('')
  const [loading, setLoading]   = useState(false)
  const [context, setContext]   = useState('')
  const [complexity, setComplexity] = useState('simple')
  const [provider, setProvider] = useState(null)
  const bottomRef = useRef(null)
  const inputRef  = useRef(null)

  useEffect(() => { bottomRef.current?.scrollIntoView({ behavior: 'smooth' }) }, [messages])
  useEffect(() => {
    ai.providerInfo().then(setProvider).catch(() => {})
  }, [])

  const send = async (text) => {
    const msg = text || input.trim()
    if (!msg || loading) return

    const userMsg = { role: 'user', content: msg }
    const newMsgs = [...messages, userMsg]
    setMessages(newMsgs)
    setInput('')
    setLoading(true)

    // Placeholder para la respuesta del asistente
    const assistantMsg = { role: 'assistant', content: '' }
    setMessages(m => [...m, assistantMsg])

    try {
      await ai.chat(
        newMsgs,
        context || undefined,
        (chunk) => {
          setMessages(m => {
            const updated = [...m]
            updated[updated.length - 1] = {
              ...updated[updated.length - 1],
              content: updated[updated.length - 1].content + chunk,
            }
            return updated
          })
        },
        complexity
      )
    } catch(e) {
      setMessages(m => {
        const updated = [...m]
        updated[updated.length - 1] = { role: 'assistant', content: `Error: ${e.message}` }
        return updated
      })
    } finally {
      setLoading(false)
      inputRef.current?.focus()
    }
  }

  const clear = () => setMessages([])

  return (
    <div className="flex flex-col h-screen animate-fade-in">
      {/* Header */}
      <div className="flex items-center justify-between px-6 py-4 border-b border-bg-700 bg-bg-900 flex-shrink-0">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-purple-glow border border-purple flex items-center justify-center">
            <Bot size={18} className="text-purple" />
          </div>
          <div>
            <div className="text-sm font-semibold text-slate-100">
              Asistente IA · {provider?.provider_label || 'Inicializando'}
            </div>
            <div className="text-xs text-slate-500">
              {complexity === 'simple'
                ? `Consulta simple: ${simpleProviderLabel(provider)}`
                : `Consulta profunda: ${provider?.deep_provider || provider?.provider || '—'} · Modelo: ${provider?.model || '—'}`}
            </div>
            {provider && (
              <div className="mt-1 flex flex-wrap gap-1.5">
                <span className={provider.local_model_ready ? 'badge-low' : 'badge-accepted'}>
                  IA local {provider.local_model_ready ? 'conectada' : 'sin modelo'}
                </span>
                <span className="badge-info">{provider.local_model || provider.model}</span>
              </div>
            )}
          </div>
        </div>
        {messages.length > 0 && (
          <button className="btn-ghost flex items-center gap-2 text-xs" onClick={clear}>
            <Trash2 size={13}/> Limpiar
          </button>
        )}
      </div>

      {/* Context bar */}
      <div className="px-6 py-2 border-b border-bg-700 bg-bg-950 flex-shrink-0">
        <div className="flex gap-3 items-center">
          <input className="input py-1.5 text-xs flex-1" placeholder="Contexto opcional: proyecto actual, tecnologías, scope..."
            value={context} onChange={e => setContext(e.target.value)} />
          <div className="flex gap-2">
            {COMPLEXITY_PRESETS.map(preset => {
              const active = complexity === preset.key
              return (
                <button
                  key={preset.key}
                  type="button"
                  onClick={() => setComplexity(preset.key)}
                  className={`px-3 py-2 rounded-xl border text-xs transition-all text-left min-w-36 ${
                    active
                      ? 'border-accent bg-accent-glow text-accent'
                      : 'border-bg-600 bg-bg-900 text-slate-400 hover:border-accent/40 hover:text-slate-200'
                  }`}
                >
                  <div className="font-semibold">{preset.label}</div>
                  <div className="text-[10px] opacity-80 mt-0.5">{preset.hint}</div>
                </button>
              )
            })}
          </div>
        </div>
      </div>

      {/* Messages */}
      <div className="flex-1 overflow-y-auto px-6 py-4 space-y-4">
        {messages.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-center">
            <div className="w-16 h-16 rounded-2xl bg-purple-glow border border-purple flex items-center justify-center mb-4">
              <Sparkles size={28} className="text-purple" />
            </div>
            <h3 className="text-base font-semibold text-slate-200 mb-1">Asistente de Seguridad IA</h3>
            <p className="text-sm text-slate-500 mb-6 max-w-sm">
              Preguntame sobre vulnerabilidades, técnicas de pentest, remediaciones, CVEs y más.
              {complexity === 'simple'
                ? ' Este modo usa Ollama local cuando está disponible y no requiere API paga.'
                : ' Este modo prioriza el proveedor API configurado para análisis más profundos.'}
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 w-full max-w-xl">
              {SUGGESTIONS.map(s => (
                <button key={s} onClick={() => send(s)}
                  className="text-left text-xs px-3 py-2.5 rounded-xl border border-bg-600 text-slate-400 hover:border-purple hover:text-purple transition-all">
                  {s}
                </button>
              ))}
            </div>
          </div>
        ) : (
          <>
            {messages.map((m, i) => <Message key={i} msg={m} />)}
            {loading && messages[messages.length - 1]?.content === '' && (
              <div className="flex gap-3">
                <div className="w-8 h-8 rounded-xl bg-purple-glow border border-purple flex items-center justify-center">
                  <Bot size={14} className="text-purple" />
                </div>
                <div className="bg-bg-800 border border-bg-700 rounded-2xl rounded-tl-sm px-4 py-3">
                  <div className="flex gap-1 items-center">
                    <span className="w-2 h-2 bg-purple rounded-full animate-bounce" style={{ animationDelay: '0ms' }} />
                    <span className="w-2 h-2 bg-purple rounded-full animate-bounce" style={{ animationDelay: '150ms' }} />
                    <span className="w-2 h-2 bg-purple rounded-full animate-bounce" style={{ animationDelay: '300ms' }} />
                  </div>
                </div>
              </div>
            )}
            <div ref={bottomRef} />
          </>
        )}
      </div>

      {/* Input */}
      <div className="px-6 py-4 border-t border-bg-700 bg-bg-900 flex-shrink-0">
        <div className="flex gap-3">
          <textarea
            ref={inputRef}
            className="input flex-1 h-12 resize-none pt-3"
            placeholder="Preguntá sobre vulnerabilidades, técnicas, CVEs..."
            value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send() }
            }}
            rows={1}
          />
          <button className="btn-primary px-4 flex-shrink-0 flex items-center gap-2"
            onClick={() => send()} disabled={!input.trim() || loading}>
            {loading ? <Spinner size={15}/> : <Send size={15}/>}
          </button>
        </div>
        <p className="text-xs text-slate-600 mt-2 text-center">Enter para enviar · Shift+Enter para nueva línea</p>
      </div>
    </div>
  )
}

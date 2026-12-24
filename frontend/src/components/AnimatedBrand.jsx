import './AnimatedBrand.css'

/**
 * Identidad del flujo real de Audit Fabric:
 * activos → escaneo → evidencia trazable → evaluación IA → informe.
 * El movimiento muestra datos que recorren el expediente, no un robot decorativo.
 */
export default function AnimatedBrand() {
  const links = [
    'M62 75 C94 75 92 115 130 115',
    'M62 150 C96 150 98 126 130 126',
    'M62 224 C98 224 97 141 130 138',
    'M210 126 C240 126 240 75 274 75',
    'M210 126 C240 126 243 151 274 151',
    'M210 126 C242 126 240 225 274 225',
  ]
  return (
    <div className="af-login-identity" aria-label="Audit Fabric: auditoría, evidencias, trazabilidad e inteligencia artificial">
      <div className="af-logo-stage" aria-hidden="true">
        <svg className="af-logo-art" viewBox="0 0 340 292" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <linearGradient id="af-fabric-line" x1="0" x2="1" y1="0" y2="1">
              <stop stopColor="#1ce6e8"/><stop offset=".53" stopColor="#318cf8"/><stop offset="1" stopColor="#ad77ff"/>
            </linearGradient>
            <linearGradient id="af-fabric-core" x1="0" y1="0" x2="1" y2="1">
              <stop stopColor="#12344b"/><stop offset=".55" stopColor="#10263d"/><stop offset="1" stopColor="#211a4a"/>
            </linearGradient>
            <filter id="af-fabric-bloom" x="-100%" y="-100%" width="300%" height="300%">
              <feGaussianBlur stdDeviation="3" result="blur"/>
              <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
            </filter>
            <clipPath id="af-fabric-core-clip">
              <path d="M170 65 L210 88 L210 143 L170 167 L130 143 L130 88 Z"/>
            </clipPath>
          </defs>

          <text x="170" y="20" textAnchor="middle" className="af-diagram-eyebrow">INTELLIGENT SECURITY AUDITING</text>
          <path d="M23 37 H317" stroke="#183849" strokeWidth="1"/>
          <g className="af-fabric-grid" stroke="#23495a" strokeWidth=".65" opacity=".35">
            <path d="M20 57 H320 M20 97 H320 M20 137 H320 M20 177 H320 M20 217 H320 M20 257 H320"/>
            <path d="M34 45 V258 M88 45 V258 M142 45 V258 M198 45 V258 M252 45 V258 M306 45 V258"/>
          </g>

          {links.map((d, index) => (
            <g key={index}>
              <path d={d} fill="none" stroke="#27536a" strokeWidth="2.2" strokeLinecap="round"/>
              <path d={d} fill="none" stroke="url(#af-fabric-line)" strokeWidth="2.3"
                strokeDasharray="11 37" className="af-data-stream" style={{animationDelay: `${index * -0.37}s`}}/>
              <circle r="3.9" fill={index < 3 ? '#4bf2ed' : '#b38aff'} filter="url(#af-fabric-bloom)">
                <animateMotion dur={`${2.7 + index * 0.17}s`} begin={`-${index * 0.47}s`} repeatCount="indefinite" path={d}/>
              </circle>
            </g>
          ))}

          {/* Fuente: activos y herramientas de descubrimiento */}
          <g className="af-fabric-node af-fabric-node-asset">
            <rect x="23" y="54" width="58" height="42" rx="9"/>
            <rect x="37" y="64" width="30" height="17" rx="2" fill="none" stroke="#72eeed" strokeWidth="1.5"/>
            <path d="M43 85 H61 M52 81 V85" stroke="#72eeed" strokeWidth="1.5" strokeLinecap="round"/>
            <text x="52" y="109" textAnchor="middle">ACTIVOS</text>
          </g>
          <g className="af-fabric-node af-fabric-node-scan">
            <rect x="23" y="129" width="58" height="42" rx="9"/>
            <circle cx="52" cy="150" r="12" fill="none" stroke="#72eeed" strokeWidth="1.5"/>
            <path d="M52 138 V162 M40 150 H64" stroke="#72eeed" strokeWidth="1.2"/>
            <circle cx="52" cy="150" r="3" fill="#72eeed"/>
            <text x="52" y="185" textAnchor="middle">ESCANEO</text>
          </g>
          <g className="af-fabric-node af-fabric-node-proof">
            <rect x="23" y="203" width="58" height="42" rx="9"/>
            <path d="M43 211 H57 L64 218 V237 H43 Z M56 211 V219 H64" fill="none" stroke="#72eeed" strokeWidth="1.6" strokeLinejoin="round"/>
            <path d="M47 225 L51 229 L59 221" stroke="#72eeed" strokeWidth="1.8" fill="none"/>
            <text x="52" y="260" textAnchor="middle">EVIDENCIA</text>
          </g>

          {/* Núcleo: Audit Fabric conecta y traza todo el expediente */}
          <g className="af-fabric-core-halo">
            <path d="M170 49 L224 79 L224 153 L170 184 L116 153 L116 79 Z" fill="none" stroke="url(#af-fabric-line)" strokeWidth="1.5" strokeDasharray="6 8"/>
          </g>
          <path className="af-fabric-core" d="M170 65 L210 88 L210 143 L170 167 L130 143 L130 88 Z" fill="url(#af-fabric-core)" stroke="url(#af-fabric-line)" strokeWidth="3.6" strokeLinejoin="round"/>
          <g clipPath="url(#af-fabric-core-clip)">
            <path className="af-fabric-core-scanner" d="M128 79 H213 V97 H128 Z" fill="#43e7f1" opacity=".14"/>
            <path d="M136 146 L202 83 M129 119 L182 67 M164 162 L210 119" stroke="#72cfff" strokeOpacity=".16" strokeWidth="1"/>
          </g>
          <g className="af-fabric-core-mark" fill="none" strokeLinecap="round" strokeLinejoin="round">
            <path d="M151 135 V101 L170 91 L189 101 V135 L170 146 Z" stroke="#93f5ff" strokeWidth="2.6"/>
            <path d="M159 126 L170 111 L181 126 M170 111 V136" stroke="#6aeade" strokeWidth="3.2"/>
            <circle cx="170" cy="110" r="3.2" fill="#b5fff6" stroke="none"/>
            <circle cx="158" cy="129" r="2.4" fill="#b5fff6" stroke="none"/>
            <circle cx="182" cy="129" r="2.4" fill="#b5fff6" stroke="none"/>
          </g>
          <text x="170" y="206" textAnchor="middle" className="af-fabric-central-label">CORRELACIÓN Y TRAZABILIDAD</text>

          {/* Destino: valoración, tratamiento e informes */}
          <g className="af-fabric-node af-fabric-node-analysis">
            <rect x="259" y="54" width="58" height="42" rx="9"/>
            <path d="M275 74 L283 66 L291 74 L299 66 M275 81 H301" fill="none" stroke="#b2a2ff" strokeWidth="1.8" strokeLinecap="round"/>
            <circle cx="283" cy="66" r="2.3" fill="#b2a2ff"/><circle cx="299" cy="66" r="2.3" fill="#b2a2ff"/>
            <text x="288" y="109" textAnchor="middle">ANÁLISIS IA</text>
          </g>
          <g className="af-fabric-node af-fabric-node-risk">
            <rect x="259" y="130" width="58" height="42" rx="9"/>
            <path d="M288 138 L303 145 V153 Q303 163 288 168 Q273 163 273 153 V145 Z" fill="none" stroke="#b2a2ff" strokeWidth="1.6"/>
            <path d="M281 153 L286 157 L295 148" fill="none" stroke="#78ffe2" strokeWidth="2"/>
            <text x="288" y="185" textAnchor="middle">MITIGACIÓN</text>
          </g>
          <g className="af-fabric-node af-fabric-node-report">
            <rect x="259" y="204" width="58" height="42" rx="9"/>
            <rect x="277" y="213" width="23" height="25" rx="2" fill="none" stroke="#b2a2ff" strokeWidth="1.6"/>
            <path d="M281 231 V225 H285 V231 M288 231 V220 H292 V231 M295 231 V216" fill="none" stroke="#78ffe2" strokeWidth="1.8"/>
            <text x="288" y="261" textAnchor="middle">INFORME</text>
          </g>
          <text x="170" y="282" textAnchor="middle" className="af-diagram-footer">DESCUBRIR  ·  VALIDAR  ·  MITIGAR  ·  DOCUMENTAR</text>
        </svg>
      </div>
      <h1 className="af-identity-name">Audit <span>Fabric</span></h1>
      <p className="af-identity-subtitle">AUDITORÍA INTELIGENTE · IA ON-PREM</p>
    </div>
  )
}

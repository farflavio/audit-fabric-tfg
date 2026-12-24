import { useState } from 'react'
import { PageHeader } from '../components/ui'
import { BookOpen, ChevronDown, ChevronUp, ExternalLink } from 'lucide-react'
import { HELP_MODULES } from '../data/helpContent'

const SECTIONS = [
  {
    id: 'inicio',
    title: '🚀 Primeros pasos',
    content: `
## Acceso inicial
- URL: http://IP_VM:8080
- Usuario inicial: **admin**. La contraseña inicial se configura en **ADMIN_INITIAL_PASSWORD**; los usuarios existentes conservan su contraseña.
- Cambiar la contraseña inmediatamente desde el perfil

## Flujo de trabajo recomendado
1. **Crear un proyecto** → Proyectos → Nuevo proyecto (nombre, cliente, scope)
2. **Agregar activos** → dentro del proyecto, tab Activos
3. **Ejecutar scans** → Herramientas → elegir herramienta → ejecutar → guardar en proyecto
4. **Registrar vulnerabilidades** → automático al guardar scans, o manual en Vulnerabilidades
5. **Análisis táctico** → aparece automáticamente tras cada scan (requiere API key Anthropic)
6. **Generar informes** → Informes → seleccionar proyecto → tipo de informe
    `
  },
  {
    id: 'proyectos',
    title: '📁 Gestión de Proyectos',
    content: `
## Crear proyecto
Completar: nombre, cliente (opcional), scope (IPs, dominios, URLs) y nivel de riesgo inicial.

## Estados disponibles
- **active** — proyecto en curso
- **completed** — finalizado, listo para informe
- **archived** — archivado para referencia

## Niveles de riesgo
- **critical / high** — requiere atención inmediata
- **medium / low** — riesgo manejable

## Detalle del proyecto
Desde el detalle podés ver: dashboard con gráficos, vulnerabilidades, scans, activos, alertas y notas.
El botón **Exportar PDF** genera el informe del proyecto con IA.

## Eliminar proyecto
Eliminar un proyecto borra en cascada todas sus vulnerabilidades, scans, activos y alertas.
    `
  },
  {
    id: 'herramientas',
    title: '🛠️ Herramientas de Seguridad',
    content: `
## Herramientas disponibles

**Núcleo MVP validado:** Nmap, Nuclei y OWASP ZAP. Estas tres herramientas constituyen el alcance funcional mínimo validado del proyecto y sostienen el recorrido ejecución → evidencia → hallazgo → informe. El resto del catálogo se identifica como **capacidad complementaria**: amplía cobertura profesional, pero no modifica los criterios de aceptación del MVP.


### Reconocimiento
| Herramienta | Uso | Notas |
|---|---|---|
| **Nmap** | Escaneo de puertos y servicios | 5 perfiles: quick, full, stealth, vuln, udp |
| **Masscan** | Escaneo ultra rápido | Para rangos grandes de IPs |
| **Subfinder** | Enumeración de subdominios | Pasivo, usa múltiples fuentes |
| **httpx** | HTTP probing masivo | Detecta tech, status, server |
| **dnsx** | DNS toolkit | Resuelve A, MX, NS, TXT |
| **katana** | Web crawler | Mapea aplicaciones web |
| **OSINT** | Reconocimiento pasivo | WHOIS, DNS, certificados, geo |
| **crt.sh** | Certificate Transparency | Subdominios via certificados SSL |

### Análisis web
| Herramienta | Uso |
|---|---|
| **Nikto** | Scanner de vulnerabilidades web |
| **WhatWeb** | Fingerprinting de tecnologías |
| **Wafw00f** | Detección de WAF |
| **ffuf** | Web fuzzer (directorios, params) |
| **Gobuster** | Directory/DNS brute force |
| **Nuclei** | Scanner con templates (CVEs, misconfigs) |
| **SSLScan** | Análisis SSL/TLS, Heartbleed, POODLE |
| **SQLMap** | Detección SQL Injection |
| **XSStrike** | XSS avanzado |
| **Commix** | Command injection |
| **Dalfox** | XSS scanner moderno |
| **WPScan** | Scanner WordPress |

### Explotación / Credenciales
| Herramienta | Uso |
|---|---|
| **Hydra** | Brute force SSH, FTP, HTTP, RDP, etc |
| **Medusa** | Brute force alternativo |
| **Hashcat** | Cracking de hashes (MD5, SHA1, NTLM, bcrypt) |
| **John the Ripper** | Cracking de hashes clásico |
| **SearchSploit** | Búsqueda en ExploitDB offline |
| **Exploit Suggester** | Sugiere exploits por servicio/versión |

### Active Directory / Windows
| Herramienta | Uso |
|---|---|
| **Kerbrute** | Enumeración Kerberos, ASREPRoasting |
| **Impacket** | secretsdump, GetUserSPNs, GetNPUsers |
| **Enum4linux** | Enumeración SMB/Samba |
| **Evil-WinRM** | Shell remota Windows via WinRM |
| **NetExec** | Swiss army knife AD (CrackMapExec moderno) |

### Utilidades
| Herramienta | Uso |
|---|---|
| **Banner Grabbing** | Obtener banners de servicios via netcat |
| **Reverse Shell Generator** | Genera one-liners para múltiples lenguajes |
| **Chisel** | Tunneling y pivoting |

## Guardar resultados en proyecto
Cada herramienta muestra un botón **"Guardar en proyecto"** al finalizar.
Podés elegir qué guardar: activos, vulnerabilidades, alertas.
El mapeo automático funciona así:
- **nmap** → puertos abiertos = activos (IP) + vulnerabilidades por servicio
- **nuclei** → findings = vulnerabilidades con severidad mapeada
- **subdomain** → subdominios resueltos = activos tipo domain
- **hydra** → credenciales encontradas = vulnerabilidad crítica + alerta inmediata

## Análisis táctico
Al finalizar cada scan, el botón **"Análisis Táctico"** genera (con IA si está configurada):
- Cadena de ataque paso a paso
- Técnicas MITRE ATT&CK relevantes
- Próximos pasos recomendados
- Brechas defensivas detectadas
- Mapeo a frameworks (NIST, CIS, ISO, OWASP)
    `
  },
  {
    id: 'privacidad',
    title: '🎭 Privacidad y Enmascaramiento',
    content: `
## Modo anónimo (Tor)
Activar en **Configuración → Privacidad → Activar modo anónimo**.

Cuando está activo, todas las herramientas se ejecutan via **proxychains4 + Tor**:
- El tráfico sale por la red Tor
- La IP real queda oculta para el target
- Agrega 2-5 segundos de latencia por hop

### Limitaciones del enmascaramiento via Tor
- No funciona para protocolos no TCP (UDP, ICMP)
- Nmap SYN scan no funciona con Tor (usar -sT en su lugar)
- Algunos servicios bloquean IPs de Tor
- **No usarlo para escaneos internos** (LAN) — solo para targets externos

## Rate limiting
Configurable en **Configuración → Privacidad → Rate limiting**.
- 10 req/s: muy silencioso, evita casi todos los IDS
- 50 req/s: silencioso para la mayoría de WAFs
- 100 req/s: velocidad normal
- 0: sin límite (puede disparar alertas)

## Verificar anonimato
En **Configuración → Privacidad** hay un botón para verificar si el tráfico sale via Tor.
Muestra la IP pública actual del contenedor.
    `
  },
  {
    id: 'brechas',
    title: '🔍 Inteligencia de Brechas',
    content: `
## Tipos de consulta

### Contraseña (sin API key)
Usa **HIBP Pwned Passwords k-anonymity**:
- La contraseña NUNCA sale del servidor
- Se calcula SHA-1 localmente y solo se envían los primeros 5 caracteres
- HIBP devuelve una lista de hashes similares; la comparación ocurre en el backend
- Completamente gratis, sin límite de uso

### Email (requiere HIBP API key)
- Busca el email en todas las brechas conocidas de HIBP
- Devuelve: nombre de la brecha, fecha, datos expuestos, cantidad de afectados
- API key gratuita en haveibeenpwned.com/API/Key

### Dominio (requiere HIBP API key)
- Devuelve emails corporativos expuestos por brecha
- Combina HIBP + LeakIX para infraestructura expuesta

### IP
- **LeakIX**: servicios expuestos, puertos, software, leaks
- **AbuseIPDB**: score de abuso, reportes, categorías, ISP, ASN
- AbuseIPDB API key gratuita en abuseipdb.com

## Historial
Todas las consultas se guardan en el historial del proyecto.
Las contraseñas se guardan como [PASSWORD_HASH_ONLY] por privacidad.
    `
  },
  {
    id: 'frameworks',
    title: '📋 Frameworks de Seguridad',
    content: `
## Frameworks disponibles

### MITRE ATT&CK
Marco de tácticas y técnicas usadas por adversarios reales.
Cada hallazgo puede mapearse a técnicas específicas (T1190, T1059, etc).
URL: https://attack.mitre.org

### NIST CSF 2.0
6 funciones: Govern, Identify, Protect, Detect, Respond, Recover.
Útil para comunicar el estado de seguridad a la dirección.

### CIS Controls v8
18 controles críticos priorizados por impacto y factibilidad.
Ideal para roadmap de mejora de seguridad.

### ISO/IEC 27001:2022
Estándar internacional de gestión de la información.
Controles organizacionales, de personas, físicos y tecnológicos.

### OWASP Top 10 2021
10 riesgos más críticos en aplicaciones web.
Directamente aplicable a pentests web.

### PCI DSS v4.0
Estándar para organizaciones que procesan datos de tarjetas de pago.
12 requisitos de seguridad.

## Mapper de vulnerabilidades
En **Frameworks → Mapper**, podés ingresar el tipo de vulnerabilidad
y obtener el mapeo automático a todos los frameworks.
Tipos disponibles: sql_injection, xss, open_port, weak_credentials,
ssl_weakness, missing_patch, information_disclosure.
    `
  },
  {
    id: 'informes',
    title: '📄 Generación de Informes',
    content: `
## Tipos de informe

### Ejecutivo
- Para la dirección y stakeholders no técnicos
- Lenguaje de negocio e impacto
- Resumen de riesgos con gráficos
- Top hallazgos críticos
- Recomendaciones priorizadas

### Técnico
- Para el equipo de seguridad y TI
- Metodología detallada
- Todas las vulnerabilidades con evidencia
- Activos descubiertos
- Scans realizados
- Remediaciones técnicas concretas

### Cumplimiento
- Estado por framework (NIST, ISO, CIS, PCI, OWASP)
- Controles cumplidos vs fallidos
- Gaps identificados

### Completo
- Todos los anteriores en un solo documento
- Para entrega final al cliente

## Configuración de informes
En **Configuración → Informes** podés configurar:
- Nombre de la empresa (aparece en portada y footer)
- Nivel de clasificación por defecto
- URL del logo

## Desde el detalle del proyecto
El botón **"Exportar PDF"** en el detalle de cada proyecto genera
el informe ejecutivo completo con narrativa generada por IA
(requiere ANTHROPIC_API_KEY configurada).
    `
  },
  {
    id: 'config',
    title: '⚙️ Configuración del sistema',
    content: `
## APIs externas

| API | Para qué | Cómo obtener |
|---|---|---|
| HIBP | Emails/dominios en brechas | haveibeenpwned.com/API/Key (gratis) |
| AbuseIPDB | Reputación de IPs | abuseipdb.com/register (gratis, 50k/día) |
| Anthropic | Asistente IA, análisis, informes | console.anthropic.com |
| Shodan | Dispositivos expuestos, CVEs | account.shodan.io |

### Uso de Shodan API

AuditFabric usa la API de Shodan como fuente de inteligencia pasiva para auditorías externas y bug bounty. No reemplaza a Nmap, OpenVAS ni Nuclei: sirve para enriquecer el reconocimiento con información que Shodan ya observó desde Internet.

Para probarlo:
1. Ir a **Configuración → APIs Externas**.
2. Cargar la **Shodan API Key** y presionar **Probar**. Esa prueba valida la key contra api-info.
3. Ir a **Herramientas → 1. Reconnaissance → Shodan — Inteligencia Pasiva**.
4. Consultar una IP autorizada, un dominio del alcance o una query de conteo.

Ejemplos seguros:
- 8.8.8.8 con modo **Host por IP**.
- example.com con modo **Dominio DNS**.
- ssl.cert.subject.cn:example.com con modo **Conteo de query**.

Se usa para:
- Identificar puertos y servicios expuestos públicamente por IP, dominio, hostname u organización.
- Obtener banners, productos, versiones, certificados TLS y metadatos de servicios publicados.
- Correlacionar CVEs reportadas por Shodan con la evidencia recolectada localmente.
- Priorizar activos que ya aparecen indexados en Internet antes de ejecutar escaneos activos.
- Justificar hallazgos de exposición pública en informes de auditoría y reportes de bug bounty.

No se usa para:
- Explotar vulnerabilidades.
- Evadir controles, autenticación o firewalls.
- Ejecutar acciones sobre el objetivo.
- Confirmar por sí sola una vulnerabilidad sin validación técnica adicional.

Privacidad y alcance:
- La key se guarda como secreto en Configuración.
- Las consultas deben limitarse a IPs, dominios y organizaciones dentro del RoE o programa de bug bounty.
- Los resultados de Shodan deben tratarse como inteligencia externa: pueden estar desactualizados y requieren confirmación con herramientas locales.

## Comandos de administración

\`\`\`bash
# Ver logs en tiempo real
docker compose logs -f app

# Reiniciar app (sin perder datos)
docker compose restart app

# Backup de la DB
docker compose exec -T db sh -c 'pg_dump -U "\$POSTGRES_USER" "\$POSTGRES_DB"'  > backup.sql

# Restaurar backup
cat backup.sql | docker compose exec -T db sh -c 'psql -U "\$POSTGRES_USER" "\$POSTGRES_DB"'

# Ver herramientas instaladas
docker compose exec -T app bash -c "for t in nmap nuclei ffuf subfinder httpx; do which \$t && echo ok || echo missing; done"

# Actualizar nuclei templates
docker compose exec -T app nuclei -update-templates

# Acceder a la DB
docker compose exec db sh -c 'psql -U "\$POSTGRES_USER" "\$POSTGRES_DB"'
\`\`\`

## Servicios opcionales (heavy)
\`\`\`bash
# Levantar OpenVAS (scanner completo)
docker compose --profile heavy up openvas -d
# Acceder en http://IP_VM:9392

# Levantar BloodHound (Active Directory)
docker compose --profile heavy up bloodhound bloodhound_db -d
# Acceder en http://IP_VM:8081
\`\`\`
    `
  },
  {
    id: 'api',
    title: '🔌 API REST',
    content: `
## Documentación interactiva
- **Swagger UI**: http://IP_VM:8080/api/docs
- **ReDoc**: http://IP_VM:8080/api/redoc

## Autenticación
\`\`\`bash
# Obtener token
TOKEN=$(curl -s -X POST http://localhost:8080/api/auth/login \\
  -H "Content-Type: application/json" \\
  -d '{"username":"admin","password":"CHANGE_ME"}' \\
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# Usar el token
curl -H "Authorization: Bearer \$TOKEN" http://localhost:8080/api/projects/
\`\`\`

## Endpoints principales

| Endpoint | Método | Descripción |
|---|---|---|
| /api/auth/login | POST | Autenticación |
| /api/projects/ | GET/POST | Listar/crear proyectos |
| /api/vulnerabilities/ | GET/POST | Vulnerabilidades |
| /api/tools/nmap | POST | Ejecutar nmap |
| /api/tools/nuclei | POST | Ejecutar nuclei |
| /api/breach/query | POST | Consulta de brechas |
| /api/frameworks/map | POST | Mapear a frameworks |
| /api/settings/ | GET | Ver configuración |
| /api/reports/generate | POST | Generar PDF |
| /api/ai/chat | POST | Chat con IA (streaming) |
    `
  },
]

function Section({ section }) {
  const [open, setOpen] = useState(false)

  // Simple markdown-ish renderer
  const renderContent = (text) => {
    return text.trim().split('\n').map((line, i) => {
      if (line.startsWith('## ')) return <h3 key={i} className="text-sm font-bold text-accent mt-4 mb-2">{line.slice(3)}</h3>
      if (line.startsWith('### ')) return <h4 key={i} className="text-xs font-bold text-slate-300 mt-3 mb-1">{line.slice(4)}</h4>
      if (line.startsWith('| ')) {
        const cells = line.split('|').filter(c => c.trim())
        if (line.includes('---')) return null
        const isHeader = text.split('\n')[i-1]?.startsWith('###') || text.split('\n')[i+1]?.includes('---')
        return (
          <div key={i} className={`flex gap-0 text-xs border-b border-bg-700 ${isHeader ? 'bg-bg-900' : 'hover:bg-bg-800'}`}>
            {cells.map((cell, j) => (
              <div key={j} className="flex-1 px-3 py-1.5 text-slate-300" dangerouslySetInnerHTML={{
                __html: cell.trim().replace(/\*\*(.*?)\*\*/g, '<strong class="text-slate-100">$1</strong>')
              }}/>
            ))}
          </div>
        )
      }
      if (line.startsWith('- ')) return <p key={i} className="text-xs text-slate-400 py-0.5">• {line.slice(2).replace(/\*\*(.*?)\*\*/g, '<strong class="text-slate-200">$1</strong>').replace(/`([^`]+)`/g, '<code class="font-mono text-accent bg-bg-900 px-1 rounded">$1</code>')}</p>
      if (line.startsWith('```')) return line === '```' ? null : <div key={i} className="font-mono text-xs text-ok" />
      if (line.trim() === '') return <div key={i} className="h-1"/>
      return (
        <p key={i} className="text-xs text-slate-400 leading-relaxed"
          dangerouslySetInnerHTML={{
            __html: line
              .replace(/\*\*(.*?)\*\*/g, '<strong class="text-slate-200">$1</strong>')
              .replace(/`([^`]+)`/g, '<code class="font-mono text-accent bg-bg-900 px-1 rounded">$1</code>')
          }}
        />
      )
    }).filter(Boolean)
  }

  return (
    <div className="card-glow overflow-hidden">
      <button className="w-full flex items-center justify-between p-5 text-left hover:bg-bg-700 transition-colors"
        onClick={() => setOpen(o => !o)}>
        <span className="text-sm font-semibold text-slate-100">{section.title}</span>
        {open ? <ChevronUp size={16} className="text-slate-500"/> : <ChevronDown size={16} className="text-slate-500"/>}
      </button>
      {open && (
        <div className="px-5 pb-5 space-y-1 border-t border-bg-700 pt-4 animate-slide-in">
          {renderContent(section.content)}
        </div>
      )}
    </div>
  )
}

export default function Help() {
  const [search, setSearch] = useState('')

  const filtered = SECTIONS.filter(s =>
    !search || s.title.toLowerCase().includes(search.toLowerCase()) ||
    s.content.toLowerCase().includes(search.toLowerCase())
  )

  return (
    <div className="p-6 space-y-5 animate-fade-in">
      <PageHeader
        title="Ayuda y Manual"
        subtitle="Documentación completa de AuditFabric"
      />

      <div className="card-glow">
        <div className="flex items-center gap-3 mb-4">
          <BookOpen size={16} className="text-accent"/>
          <span className="text-sm font-semibold text-slate-200">AuditFabric — Plataforma integral de evaluación de seguridad</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs text-slate-400">
          <div>
            <div className="text-slate-300 font-medium mb-1">Stack técnico</div>
            <p>FastAPI + PostgreSQL + React</p>
            <p>Docker Compose (onprem)</p>
          </div>
          <div>
            <div className="text-slate-300 font-medium mb-1">Herramientas incluidas</div>
            <p>25+ herramientas de seguridad</p>
            <p>SecLists + RockYou + PayloadsAllTheThings</p>
          </div>
          <div>
            <div className="text-slate-300 font-medium mb-1">Frameworks cubiertos</div>
            <p>MITRE ATT&CK · NIST CSF</p>
            <p>CIS Controls · ISO 27001 · OWASP · PCI DSS</p>
          </div>
        </div>
      </div>

      <input className="input" placeholder="🔍 Buscar en el manual..." value={search} onChange={e => setSearch(e.target.value)} />

      <div className="space-y-3">
        {filtered.map(s => <Section key={s.id} section={s} />)}
      </div>

      <div className="card-glow">
        <div className="flex items-center gap-2 mb-3"><BookOpen size={15} className="text-accent"/><span className="text-sm font-semibold">Guía rápida por módulo</span></div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {Object.values(HELP_MODULES).map(m => <div key={m.title} className="rounded-lg border border-bg-700 p-3"><div className="text-xs font-medium text-slate-200">{m.title}</div><div className="text-[11px] text-slate-500 mt-1">{m.summary}</div></div>)}
        </div>
        <p className="text-[11px] text-slate-500 mt-3">También podés abrir el botón <span className="text-accent">?</span> en cualquier pantalla para ver la ayuda contextual y las definiciones técnicas.</p>
      </div>

      <div className="card-glow text-center">
        <p className="text-xs text-slate-500">
          API docs interactiva disponible en{' '}
          <a href="/api/docs" target="_blank" className="text-accent hover:underline inline-flex items-center gap-1">
            /api/docs <ExternalLink size={10}/>
          </a>
          {' '}·{' '}
          <a href="/api/redoc" target="_blank" className="text-accent hover:underline inline-flex items-center gap-1">
            /api/redoc <ExternalLink size={10}/>
          </a>
        </p>
      </div>
    </div>
  )
}

import { useState } from 'react'
import { Outlet, NavLink, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../hooks/useAuth'
import { useTheme } from '../hooks/useTheme'
import {
  LayoutDashboard, FolderOpen, ShieldAlert, Radar,
  Search, Bell, Bot, LogOut, Shield, ChevronRight,
  User, Wrench, BookOpen, Settings, FileText, ClipboardList,
  HelpCircle, Users, Bug, AlertOctagon, ListChecks, Map, CalendarClock, FlaskConical,
  Menu, X, ChevronDown, Activity, Route, Flame, BarChart3, Link2, Palette, Check
} from 'lucide-react'
import ContextHelp from './ContextHelp'

const NAV_GROUPS = [
  {
    title: 'Centro de trabajo',
    primary: true,
    items: [
      { to:'/setup',           icon:ListChecks,      label:'Auditoría' },
      { to:'/projects',        icon:FolderOpen,      label:'Auditorías' },
      { to:'/dashboard',       icon:LayoutDashboard, label:'Cartera de proyectos' },
    ],
  },
  {
    title: 'Riesgo y seguimiento',
    primary: true,
    items: [
      { to:'/risk-traceability',icon:Link2,           label:'Rutas y trazabilidad' },
      { to:'/risk-matrix',      icon:Flame,           label:'Riesgos priorizados' },
      { to:'/frameworks',       icon:BookOpen,        label:'Framework y controles' },
      { to:'/action-plans',     icon:ClipboardList,   label:'Remediación y retest' },
      { to:'/reports',          icon:FileText,        label:'Informes y entregables' },
    ],
  },
  {
    title: 'Auditoría ofensiva',
    primary: true,
    items: [
      { to:'/tools',           icon:Wrench,          label:'2. Superficie y herramientas' },
      { to:'/scans',           icon:Radar,           label:'3. Registro de pruebas' },
      { to:'/proof',           icon:FlaskConical,    label:'4. Evidencia y validación' },
      { to:'/vulnerabilities', icon:ShieldAlert,     label:'5. Hallazgos' },
    ],
  },
  {
    title: 'Programa continuo',
    items: [
      { to:'/security-program', icon:Route,           label:'Plan maestro' },
      { to:'/program-operations',icon:BarChart3,      label:'Activos, terceros y métricas' },
      { to:'/alerts',          icon:Bell,            label:'Alertas e incidentes' },
      { to:'/ioc',             icon:AlertOctagon,    label:'Indicadores de compromiso' },
      { to:'/automation',      icon:CalendarClock,   label:'Tareas programadas' },
      { to:'/ai',              icon:Bot,             label:'Asistente local' },
    ],
  },
  {
    title: 'Inteligencia y utilidades',
    items: [
      { to:'/breach',          icon:Search,          label:'Inteligencia de exposición' },
      { to:'/cve',             icon:Bug,             label:'Consultar CVE / CVSS' },
      { to:'/map',             icon:Map,             label:'Todos los módulos' },
    ],
  },
]

const NAV_BOTTOM = [
  { to:'/users',    icon:Users,       label:'Usuarios'       },
  { to:'/backup-recovery', icon:Shield, label:'Respaldo'       },
  { to:'/settings', icon:Settings,    label:'Configuración'  },
  { to:'/help',     icon:HelpCircle,  label:'Ayuda'          },
]

export default function Layout() {
  const { user, logout } = useAuth()
  const { theme, setTheme, themes } = useTheme()
  const [themeOpen, setThemeOpen] = useState(false)
  const navigate = useNavigate()
  const location = useLocation()
  const projectId = new URLSearchParams(location.search).get('project_id')
    || (location.pathname.match(/^\/projects\/([^/]+)$/)?.[1])
    || localStorage.getItem('sp_active_project')
  const projectRoutes = new Set(['/setup', '/tools', '/scans', '/proof', '/vulnerabilities', '/reports'])
  const contextualRoute = to => projectId && projectRoutes.has(to)
    ? `${to}?project_id=${encodeURIComponent(projectId)}` : to
  const [mobileOpen,setMobileOpen] = useState(false)
  const currentItem = [...NAV_GROUPS.flatMap(g=>g.items),...NAV_BOTTOM].find(item=>location.pathname.startsWith(item.to))
  const handleLogout = () => { logout(); navigate('/login') }

  const themePicker = (
    <div className="relative">
      <button type="button" className="btn-ghost text-xs inline-flex items-center gap-2 !py-1.5"
        aria-label="Cambiar tema visual" aria-expanded={themeOpen} onClick={() => setThemeOpen(v => !v)}>
        <Palette size={15} /> <span className="hidden sm:inline">Tema</span> <ChevronDown size={12}/>
      </button>
      {themeOpen && <div className="af-theme-menu" role="group" aria-label="Temas disponibles">
        <div className="af-theme-menu-title">Apariencia de Audit Fabric</div>
        <div className="af-theme-options">
          {Object.entries(themes).map(([key, item]) => (
            <button key={key} type="button" className={`af-theme-option ${theme === key ? 'selected' : ''}`}
              aria-pressed={theme === key}
              onClick={() => {setTheme(key);setThemeOpen(false)}}>
              <span className="af-theme-swatch" style={{ '--swatch-accent': item.accent }}/>
              <span className="flex-1 text-left">{item.label}</span>
              {theme === key && <Check size={13}/>}
            </button>
          ))}
        </div>
        <p className="af-theme-menu-hint">Tu elección se conserva en este navegador.</p>
      </div>}
    </div>
  )

  const navigation = <>
    {NAV_GROUPS.map((group) => (
      <details key={group.title} defaultOpen={group.primary || group.items.some(item=>location.pathname.startsWith(item.to))} className="nav-group mb-2">
        <summary className="nav-group-title">
          <span>{group.title}</span><ChevronDown size={12} className="nav-chevron" />
        </summary>
        <div className="space-y-0.5 mt-1">
          {group.items.map(({ to, icon: Icon, label }) => (
            <NavLink key={to} to={contextualRoute(to)} onClick={()=>setMobileOpen(false)}
              className={({ isActive }) => `sidebar-item group ${isActive ? 'active' : ''}`}>
              <Icon size={15} />
              <span className="flex-1 text-xs">{label}</span>
              <ChevronRight size={11} className="opacity-0 group-hover:opacity-50" />
            </NavLink>
          ))}
        </div>
      </details>
    ))}
    <div className="border-t border-bg-700 my-3" />
    <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-500">Administración</div>
    {NAV_BOTTOM.map(({ to, icon: Icon, label }) => (
      <NavLink key={to} to={to} onClick={()=>setMobileOpen(false)} className={({ isActive }) => `sidebar-item ${isActive ? 'active' : ''}`}>
        <Icon size={15} /><span className="flex-1 text-xs">{label}</span>
      </NavLink>
    ))}
  </>

  return (
    <div className="flex h-screen overflow-hidden bg-bg-950">
      {mobileOpen&&<button aria-label="Cerrar menú" className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm animate-fade-in lg:hidden" onClick={()=>setMobileOpen(false)}/>} 
      <aside className={`fixed inset-y-0 left-0 z-40 w-72 flex-shrink-0 flex flex-col border-r border-bg-700 bg-bg-900 transition-transform lg:static lg:w-64 lg:translate-x-0 ${mobileOpen?'translate-x-0':'-translate-x-full'}`}>
        <div className="px-4 py-4 border-b border-bg-700">
          <div className="flex items-center gap-3">
            <div className="af-brand-symbol" aria-hidden="true">
              <svg viewBox="0 0 48 48" fill="none">
                <path d="M24 5 40 14v20L24 43 8 34V14Z" stroke="currentColor" strokeWidth="2.5" />
                <path d="M11 17h8l5 7 7-11h6M11 31h8l5-7 7 11h6" stroke="currentColor" strokeWidth="1.7"/>
                <circle cx="11" cy="17" r="2.7" fill="currentColor"/>
                <circle cx="37" cy="13" r="2.7" fill="currentColor"/>
                <circle cx="11" cy="31" r="2.7" fill="currentColor"/>
                <circle cx="37" cy="35" r="2.7" fill="currentColor"/>
                <circle cx="24" cy="24" r="4.5" fill="currentColor"/>
              </svg>
            </div>
            <div className="flex-1">
              <div className="text-sm font-bold text-slate-100 tracking-wide">Audit<span className="text-accent">Fabric</span></div>
              <div className="flex items-center gap-1.5 text-[10px] text-ok font-mono"><span className="status-dot"/><span>local · operativo</span></div>
            </div>
            <button className="text-slate-500 lg:hidden" onClick={()=>setMobileOpen(false)}><X size={18}/></button>
          </div>
        </div>

        <nav className="flex-1 p-2 overflow-y-auto">{navigation}</nav>

        <div className="p-2 border-t border-bg-700">
          <div className="af-side-theme mb-2 flex items-center justify-between gap-2 px-3 lg:hidden">
            <span className="text-xs text-slate-400">Apariencia</span>
            {themePicker}
          </div>
          <div className="flex items-center gap-2 px-3 py-2 rounded-xl bg-bg-800">
            <div className="w-6 h-6 rounded-full bg-accent-glow border border-accent flex items-center justify-center">
              <User size={11} className="text-accent" />
            </div>
            <div className="flex-1 min-w-0">
              <div className="text-xs font-medium text-slate-200 truncate">{user?.username}</div>
              <div className="text-xs text-slate-500 font-mono">{user?.role}</div>
            </div>
            <button onClick={handleLogout} className="text-slate-500 hover:text-danger transition-colors" title="Salir">
              <LogOut size={13} />
            </button>
          </div>
        </div>
      </aside>

      <main className="flex-1 min-w-0 overflow-y-auto">
        <div className="glass-topbar sticky top-0 z-20 flex h-14 items-center justify-between border-b border-bg-700 bg-bg-900/95 px-4 backdrop-blur lg:hidden"><button className="btn-ghost !p-2" onClick={()=>setMobileOpen(true)}><Menu size={18}/></button><div className="text-sm font-semibold">AuditFabric</div><div>{themePicker}</div></div>
        <div className="glass-topbar sticky top-0 z-20 hidden h-12 items-center justify-between border-b border-bg-700 bg-bg-900/90 px-6 backdrop-blur lg:flex"><div className="text-xs text-slate-500">AuditFabric <ChevronRight size={11} className="inline mx-1"/><span className="text-slate-200">{currentItem?.label||'Espacio de trabajo'}</span></div><div className="flex gap-2 items-center">{themePicker}<button className="btn-primary text-xs" onClick={()=>navigate('/projects?new=1')}>Nueva auditoría</button><button className="btn-ghost text-xs" onClick={()=>navigate(contextualRoute('/setup'))}>Continuar</button></div></div>
        <div className="workspace-surface"><div key={location.pathname + location.search} className="route-stage"><Outlet /></div></div>
        <ContextHelp />
      </main>
    </div>
  )
}

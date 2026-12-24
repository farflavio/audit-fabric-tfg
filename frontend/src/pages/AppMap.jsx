import {Link} from 'react-router-dom'
import {AlertOctagon,BarChart3,Bell,BookOpen,Bot,Bug,CalendarClock,ClipboardList,FileText,Flame,FlaskConical,FolderOpen,HelpCircle,LayoutDashboard,Link2,ListChecks,Radar,Route,Search,Settings,Shield,ShieldAlert,Users,Wrench} from 'lucide-react'
import {PageHeader} from '../components/ui'

const JOURNEYS=[
 {title:'Empezar',description:'Elegí primero qué querés lograr.',items:[
  ['/setup',ListChecks,'Ruta guiada','Pentest, incidente, plan de acción o programa de seguridad paso a paso.'],
  ['/dashboard',LayoutDashboard,'Resumen general','Estado global, actividad reciente y prioridades.'],
  ['/projects',FolderOpen,'Proyectos','Alcance, activos, evidencias y expediente por organización.'],
 ]},
 {title:'Programa de seguridad',description:'Gobierno, riesgo, controles y mejora continua.',items:[
  ['/security-program',Route,'Plan maestro','Orden de trabajo en cinco fases, con responsables, evidencia y avance validado.'],
  ['/risk-matrix',Flame,'Matriz de riesgos','Evaluación de escenarios, exposición inherente y residual, tratamiento y mapa de calor.'],
  ['/risk-traceability',Link2,'Trazabilidad de riesgos','Relaciones con activos, controles, acciones, evidencia e historial.'],
  ['/program-operations',BarChart3,'Activos, terceros y métricas','Inventario, proveedores, cultura, revisiones y KPI/KRI.'],
  ['/frameworks',BookOpen,'Políticas y controles','Framework, SoA, políticas internas y declaración pública.'],
  ['/action-plans',ClipboardList,'Planes de acción','Acciones, dependencias, evidencia, aprobación y documento maestro.'],
  ['/reports',FileText,'Informes','Entregables ejecutivos, técnicos y de cumplimiento.'],
 ]},
 {title:'Pentest autorizado',description:'Desde permiso y descubrimiento hasta evidencia y remediación.',items:[
  ['/audit',Shield,'Alcance y autorización','Reglas, metodología y límites antes de ejecutar.'],
  ['/scans',Radar,'Ejecuciones','Seguimiento de análisis realizados.'],
  ['/tools',Wrench,'Herramientas','Núcleo MVP (Nmap, Nuclei, ZAP) y capacidades complementarias.'],
  ['/proof',FlaskConical,'Validar evidencia','Reproducibilidad, artefactos y revisión.'],
  ['/vulnerabilities',ShieldAlert,'Hallazgos','Riesgo técnico, dueño, fecha, tratamiento y retest.'],
 ]},
 {title:'Operación y respuesta',description:'Monitoreo, inteligencia y apoyo cotidiano.',items:[
  ['/alerts',Bell,'Alertas e incidentes','Clasificación y seguimiento operativo.'],
  ['/ioc',AlertOctagon,'Indicadores de compromiso','IOC, contexto y correlación defensiva.'],
  ['/automation',CalendarClock,'Tareas programadas','Ejecuciones recurrentes e informes.'],
  ['/ai',Bot,'Asistente local','Apoyo para análisis y redacción dentro del servidor.'],
 ]},
 {title:'Especializado y administración',description:'Consultas puntuales y configuración.',items:[
  ['/breach',Search,'Inteligencia de exposición','Consultas de brechas y señales públicas.'],
  ['/cve',Bug,'CVE / CVSS','Referencia técnica de vulnerabilidades conocidas.'],
  ['/users',Users,'Usuarios','Cuentas, roles y accesos.'],
  ['/settings',Settings,'Configuración','Integraciones, privacidad, informes y apariencia.'],
  ['/help',HelpCircle,'Ayuda','Guías y glosario del sistema.'],
 ]},
]

export default function AppMap(){return <div className="p-6 space-y-6 animate-fade-in"><PageHeader title="Todos los módulos" subtitle="Mapa ordenado por objetivo. Si no sabés dónde comenzar, usá Ruta guiada."/>{JOURNEYS.map(s=><section key={s.title} className="space-y-3"><div><h2 className="text-sm font-semibold text-slate-200">{s.title}</h2><p className="text-xs text-slate-500">{s.description}</p></div><div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">{s.items.map(([to,Icon,label,desc])=><Link key={to} to={to} className="card group hover:border-accent transition-colors"><div className="flex gap-3"><div className="w-9 h-9 rounded-lg border border-accent bg-accent-glow flex items-center justify-center"><Icon size={16} className="text-accent"/></div><div><div className="text-sm font-semibold group-hover:text-accent">{label}</div><div className="text-xs text-slate-500 mt-1">{desc}</div></div></div></Link>)}</div></section>)}</div>}

import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { projects, vulns, alerts as alertsApi, scans as scansApi } from '../services/api'
import { StatCard, SeverityBadge, StatusBadge, Spinner, SEVERITY_COLOR } from '../components/ui'
import {
  RadarChart, Radar, PolarGrid, PolarAngleAxis,
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend
} from 'recharts'
import { FolderOpen, ShieldAlert, Radar as RadarIcon, Bell, TrendingUp, AlertTriangle, Network, ScanSearch, FileCheck2, BrainCircuit, ClipboardCheck, FileBarChart2 } from 'lucide-react'

const CustomTooltip = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null
  return (
    <div className="bg-bg-800 border border-bg-600 rounded-lg px-3 py-2 text-xs">
      <p className="text-slate-400 mb-1">{label}</p>
      {payload.map(p => (
        <p key={p.name} style={{ color: p.fill || p.color }}>{p.name}: <strong>{p.value}</strong></p>
      ))}
    </div>
  )
}

export default function Dashboard() {
  const navigate = useNavigate()
  const [data, setData]     = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const load = async () => {
      try {
        const [projs, allVulns, allAlerts, allScans] = await Promise.all([
          projects.list(),
          vulns.list(),
          alertsApi.list(),
          scansApi.list(),
        ])

        const sevCount = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
        allVulns.forEach(v => { if (sevCount[v.severity] !== undefined) sevCount[v.severity]++ })

        const openAlerts = allAlerts.filter(a => a.status === 'open').length

        setData({ projs, allVulns, allAlerts, allScans, sevCount, openAlerts })
      } catch (e) {
        console.error(e)
      } finally {
        setLoading(false)
      }
    }
    load()
  }, [])

  if (loading) return <div className="flex items-center justify-center h-full"><Spinner size={32} /></div>

  const { projs, allVulns, sevCount, openAlerts, allScans } = data

  const pieData = Object.entries(sevCount)
    .filter(([, v]) => v > 0)
    .map(([k, v]) => ({ name: k, value: v, fill: SEVERITY_COLOR[k] }))

  const barData = Object.entries(sevCount).map(([k, v]) => ({
    name: k.charAt(0).toUpperCase() + k.slice(1),
    value: v,
    fill: SEVERITY_COLOR[k],
  }))

  const recentVulns = [...allVulns].sort((a, b) => new Date(b.created_at) - new Date(a.created_at)).slice(0, 5)
  const recentProjs = [...projs].slice(0, 5)

  return (
    <div className="p-6 space-y-6 animate-fade-in">
      {/* Identidad visual compartida con el login: recorrido auditable */}
      <section className="af-audit-hero" aria-label="Ciclo de auditoría Audit Fabric">
        <div className="af-audit-hero-eyebrow">Audit Fabric · Intelligence &amp; Traceability</div>
        <h1 className="mt-2 text-2xl font-bold text-slate-100">Centro de auditoría y riesgo</h1>
        <p className="text-sm text-slate-400 mt-1">Una vista unificada: desde el descubrimiento hasta la evidencia, la mitigación y el informe verificable.</p>
        <div className="af-audit-workflow" aria-hidden="true">
          {[
            { Icon: Network, label: 'Activos' },
            { Icon: ScanSearch, label: 'Escaneo' },
            { Icon: FileCheck2, label: 'Evidencia' },
            { Icon: BrainCircuit, label: 'Análisis IA' },
            { Icon: ClipboardCheck, label: 'Mitigación' },
            { Icon: FileBarChart2, label: 'Informe' },
          ].map(({Icon,label}, index) => (
            <div key={label} className="flex items-center">
              {index > 0 && <span className="af-audit-connector"/>}
              <div className="af-audit-step"><span className="af-audit-step-icon"><Icon size={16}/></span>{label}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Proyectos activos" value={projs.filter(p => p.status === 'active').length} icon={FolderOpen} color="accent" />
        <StatCard label="Vulnerabilidades" value={allVulns.length} icon={ShieldAlert} color="danger"
          sub={`${sevCount.critical} críticas`} />
        <StatCard label="Scans realizados" value={allScans.length} icon={RadarIcon} color="purple" />
        <StatCard label="Alertas abiertas" value={openAlerts} icon={Bell} color="warn" />
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Bar chart */}
        <div className="card-glow">
          <h3 className="section-title mb-4"><TrendingUp size={16} className="text-accent" /> Vulnerabilidades por severidad</h3>
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={barData} barSize={28}>
              <XAxis dataKey="name" tick={{ fill: '#64748b', fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis tick={{ fill: '#64748b', fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                {barData.map((d, i) => <Cell key={i} fill={d.fill} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Pie chart */}
        <div className="card-glow">
          <h3 className="section-title mb-4"><AlertTriangle size={16} className="text-accent" /> Distribución</h3>
          {pieData.length === 0 ? (
            <div className="flex items-center justify-center h-48 text-slate-600 text-sm">Sin vulnerabilidades registradas</div>
          ) : (
            <ResponsiveContainer width="100%" height={200}>
              <PieChart>
                <Pie data={pieData} cx="50%" cy="50%" innerRadius={55} outerRadius={80} paddingAngle={3} dataKey="value">
                  {pieData.map((d, i) => <Cell key={i} fill={d.fill} />)}
                </Pie>
                <Tooltip content={<CustomTooltip />} />
                <Legend formatter={(v) => <span style={{ color: '#94a3b8', fontSize: 12 }}>{v}</span>} />
              </PieChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Tables row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Recent vulns */}
        <div className="card-glow">
          <h3 className="section-title mb-3"><ShieldAlert size={15} className="text-danger" /> Últimas vulnerabilidades</h3>
          {recentVulns.length === 0 ? (
            <p className="text-sm text-slate-600 py-4 text-center">Sin vulnerabilidades</p>
          ) : (
            <div className="space-y-2">
              {recentVulns.map(v => (
                <div key={v.id} className="flex items-center gap-3 py-2 border-b border-bg-700 last:border-0">
                  <SeverityBadge severity={v.severity} />
                  <span className="text-xs text-slate-300 flex-1 truncate">{v.title}</span>
                  <StatusBadge status={v.status} />
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Recent projects */}
        <div className="card-glow">
          <h3 className="section-title mb-3"><FolderOpen size={15} className="text-accent" /> Proyectos recientes</h3>
          {recentProjs.length === 0 ? (
            <p className="text-sm text-slate-600 py-4 text-center">Sin proyectos</p>
          ) : (
            <div className="space-y-2">
              {recentProjs.map(p => (
                <div key={p.id} onClick={() => navigate(`/projects/${p.id}`)}
                  className="flex items-center gap-3 py-2 border-b border-bg-700 last:border-0 cursor-pointer hover:bg-bg-700 rounded px-2 transition-colors">
                  <div className="flex-1 min-w-0">
                    <div className="text-xs font-medium text-slate-200 truncate">{p.name}</div>
                    <div className="text-xs text-slate-500">{p.client}</div>
                  </div>
                  <div className="text-right flex-shrink-0">
                    <StatusBadge status={p.status} />
                    <div className="text-xs text-slate-600 mt-1 font-mono">{p.stats?.vulnerabilities} vulns</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

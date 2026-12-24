import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { AuthProvider, useAuth } from './hooks/useAuth'
import { ThemeProvider } from './hooks/useTheme'
import Layout from './components/Layout'
import ErrorBoundary from './components/ErrorBoundary'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import Projects from './pages/Projects'
import ProjectDetail from './pages/ProjectDetail'
import Vulnerabilities from './pages/Vulnerabilities'
import Scans from './pages/Scans'
import Breach from './pages/Breach'
import AIAssistant from './pages/AIAssistant'
import GuidedSetup from './pages/GuidedSetup'
import AppMap from './pages/AppMap'
import Automation from './pages/Automation'
import Alerts from './pages/Alerts'
import Tools from './pages/Tools'
import Frameworks from './pages/Frameworks'
import Settings from './pages/Settings'
import Reports from './pages/Reports'
import ReportArtifact from './pages/ReportArtifact'
import Help from './pages/Help'
import Users from './pages/Users'
import IOCManager from './pages/IOCManager'
import CVELookup from './pages/CVELookup'
import ProofEngine from './pages/ProofEngine'
import ActionPlans from './pages/ActionPlans'
import SecurityProgram from './pages/SecurityProgram'
import RiskMatrix from './pages/RiskMatrix'
import ProgramOperations from './pages/ProgramOperations'
import RiskTraceability from './pages/RiskTraceability'
import BackupRecovery from './pages/BackupRecovery'

function Protected({ children }) {
  const { user } = useAuth()
  return user ? children : <Navigate to="/login" replace />
}

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
          <ErrorBoundary>
          <Routes>
            <Route path="/login" element={<Login />} />
            <Route path="/" element={<Protected><Layout /></Protected>}>
              <Route index element={<Navigate to="/setup" replace />} />
              <Route path="dashboard"          element={<Dashboard />} />
              <Route path="projects"           element={<Projects />} />
              <Route path="projects/:id"       element={<ProjectDetail />} />
              <Route path="vulnerabilities"    element={<Vulnerabilities />} />
              <Route path="scans"              element={<Scans />} />
              <Route path="tools"              element={<Tools />} />
              <Route path="proof"              element={<ProofEngine />} />
              <Route path="action-plans"        element={<ActionPlans />} />
              <Route path="security-program"    element={<SecurityProgram />} />
              <Route path="risk-matrix"         element={<RiskMatrix />} />
              <Route path="program-operations"  element={<ProgramOperations />} />
              <Route path="risk-traceability"   element={<RiskTraceability />} />
              <Route path="frameworks"         element={<Frameworks />} />
              <Route path="breach"             element={<Breach />} />
              <Route path="ioc"                element={<IOCManager />} />
              <Route path="cve"                element={<CVELookup />} />
              <Route path="alerts"             element={<Alerts />} />
              <Route path="ai"                 element={<AIAssistant />} />
              <Route path="setup"              element={<GuidedSetup />} />
              <Route path="backup-recovery"    element={<BackupRecovery />} />
              <Route path="map"                element={<AppMap />} />
              <Route path="automation"         element={<Automation />} />
              <Route path="audit"              element={<Navigate to="/projects?new=1" replace />} />
              <Route path="reports"            element={<Reports />} />
              <Route path="reports/artifact"   element={<ReportArtifact />} />
              <Route path="users"              element={<Users />} />
              <Route path="settings"           element={<Settings />} />
              <Route path="help"               element={<Help />} />
            </Route>
          </Routes>
          </ErrorBoundary>
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  )
}

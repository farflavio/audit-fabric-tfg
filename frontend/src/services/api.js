// src/services/api.js — Cliente HTTP centralizado

const BASE = '/api'

function getToken() {
  return localStorage.getItem('sp_token')
}

async function request(path, options = {}) {
  const token = getToken()
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  }
  const res = await fetch(`${BASE}${path}`, { ...options, headers })
  if (res.status === 401) {
    localStorage.removeItem('sp_token')
    localStorage.removeItem('sp_user')
    window.location.href = '/login'
    return
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Error desconocido' }))
    const detail = err.detail
    const message = typeof detail === 'string' ? detail
      : detail?.message ? `${detail.message}${detail.blockers?.length ? ': ' + detail.blockers.join(' · ') : ''}`
      : `Error ${res.status}`
    throw new Error(message)
  }
  if (res.status === 204) return null
  return res.json()
}

// ─── Auth ─────────────────────────────────────────────────
export const auth = {
  login:    (data) => request('/auth/login', { method: 'POST', body: JSON.stringify(data) }),
  register: (data) => request('/auth/register', { method: 'POST', body: JSON.stringify(data) }),
  me:       ()     => request('/auth/me'),
}

// ─── Projects ─────────────────────────────────────────────
export const projects = {
  list:      ()        => request('/projects/'),
  get:       (id)      => request(`/projects/${id}`),
  create:    (data)    => request('/projects/', { method: 'POST', body: JSON.stringify(data) }),
  update:    (id, d)   => request(`/projects/${id}`, { method: 'PATCH', body: JSON.stringify(d) }),
  delete:    (id)      => request(`/projects/${id}`, { method: 'DELETE' }),
  dashboard: (id)      => request(`/projects/${id}/dashboard`),
}

// ─── Vulnerabilities ──────────────────────────────────────
export const vulns = {
  list:   (params = {}) => request('/vulnerabilities/?' + new URLSearchParams(params)),
  get:    (id)          => request(`/vulnerabilities/${id}`),
  create: (data)        => request('/vulnerabilities/', { method: 'POST', body: JSON.stringify(data) }),
  update: (id, d)       => request(`/vulnerabilities/${id}`, { method: 'PATCH', body: JSON.stringify(d) }),
  delete: (id)          => request(`/vulnerabilities/${id}`, { method: 'DELETE' }),
  riskSummary: (params = {}) => request('/vulnerabilities/risk-summary?' + new URLSearchParams(params)),
}

// ─── Scans ────────────────────────────────────────────────
export const scans = {
  list:   (params = {}) => request('/scans/?' + new URLSearchParams(params)),
  create: (data)        => request('/scans/', { method: 'POST', body: JSON.stringify(data) }),
  update: (id, d)       => request(`/scans/${id}`, { method: 'PATCH', body: JSON.stringify(d) }),
  delete: (id)          => request(`/scans/${id}`, { method: 'DELETE' }),
}

// ─── Breach ───────────────────────────────────────────────
export const breach = {
  query:   (data)        => request('/breach/query', { method: 'POST', body: JSON.stringify(data) }),
  history: (params = {}) => request('/breach/history?' + new URLSearchParams(params)),
  delete:  (id)          => request(`/breach/${id}`, { method: 'DELETE' }),
}

// ─── Alerts ───────────────────────────────────────────────
export const alerts = {
  list:   (params = {}) => request('/alerts/?' + new URLSearchParams(params)),
  create: (data)        => request('/alerts/', { method: 'POST', body: JSON.stringify(data) }),
  update: (id, d)       => request(`/alerts/${id}`, { method: 'PATCH', body: JSON.stringify(d) }),
  delete: (id)          => request(`/alerts/${id}`, { method: 'DELETE' }),
}

// ─── Notes ────────────────────────────────────────────────
export const notes = {
  list:   (params = {}) => request('/notes/?' + new URLSearchParams(params)),
  create: (data)        => request('/notes/', { method: 'POST', body: JSON.stringify(data) }),
  update: (id, d)       => request(`/notes/${id}`, { method: 'PATCH', body: JSON.stringify(d) }),
  delete: (id)          => request(`/notes/${id}`, { method: 'DELETE' }),
}

export const actionPlans = {
  list: (project_id) => request('/action-plans/' + (project_id ? `?project_id=${project_id}` : '')),
  templates: () => request('/action-plans/templates'),
  get: (id) => request(`/action-plans/${id}`),
  create: (data) => request('/action-plans/', { method:'POST', body:JSON.stringify(data) }),
  update: (id, data) => request(`/action-plans/${id}`, { method:'PATCH', body:JSON.stringify(data) }),
  approve: (id) => request(`/action-plans/${id}/approve`, { method:'POST' }),
  generateDocument: (id) => request(`/action-plans/${id}/generate-document`, { method:'POST' }),
  addItem: (id, data) => request(`/action-plans/${id}/items`, { method:'POST', body:JSON.stringify(data) }),
  seed: (id, template_id) => request(`/action-plans/${id}/seed?template_id=${encodeURIComponent(template_id)}`, { method:'POST' }),
  updateItem: (id, data) => request(`/action-plans/items/${id}`, { method:'PATCH', body:JSON.stringify(data) }),
  addDocument: (id, data) => request(`/action-plans/${id}/documents`, { method:'POST', body:JSON.stringify(data) }),
  updateDocument: (id, data) => request(`/action-plans/documents/${id}`, { method:'PATCH', body:JSON.stringify(data) }),
  versions: (id) => request(`/action-plans/documents/${id}/versions`),
  delete: (id) => request(`/action-plans/${id}`, { method:'DELETE' }),
  deleteItem: (id) => request(`/action-plans/items/${id}`, { method:'DELETE' }),
  attach: (id, data) => request(`/action-plans/${id}/attachments`, { method:'POST', body:JSON.stringify(data) }),
}

// ─── Assets ───────────────────────────────────────────────
export const assets = {
  list:   (params = {}) => request('/assets/?' + new URLSearchParams(params)),
  create: (data)        => request('/assets/', { method: 'POST', body: JSON.stringify(data) }),
  update: (id, d)       => request(`/assets/${id}`, { method: 'PATCH', body: JSON.stringify(d) }),
  delete: (id)          => request(`/assets/${id}`, { method: 'DELETE' }),
}

export const evidence = {
  list:   (params = {}) => request('/roe/evidence?' + new URLSearchParams(params)),
  create: (data)        => request('/roe/evidence', { method: 'POST', body: JSON.stringify(data) }),
  get:    (id)          => request(`/roe/evidence/${id}`),
  delete: (id)          => request(`/roe/evidence/${id}`, { method: 'DELETE' }),
}

export const tools = {
  exploitSuggest: (data) => request('/tools/exploit-suggest', { method: 'POST', body: JSON.stringify(data) }),
}

// ─── Proof Engine ────────────────────────────────────────
export const proof = {
  levels:  () => request('/proof/levels'),
  recipes: () => request('/proof/recipes'),
  list:    (params = {}) => request('/proof/?' + new URLSearchParams(params)),
  summary: (params = {}) => request('/proof/summary?' + new URLSearchParams(params)),
  get:     (id) => request(`/proof/${id}`),
  create:  (data) => request('/proof/', { method: 'POST', body: JSON.stringify(data) }),
  update:  (id, data) => request(`/proof/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),
  delete:  (id) => request(`/proof/${id}`, { method: 'DELETE' }),
  addStep: (id, data) => request(`/proof/${id}/steps`, { method: 'POST', body: JSON.stringify(data) }),
  addArtifact: (id, data) => request(`/proof/${id}/artifacts`, { method: 'POST', body: JSON.stringify(data) }),
  artifact: (id, artifactId) => request(`/proof/${id}/artifacts/${artifactId}`),
  execute: (id, recipeId) => request(`/proof/${id}/execute`, { method: 'POST', body: JSON.stringify({ recipe_id: recipeId }) }),
}

// ─── AI ───────────────────────────────────────────────────
export const ai = {
  providerInfo: () => request('/ai/provider-info'),
  chat: async (messages, context, onChunk, complexity = 'simple') => {
    const token = getToken()
    const res = await fetch(`${BASE}/ai/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ messages, context, complexity }),
    })
    if (!res.ok) throw new Error('Error en IA')
    const reader = res.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      const lines = buffer.split('\n')
      buffer = lines.pop()
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          const chunk = line.slice(6)
          if (chunk !== '[DONE]') onChunk(chunk)
        }
      }
    }
  },
  analyzeVuln:    (data) => request('/ai/analyze-vulnerability', { method: 'POST', body: JSON.stringify(data) }),
  suggestRisk:     (data) => request('/ai/suggest-risk', { method: 'POST', body: JSON.stringify(data) }),
  suggestRiskLinks:(data) => request('/ai/suggest-risk-links', { method: 'POST', body: JSON.stringify(data) }),
  pentestPlan:     (data) => request('/ai/pentest-plan', { method: 'POST', body: JSON.stringify(data) }),
  generateReport: (data) => request('/ai/generate-report', { method: 'POST', body: JSON.stringify(data) }),
}

export const audit = {
  plan: (data) => request('/audit/plan', { method: 'POST', body: JSON.stringify(data) }),
  bootstrap: (data) => request('/audit/bootstrap', { method: 'POST', body: JSON.stringify(data) }),
  projectPlan: (projectId) => request(`/audit/project/${projectId}`),
}

export const roe = {
  get:       (projectId) => request(`/roe/roe/${projectId}`),
  save:      (data) => request('/roe/roe', { method: 'POST', body: JSON.stringify(data) }),
  readiness: (projectId) => request(`/roe/roe/${projectId}/readiness`),
  toolPolicy: (projectId, data) => request(`/roe/roe/${projectId}/tool-policy`, { method: 'POST', body: JSON.stringify(data) }),
  retests:   (params = {}) => request('/roe/retests?' + new URLSearchParams(params)),
  createRetest: (data) => request('/roe/retests', { method: 'POST', body: JSON.stringify(data) }),
  updateRetest: (id, data) => request(`/roe/retests/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),
}

export const frameworks = {
  attackChain: (data) => request('/frameworks/attack-chain', { method: 'POST', body: JSON.stringify(data) }),
  info: (framework = 'all') => request(`/frameworks/info/${framework}`),
  guide: (framework = 'cis') => request(`/frameworks/guide/${framework}`),
  policy: (data) => request('/frameworks/policy', { method: 'POST', body: JSON.stringify(data) }),
  projectCompliance: (projectId, framework = 'cis') => request(`/frameworks/project/${projectId}/compliance?` + new URLSearchParams({ framework })),
}

export const governance = {
  dossier: (projectId) => request(`/governance/projects/${projectId}/dossier`),
  policies: (projectId) => request(`/governance/projects/${projectId}/policies`),
  savePolicy: (projectId,data) => request(`/governance/projects/${projectId}/policies`,{method:'POST',body:JSON.stringify(data)}),
  updatePolicy: (id,data) => request(`/governance/policies/${id}`,{method:'PATCH',body:JSON.stringify(data)}),
  policyVersions: (id) => request(`/governance/policies/${id}/versions`),
  bootstrapSoa: (projectId,data) => request(`/governance/projects/${projectId}/soa`,{method:'POST',body:JSON.stringify(data)}),
  soa: (projectId,framework='iso27001') => request(`/governance/projects/${projectId}/soa?framework=${encodeURIComponent(framework)}`),
  updateSoa: (id,data) => request(`/governance/soa/${id}`,{method:'PATCH',body:JSON.stringify(data)}),
  quickRisk: (projectId,data) => request(`/governance/projects/${projectId}/quick-risk`,{method:'POST',body:JSON.stringify(data)}),
  latestQuickRisk: (projectId) => request(`/governance/projects/${projectId}/quick-risk/latest`),
  applyQuickRisk: (id,data={}) => request(`/governance/quick-risk/${id}/apply`,{method:'POST',body:JSON.stringify(data)}),
}

export const securityProgram = {
  create: (data) => request('/security-program/', { method:'POST', body:JSON.stringify(data) }),
  get: (projectId) => request(`/security-program/project/${projectId}`),
  updateTask: (id,data) => request(`/security-program/tasks/${id}`, { method:'PATCH', body:JSON.stringify(data) }),
  refresh: (id) => request(`/security-program/${id}/refresh`, { method:'POST' }),
  glossary: () => request('/security-program/glossary/all'),
  risks: (projectId) => request(`/security-program/project/${projectId}/risks`),
  createRisk: (projectId,data) => request(`/security-program/project/${projectId}/risks`,{method:'POST',body:JSON.stringify(data)}),
  updateRisk: (id,data) => request(`/security-program/risks/${id}`,{method:'PATCH',body:JSON.stringify(data)}),
  deleteRisk: (id) => request(`/security-program/risks/${id}`,{method:'DELETE'}),
}

export const enterprise = {
  list: (projectId,kind) => request(`/enterprise/projects/${projectId}/${kind}`),
  create: (projectId,kind,data) => request(`/enterprise/projects/${projectId}/${kind}`,{method:'POST',body:JSON.stringify(data)}),
  update: (kind,id,data) => request(`/enterprise/${kind}/${id}`,{method:'PATCH',body:JSON.stringify(data)}),
  delete: (kind,id) => request(`/enterprise/${kind}/${id}`,{method:'DELETE'}),
  metrics: (projectId) => request(`/enterprise/projects/${projectId}/metrics/dashboard`),
  riskTrace: (riskId) => request(`/enterprise/risks/${riskId}/traceability`),
  addRiskLink: (riskId,data) => request(`/enterprise/risks/${riskId}/links`,{method:'POST',body:JSON.stringify(data)}),
}

export const automation = {
  presets: () => request('/automation/presets'),
  tools: () => request('/automation/tools'),
  mailConfig: () => request('/automation/mail-config'),
  saveMailConfig: (data) => request('/automation/mail-config', { method: 'PUT', body: JSON.stringify(data) }),
  testMail: (data) => request('/automation/mail-config/test', { method: 'POST', body: JSON.stringify(data) }),
  listJobs: () => request('/automation/jobs'),
  getJob: (id) => request(`/automation/jobs/${id}`),
  createJob: (data) => request('/automation/jobs', { method: 'POST', body: JSON.stringify(data) }),
  updateJob: (id, data) => request(`/automation/jobs/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),
  deleteJob: (id) => request(`/automation/jobs/${id}`, { method: 'DELETE' }),
  runJob: (id) => request(`/automation/jobs/${id}/run`, { method: 'POST' }),
  retestJob: (id) => request(`/automation/jobs/${id}/retest`, { method: 'POST' }),
  analyzeRun: (jobId, runId) => request(`/automation/jobs/${jobId}/runs/${runId}/ai-analysis`, { method: 'POST' }),
  createAIActionPlan: (jobId, runId) => request(`/automation/jobs/${jobId}/runs/${runId}/ai-action-plan`, { method: 'POST' }),
  runs: (id) => request(`/automation/jobs/${id}/runs`),
  downloadPDF: async (jobId, runId, snapshot = false) => {
    const token = getToken()
    const suffix = snapshot ? '?snapshot=true' : ''
    const response = await fetch(`${BASE}/automation/jobs/${jobId}/runs/${runId}/pdf${suffix}`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    if (!response.ok) {
      let message = `No se pudo obtener el PDF (HTTP ${response.status})`
      try { const error = await response.json(); message = error.detail || message } catch (_) {}
      throw new Error(message)
    }
    return response.blob()
  },
}

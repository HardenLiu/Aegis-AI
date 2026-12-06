import client from "./client";

export interface Page<T> { items: T[]; total: number; page: number; page_size: number; }

export const authApi = {
  login: (username: string, password: string) => client.post("/auth/login", { username, password }),
  me: () => client.get("/auth/me"),
  changePassword: (old_password: string, new_password: string) => client.post("/auth/change-password", { old_password, new_password })
};

export const projectApi = {
  list: (params: any) => client.get("/projects", { params }),
  create: (data: any) => client.post("/projects", data),
  get: (id: number) => client.get(`/projects/${id}`),
  update: (id: number, data: any) => client.patch(`/projects/${id}`, data),
  stats: (id: number) => client.get(`/projects/${id}/stats`),
  researchIntelligence: (id: number, mode = "deep") => client.get(`/projects/${id}/research-intelligence`, { params: { mode } })
};

export const assetApi = {
  list: (projectId: number, params: any) => client.get(`/projects/${projectId}/assets`, { params }),
  create: (projectId: number, data: any) => client.post(`/projects/${projectId}/assets`, data),
  update: (projectId: number, id: number, data: any) => client.patch(`/projects/${projectId}/assets/${id}`, data),
  remove: (projectId: number, id: number) => client.delete(`/projects/${projectId}/assets/${id}`),
  authorizations: (projectId: number, id: number) => client.get(`/projects/${projectId}/assets/${id}/authorizations`),
  createAuth: (projectId: number, id: number, data: any) => client.post(`/projects/${projectId}/assets/${id}/authorizations`, data),
  updateAuth: (projectId: number, id: number, authId: number, data: any) => client.patch(`/projects/${projectId}/assets/${id}/authorizations/${authId}`, data),
  get: (id: number) => client.get(`/assets/${id}`),
  auths: (id: number) => client.get(`/assets/${id}/authorizations`),
  createAuthGlobal: (id: number, data: any) => client.post(`/assets/${id}/authorizations`, data)
};

export const taskApi = {
  list: (params: any) => client.get("/scan-tasks", { params }),
  create: (data: any) => client.post("/scan-tasks", data),
  get: (id: number) => client.get(`/scan-tasks/${id}`),
  start: (id: number) => client.post(`/scan-tasks/${id}/start`),
  pause: (id: number) => client.post(`/scan-tasks/${id}/pause`),
  resume: (id: number) => client.post(`/scan-tasks/${id}/resume`),
  cancel: (id: number) => client.post(`/scan-tasks/${id}/cancel`),
  results: (id: number) => client.get(`/scan-tasks/${id}/results`)
};

export const vulnApi = {
  list: (params: any) => client.get("/vulnerabilities", { params }),
  get: (id: number) => client.get(`/vulnerabilities/${id}`),
  update: (id: number, data: any) => client.patch(`/vulnerabilities/${id}`, data),
  evidence: (id: number) => client.get(`/vulnerabilities/${id}/evidence`),
  reviews: (id: number) => client.get(`/vulnerabilities/${id}/reviews`),
  verifications: (id: number) => client.get(`/vulnerabilities/${id}/verifications`),
  verify: (id: number) => client.post(`/vulnerabilities/${id}/verify`),
  buildReproduction: (id: number) => client.post(`/vulnerabilities/${id}/reproduction`),
  getReproduction: (id: number) => client.get(`/vulnerabilities/${id}/reproduction`),
  exportReproduction: (id: number, fmt: string) => client.get(`/vulnerabilities/${id}/reproduction/export`, { params: { fmt } })
};

export const attackSurfaceApi = {
  list: (params: any) => client.get("/attack-surface", { params }),
  metrics: (projectId: number) => client.get("/attack-surface/metrics", { params: { project_id: projectId } }),
  get: (id: number) => client.get(`/attack-surface/${id}`),
  graph: (projectId: number) => client.get("/attack-surface/graph", { params: { project_id: projectId } }),
  buildGraph: (projectId: number) => client.post("/attack-surface/graph/build", null, { params: { project_id: projectId } })
};

export const toolApi = {
  list: () => client.get("/tools"),
  detect: (name: string) => client.post(`/tools/${name}/detect`),
  detectAll: () => client.post("/tools/detect-all"),
  update: (name: string, data: any) => client.patch(`/tools/${name}`, data)
};

export const modelApi = {
  list: () => client.get("/models"),
  create: (data: any) => client.post("/models", data),
  update: (id: number, data: any) => client.patch(`/models/${id}`, data),
  remove: (id: number) => client.delete(`/models/${id}`),
  test: (id: number) => client.post(`/models/${id}/test`)
};

export const agentApi = {
  catalog: () => client.get("/agents/catalog"),
  runs: (params: any) => client.get("/agents/runs", { params }),
  messages: (runId: number) => client.get(`/agents/runs/${runId}/messages`)
};

export const reportApi = {
  list: (params: any) => client.get("/reports", { params }),
  create: (data: any) => client.post("/reports", data),
  get: (id: number) => client.get(`/reports/${id}`),
  export: (id: number, fmt: string) => client.get(`/reports/${id}/export`, { params: { fmt } }),
  remove: (id: number) => client.delete(`/reports/${id}`)
};

export const knowledgeApi = {
  list: (params: any) => client.get("/knowledge", { params }),
  create: (data: any) => client.post("/knowledge", data),
  search: (q: string) => client.get("/knowledge/search", { params: { q } }),
  update: (id: number, data: any) => client.patch(`/knowledge/${id}`, data),
  remove: (id: number) => client.delete(`/knowledge/${id}`)
};

export const evidenceApi = {
  list: (params: any) => client.get("/evidence", { params }),
  get: (id: number) => client.get(`/evidence/${id}`)
};

export const auditApi = {
  list: (params: any) => client.get("/audit-logs", { params })
};

export const settingsApi = {
  get: () => client.get("/settings"),
  set: (key: string, value: string) => client.post("/settings", null, { params: { key, value } })
};

export const policyApi = {
  list: (params: any) => client.get("/scan-policies", { params }),
  create: (data: any) => client.post("/scan-policies", data),
  update: (id: number, data: any) => client.patch(`/scan-policies/${id}`, data)
};

export const dashboardApi = {
  get: () => client.get("/dashboard")
};

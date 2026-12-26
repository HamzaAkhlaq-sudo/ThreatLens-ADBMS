// All HTTP calls to the FastAPI backend go through this file.
import axios from "axios";

const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || "http://localhost:8000",
});

// Before every request: attach the JWT token
api.interceptors.request.use((config) => {
  const token = localStorage.getItem("cs_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// After every response: if the token is invalid/expired, go back to login
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && !error.config.url.includes("/api/auth/login")) {
      localStorage.removeItem("cs_token");
      localStorage.removeItem("cs_user");
      window.location.href = "/login";
    }
    return Promise.reject(error);
  }
);

// Turn any API error into a readable message
export function errorMessage(error) {
  const detail = error?.response?.data?.detail;
  if (Array.isArray(detail)) {
    // Pydantic validation errors: [{loc: [...], msg: "..."}]
    return detail.map((d) => `${d.loc?.slice(-1)[0]}: ${d.msg}`).join(", ");
  }
  if (detail) return detail;
  if (error?.code === "ERR_NETWORK") return "Cannot reach the backend. Is uvicorn running on port 8000?";
  return error?.message || "Something went wrong";
}

// ---------------- endpoint functions ----------------
export const authApi = {
  // demoIp is optional and only accepted when the admin enabled demo_ip_override_enabled
  login: (username, password, demoIp) =>
    api.post("/api/auth/login", demoIp ? { username, password, demo_ip: demoIp } : { username, password }),
  me: () => api.get("/api/auth/me"),
};

export const usersApi = {
  list: () => api.get("/api/users"),
  roles: () => api.get("/api/users/roles"),
  create: (data) => api.post("/api/users", data),
  update: (id, data) => api.put(`/api/users/${id}`, data),
  remove: (id) => api.delete(`/api/users/${id}`),
};

export const logsApi = {
  list: (params) => api.get("/api/logs", { params }),
  get: (id) => api.get(`/api/logs/${id}`),
  create: (data) => api.post("/api/logs", data),
  simulate: (data) => api.post("/api/logs/simulate", data),
  sources: () => api.get("/api/logs/sources"),
};

export const alertsApi = {
  list: (params) => api.get("/api/alerts", { params }),
  get: (id) => api.get(`/api/alerts/${id}`),
  update: (id, data) => api.put(`/api/alerts/${id}`, data),
  assign: (id, userId) => api.post(`/api/alerts/${id}/assign`, { user_id: userId || null }),
};

export const incidentsApi = {
  list: (params) => api.get("/api/incidents", { params }),
  get: (id) => api.get(`/api/incidents/${id}`),
  create: (data) => api.post("/api/incidents", data),
  update: (id, data) => api.put(`/api/incidents/${id}`, data),
};

export const profilesApi = {
  list: (params) => api.get("/api/ip-profiles", { params }),
  get: (ip) => api.get(`/api/ip-profiles/${encodeURIComponent(ip)}`),
  update: (ip, data) => api.put(`/api/ip-profiles/${encodeURIComponent(ip)}`, data),
  rebuild: () => api.post("/api/ip-profiles/rebuild"),
};

export const evidenceApi = {
  list: (incidentId) => api.get(`/api/incidents/${incidentId}/evidence`),
  upload: (incidentId, file, description) => {
    const form = new FormData();                 // files are sent as multipart/form-data, not JSON
    form.append("file", file);
    form.append("description", description);
    return api.post(`/api/incidents/${incidentId}/evidence`, form);
  },
  download: (id) => api.get(`/api/evidence/${id}/download`, { responseType: "blob" }),
  verify: (id) => api.post(`/api/evidence/${id}/verify`),
  remove: (id) => api.delete(`/api/evidence/${id}`),
};

export const playbooksApi = {
  list: (params) => api.get("/api/playbooks", { params }),
  suggested: (incidentId) => api.get(`/api/playbooks/suggested/${incidentId}`),
  create: (data) => api.post("/api/playbooks", data),
  update: (id, data) => api.put(`/api/playbooks/${id}`, data),
  remove: (id) => api.delete(`/api/playbooks/${id}`),
  apply: (incidentId, playbookId) => api.post(`/api/incidents/${incidentId}/playbook`, { playbook_id: playbookId }),
  updateStep: (incidentId, stepNo, data) => api.put(`/api/incidents/${incidentId}/playbook/steps/${stepNo}`, data),
};

export const dashboardApi = {
  stats: () => api.get("/api/dashboard/stats"),
  charts: () => api.get("/api/dashboard/charts"),
};

export const rulesApi = {
  list: () => api.get("/api/rules"),
  update: (id, data) => api.put(`/api/rules/${id}`, data),
  transactionDemo: (id) => api.post(`/api/rules/${id}/transaction-demo`),
  suspiciousIps: () => api.get("/api/suspicious-ips"),
  addSuspiciousIp: (data) => api.post("/api/suspicious-ips", data),
  deleteSuspiciousIp: (id) => api.delete(`/api/suspicious-ips/${id}`),
  settings: () => api.get("/api/settings"),
  updateSetting: (key, value) => api.put(`/api/settings/${key}`, { setting_value: value }),
};

export const auditApi = {
  list: (params) => api.get("/api/audit-logs", { params }),
};

export default api;

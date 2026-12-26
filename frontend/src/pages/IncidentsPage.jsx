import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import useFetch from "../hooks/useFetch.js";
import { alertsApi, errorMessage, incidentsApi, usersApi } from "../services/api.js";
import { formatDate } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import { SeverityBadge, StatusBadge } from "../components/Badge.jsx";
import { EmptyState, ErrorMessage, Loading } from "../components/States.jsx";
import { useAuth } from "../hooks/useAuth.jsx";

const STATUSES = ["open", "investigating", "contained", "resolved", "closed"];
const emptyForm = { title: "", description: "", severity: "high", alert_ids: [], assigned_to: "" };

export default function IncidentsPage() {
  const navigate = useNavigate();
  const { user, isAdmin } = useAuth();
  const [statusFilter, setStatusFilter] = useState("");
  const { data, loading, error, reload } = useFetch(
    () => incidentsApi.list(statusFilter ? { status: statusFilter } : {}), [statusFilter]);

  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState(emptyForm);
  const [formError, setFormError] = useState("");
  const [alerts, setAlerts] = useState([]);
  const [users, setUsers] = useState([]);

  async function openForm() {
    setShowForm(!showForm);
    if (!alerts.length) {
      const [a, u] = await Promise.all([alertsApi.list(), usersApi.list()]);
      setAlerts(a.data.filter((x) => x.status === "open" || x.status === "investigating"));
      setUsers(u.data.filter((x) => x.is_active && x.role.name === "analyst"));   // only analysts can be assigned
    }
  }

  function toggleAlert(id) {
    setForm((f) => ({
      ...f,
      alert_ids: f.alert_ids.includes(id) ? f.alert_ids.filter((x) => x !== id) : [...f.alert_ids, id],
    }));
  }

  async function submit(e) {
    e.preventDefault();
    setFormError("");
    if (form.alert_ids.length === 0) return setFormError("Select at least one alert.");
    try {
      const { data: created } = await incidentsApi.create({ ...form, assigned_to: form.assigned_to || null });
      navigate(`/incidents/${created.id}`);
    } catch (err) {
      setFormError(errorMessage(err));
    }
  }

  const set = (e) => setForm({ ...form, [e.target.name]: e.target.value });

  return (
    <div className="space-y-6">
      <PageHeader title="Incident Management" subtitle="Incidents reference alerts and embed notes and history">
        <select className="input w-44" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
          <option value="">All statuses</option>
          {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <button className="btn-primary" onClick={openForm}>{showForm ? "Close form" : "New incident"}</button>
      </PageHeader>

      {showForm && (
        <form onSubmit={submit} className="card space-y-4">
          <ErrorMessage message={formError} />
          <div className="grid gap-4 md:grid-cols-3">
            <div className="md:col-span-2"><label className="label">Title *</label><input name="title" className="input" value={form.title} onChange={set} required minLength={3} /></div>
            <div>
              <label className="label">Severity *</label>
              <select name="severity" className="input" value={form.severity} onChange={set}>
                {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
            <div className="md:col-span-2"><label className="label">Description</label><input name="description" className="input" value={form.description} onChange={set} /></div>
            <div>
              <label className="label">Assign to</label>
              {isAdmin ? (
                <select name="assigned_to" className="input" value={form.assigned_to} onChange={set}>
                  <option value="">(unassigned)</option>
                  {users.map((u) => <option key={u.id} value={u.id}>{u.full_name} ({u.username})</option>)}
                </select>
              ) : (
                // analysts can only take the incident themselves
                <label className="flex items-center gap-2 py-2 text-sm text-slate-300">
                  <input type="checkbox" checked={form.assigned_to === user.id}
                    onChange={(e) => setForm({ ...form, assigned_to: e.target.checked ? user.id : "" })} />
                  Assign to me
                </label>
              )}
            </div>
          </div>
          <div>
            <label className="label">Related alerts * (open / investigating)</label>
            <div className="max-h-56 space-y-1 overflow-y-auto rounded-lg border border-slate-800 p-2">
              {alerts.length === 0 && <p className="text-sm text-slate-500">No open alerts.</p>}
              {alerts.map((a) => (
                <label key={a.id} className="flex cursor-pointer items-center gap-3 rounded px-2 py-1 text-sm hover:bg-slate-800">
                  <input type="checkbox" checked={form.alert_ids.includes(a.id)} onChange={() => toggleAlert(a.id)} />
                  <SeverityBadge value={a.severity} />
                  <span>{a.title}</span>
                  <span className="font-mono text-xs text-slate-400">{a.source_ip}</span>
                </label>
              ))}
            </div>
          </div>
          <button className="btn-primary">Create incident</button>
        </form>
      )}

      <ErrorMessage message={error} onRetry={reload} />
      <div className="card">
        {loading ? <Loading /> : !data?.length ? <EmptyState text="No incidents yet. Create one from an alert." /> : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Alerts</th><th>Notes</th><th>Assigned to</th><th>Created</th></tr></thead>
              <tbody>
                {data.map((i) => (
                  <tr key={i.id}>
                    <td><Link to={`/incidents/${i.id}`} className="font-medium text-cyan-300 hover:underline">{i.title}</Link></td>
                    <td><SeverityBadge value={i.severity} /></td>
                    <td><StatusBadge value={i.status} /></td>
                    <td>{i.alert_count}</td>
                    <td>{i.note_count}</td>
                    <td>{i.assignee?.username || <span className="text-slate-500">unassigned</span>}</td>
                    <td className="whitespace-nowrap text-slate-400">{formatDate(i.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}


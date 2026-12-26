import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { errorMessage, logsApi } from "../services/api.js";
import { formatDate, label } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import { SeverityBadge, StatusBadge } from "../components/Badge.jsx";
import { EmptyState, ErrorMessage, Loading, SuccessMessage } from "../components/States.jsx";

const EVENT_TYPES = ["login_failed", "login_success", "logout", "password_change", "account_locked", "port_scan", "file_access"];
const emptyFilters = { search: "", ip_address: "", username: "", event_type: "", status: "", start: "", end: "" };
const emptyForm = { ip_address: "", username: "", event_type: "login_failed", status: "failure", description: "", source_id: "" };

export default function LogsPage() {
  const [searchParams] = useSearchParams();
  const [filters, setFilters] = useState({ ...emptyFilters, ip_address: searchParams.get("ip") || "" });
  const [applied, setApplied] = useState(filters);
  const [page, setPage] = useState(1);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [sources, setSources] = useState([]);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState(emptyForm);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState(null);

  async function load() {
    setLoading(true);
    setError("");
    try {
      // send only filled filters; convert local date/time to ISO for the API
      const params = { page, page_size: 25 };
      Object.entries(applied).forEach(([k, v]) => {
        if (v) params[k] = k === "start" || k === "end" ? new Date(v).toISOString() : v;
      });
      const { data } = await logsApi.list(params);
      setResult(data);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, [applied, page]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { logsApi.sources().then((r) => setSources(r.data)).catch(() => {}); }, []);

  function applyFilters(e) {
    e.preventDefault();
    setPage(1);
    setApplied(filters);
  }

  function describeAlerts(alerts) {
    if (!alerts?.length) return "No alert generated.";
    return "Detection: " + alerts.map((a) => `${a.rule_code} alert ${a.action} (${a.source_ip})`).join(", ");
  }

  async function submitLog(e) {
    e.preventDefault();
    setBusy(true);
    setMessage("");
    setError("");
    try {
      const payload = { ...form, source_id: form.source_id || null, username: form.username || null };
      const { data } = await logsApi.create(payload);
      setMessage(`Event saved. ${describeAlerts(data.alerts)}`);
      setForm(emptyForm);
      load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function simulate(scenario) {
    setBusy(true);
    setMessage("");
    setError("");
    try {
      const counts = { brute_force: 6, multi_username: 6, suspicious_ip: 1, normal: 10 };
      const { data } = await logsApi.simulate({ scenario, count: counts[scenario] });
      setMessage(`Simulated ${data.events_created} "${label(scenario)}" events. ${describeAlerts(data.alerts)}`);
      setPage(1);
      load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  async function openDetail(id) {
    try {
      const { data } = await logsApi.get(id);
      setSelected(data);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  const totalPages = result ? Math.max(1, Math.ceil(result.total / result.page_size)) : 1;
  const set = (setter) => (e) => setter((prev) => ({ ...prev, [e.target.name]: e.target.value }));

  return (
    <div className="space-y-6">
      <PageHeader title="Security Logs" subtitle="Events stored in the MongoDB collection security_events">
        <button className="btn-primary" onClick={() => setShowForm(!showForm)}>{showForm ? "Close form" : "Add log"}</button>
      </PageHeader>

      {/* ---------- Simulator ---------- */}
      <div className="card">
        <h3 className="mb-3 text-sm font-semibold text-slate-300">Generate simulated events (runs the detection engine)</h3>
        <div className="flex flex-wrap gap-2">
          <button className="btn-danger" disabled={busy} onClick={() => simulate("brute_force")}>Brute force (6 failed logins)</button>
          <button className="btn-secondary" disabled={busy} onClick={() => simulate("multi_username")}>Multiple usernames (6)</button>
          <button className="btn-secondary" disabled={busy} onClick={() => simulate("suspicious_ip")}>Login from suspicious IP</button>
          <button className="btn-secondary" disabled={busy} onClick={() => simulate("normal")}>Normal traffic (10)</button>
        </div>
      </div>

      <SuccessMessage message={message} />
      <ErrorMessage message={error} />

      {/* ---------- Add log form ---------- */}
      {showForm && (
        <form onSubmit={submitLog} className="card grid gap-4 md:grid-cols-3">
          <div><label className="label">IP address *</label><input name="ip_address" className="input" value={form.ip_address} onChange={set(setForm)} placeholder="203.0.113.10" required /></div>
          <div><label className="label">Username</label><input name="username" className="input" value={form.username} onChange={set(setForm)} placeholder="admin" /></div>
          <div>
            <label className="label">Event type *</label>
            <select name="event_type" className="input" value={form.event_type} onChange={set(setForm)}>
              {EVENT_TYPES.map((t) => <option key={t} value={t}>{label(t)}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Status *</label>
            <select name="status" className="input" value={form.status} onChange={set(setForm)}>
              <option value="failure">failure</option>
              <option value="success">success</option>
            </select>
          </div>
          <div>
            <label className="label">Log source</label>
            <select name="source_id" className="input" value={form.source_id} onChange={set(setForm)}>
              <option value="">(none)</option>
              {sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </div>
          <div><label className="label">Description *</label><input name="description" className="input" value={form.description} onChange={set(setForm)} placeholder="Invalid password" required minLength={3} /></div>
          <div className="md:col-span-3"><button className="btn-primary" disabled={busy}>Save event</button></div>
        </form>
      )}

      {/* ---------- Filters ---------- */}
      <form onSubmit={applyFilters} className="card grid gap-3 md:grid-cols-4 lg:grid-cols-8">
        <input name="search" className="input lg:col-span-2" placeholder="Search text..." value={filters.search} onChange={set(setFilters)} />
        <input name="ip_address" className="input" placeholder="IP address" value={filters.ip_address} onChange={set(setFilters)} />
        <input name="username" className="input" placeholder="Username" value={filters.username} onChange={set(setFilters)} />
        <select name="event_type" className="input" value={filters.event_type} onChange={set(setFilters)}>
          <option value="">All event types</option>
          {EVENT_TYPES.map((t) => <option key={t} value={t}>{label(t)}</option>)}
        </select>
        <select name="status" className="input" value={filters.status} onChange={set(setFilters)}>
          <option value="">Any status</option>
          <option value="success">success</option>
          <option value="failure">failure</option>
        </select>
        <input type="datetime-local" name="start" className="input" title="From" value={filters.start} onChange={set(setFilters)} />
        <input type="datetime-local" name="end" className="input" title="To" value={filters.end} onChange={set(setFilters)} />
        <div className="flex gap-2 md:col-span-4 lg:col-span-8">
          <button className="btn-primary">Apply filters</button>
          <button type="button" className="btn-secondary" onClick={() => { setFilters(emptyFilters); setApplied(emptyFilters); setPage(1); }}>Clear</button>
        </div>
      </form>

      {/* ---------- Table ---------- */}
      <div className="card">
        {loading ? <Loading /> : !result || result.items.length === 0 ? <EmptyState text="No events match these filters." /> : (
          <>
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>Timestamp</th><th>IP address</th><th>Username</th><th>Event type</th><th>Status</th><th>Description</th></tr></thead>
                <tbody>
                  {result.items.map((e) => (
                    <tr key={e.id} className="cursor-pointer" onClick={() => openDetail(e.id)}>
                      <td className="whitespace-nowrap text-slate-400">{formatDate(e.timestamp)}</td>
                      <td className="font-mono">{e.ip_address}</td>
                      <td>{e.username || "-"}</td>
                      <td className="capitalize">{label(e.event_type)}</td>
                      <td><StatusBadge value={e.status} /></td>
                      <td className="max-w-xs truncate text-slate-400">{e.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-4 flex items-center justify-between text-sm text-slate-400">
              <span>{result.total} events · page {page} of {totalPages}</span>
              <div className="flex gap-2">
                <button className="btn-secondary py-1" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
                <button className="btn-secondary py-1" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>Next</button>
              </div>
            </div>
          </>
        )}
      </div>

      {/* ---------- Detail panel ---------- */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onClick={() => setSelected(null)}>
          <div className="card max-h-[85vh] w-full max-w-2xl overflow-y-auto bg-slate-900" onClick={(e) => e.stopPropagation()}>
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-lg font-semibold text-white">Event details</h3>
              <button className="btn-secondary py-1" onClick={() => setSelected(null)}>Close</button>
            </div>
            <dl className="grid grid-cols-3 gap-2 text-sm">
              <dt className="text-slate-400">ID</dt><dd className="col-span-2 font-mono text-xs">{selected.id}</dd>
              <dt className="text-slate-400">Timestamp</dt><dd className="col-span-2">{formatDate(selected.timestamp)}</dd>
              <dt className="text-slate-400">IP / user</dt><dd className="col-span-2 font-mono">{selected.ip_address} / {selected.username || "-"}</dd>
              <dt className="text-slate-400">Event</dt><dd className="col-span-2">{label(selected.event_type)} <StatusBadge value={selected.status} /></dd>
              <dt className="text-slate-400">Description</dt><dd className="col-span-2">{selected.description}</dd>
              <dt className="text-slate-400">Log source ($lookup)</dt><dd className="col-span-2">{selected.source ? `${selected.source.name} (${selected.source.source_type})` : "-"}</dd>
            </dl>
            <p className="label mt-4">Nested metadata</p>
            <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 text-xs text-slate-300">{JSON.stringify(selected.metadata, null, 2)}</pre>
            <p className="label mt-4">Alerts that reference this event</p>
            {selected.alerts?.length ? (
              <ul className="space-y-1 text-sm">
                {selected.alerts.map((a) => (
                  <li key={a.id}><Link className="text-cyan-400 hover:underline" to={`/alerts/${a.id}`}>{a.title}</Link> <SeverityBadge value={a.severity} /> <StatusBadge value={a.status} /></li>
                ))}
              </ul>
            ) : <p className="text-sm text-slate-500">None</p>}
          </div>
        </div>
      )}
    </div>
  );
}

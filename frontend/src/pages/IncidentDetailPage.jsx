import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import useFetch from "../hooks/useFetch.js";
import { errorMessage, incidentsApi, usersApi } from "../services/api.js";
import { formatDate, label } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import { SeverityBadge, StatusBadge } from "../components/Badge.jsx";
import { ErrorMessage, Loading, SuccessMessage } from "../components/States.jsx";
import AssigneeControl from "../components/AssigneeControl.jsx";
import EvidenceSection from "../components/EvidenceSection.jsx";
import PlaybookSection from "../components/PlaybookSection.jsx";

const STATUSES = ["open", "investigating", "contained", "resolved", "closed"];

export default function IncidentDetailPage() {
  const { id } = useParams();
  const { data: incident, loading, error, setData, refresh } = useFetch(() => incidentsApi.get(id), [id]);
  const { data: users } = useFetch(() => usersApi.list());
  const [note, setNote] = useState("");
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");

  async function update(payload, successText) {
    setMessage("");
    setActionError("");
    try {
      const { data } = await incidentsApi.update(id, payload);
      setData(data);
      setMessage(successText);
      return true;
    } catch (err) {
      setActionError(errorMessage(err));
      return false;
    }
  }

  async function addNote(e) {
    e.preventDefault();
    if (await update({ note }, "Note added")) setNote("");
  }

  if (loading) return <Loading />;
  if (error) return <ErrorMessage message={error} />;

  return (
    <div className="space-y-6">
      <PageHeader title={incident.title} subtitle={`Incident ${incident.id} · created by ${incident.creator?.username || "-"} on ${formatDate(incident.created_at)}`}>
        <Link to="/incidents" className="btn-secondary">Back to incidents</Link>
      </PageHeader>

      <SuccessMessage message={message} />
      <ErrorMessage message={actionError} />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card space-y-3 lg:col-span-2">
          <div className="flex gap-2"><SeverityBadge value={incident.severity} /><StatusBadge value={incident.status} /></div>
          <p className="text-sm text-slate-300">{incident.description || "No description."}</p>

          <h3 className="pt-3 text-sm font-semibold text-slate-300">Related alerts ($lookup on alert_ids)</h3>
          <ul className="space-y-2">
            {incident.alerts.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 p-2 text-sm">
                <SeverityBadge value={a.severity} />
                <Link to={`/alerts/${a.id}`} className="text-cyan-300 hover:underline">{a.title}</Link>
                <Link to={`/profiles/${a.source_ip}`} className="font-mono text-xs text-slate-400 hover:text-cyan-300">{a.source_ip}</Link>
                <StatusBadge value={a.status} />
              </li>
            ))}
          </ul>
        </div>

        <div className="card space-y-4">
          <div>
            <label className="label">Status</label>
            <select className="input" value={incident.status} onChange={(e) => update({ status: e.target.value }, "Status updated")}>
              {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Severity</label>
            <select className="input" value={incident.severity} onChange={(e) => update({ severity: e.target.value }, "Severity updated")}>
              {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Assigned analyst</label>
            <AssigneeControl assignee={incident.assignee} users={users} itemName="incident"
              onAssign={(uid) => update({ assigned_to: uid }, "Assignment updated")}
              onUnassign={() => update({ unassign: true }, "Incident unassigned")} />
          </div>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <PlaybookSection incident={incident} onChange={setData} />
        <EvidenceSection incidentId={incident.id} onChange={refresh} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="card space-y-4">
          <h3 className="text-sm font-semibold text-slate-300">Investigation notes (embedded array)</h3>
          <form onSubmit={addNote} className="space-y-2">
            <textarea className="input min-h-20" placeholder="Write an investigation note..." value={note} onChange={(e) => setNote(e.target.value)} required />
            <button className="btn-primary">Add note</button>
          </form>
          <ul className="space-y-3">
            {[...incident.notes].reverse().map((n, i) => (
              <li key={i} className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
                <p className="text-sm text-slate-200">{n.text}</p>
                <p className="mt-1 text-xs text-slate-500">{n.author} · {formatDate(n.created_at)}</p>
              </li>
            ))}
            {incident.notes.length === 0 && <p className="text-sm text-slate-500">No notes yet.</p>}
          </ul>
        </div>

        <div className="card">
          <h3 className="mb-4 text-sm font-semibold text-slate-300">Incident history (embedded array)</h3>
          <ol className="relative space-y-4 border-l border-slate-700 pl-5">
            {[...incident.history].reverse().map((h, i) => (
              <li key={i}>
                <span className="absolute -left-1.5 mt-1.5 h-3 w-3 rounded-full bg-cyan-500" />
                <p className="text-sm capitalize text-slate-200">{label(h.action)}</p>
                <p className="text-xs text-slate-400">{h.details}</p>
                <p className="text-xs text-slate-500">{h.by} · {formatDate(h.at)}</p>
              </li>
            ))}
          </ol>
        </div>
      </div>
    </div>
  );
}

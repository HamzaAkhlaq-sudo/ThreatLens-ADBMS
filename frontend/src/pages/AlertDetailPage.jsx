import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import useFetch from "../hooks/useFetch.js";
import { alertsApi, errorMessage, incidentsApi, usersApi } from "../services/api.js";
import { formatDate, label } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import { SeverityBadge, StatusBadge } from "../components/Badge.jsx";
import { ErrorMessage, Loading, SuccessMessage } from "../components/States.jsx";
import AssigneeControl from "../components/AssigneeControl.jsx";
import { useAuth } from "../hooks/useAuth.jsx";

export default function AlertDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { user, isAdmin } = useAuth();
  const { data: alert, loading, error, setData } = useFetch(() => alertsApi.get(id), [id]);
  const { data: users } = useFetch(() => usersApi.list());
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");
  const [incidentTitle, setIncidentTitle] = useState("");

  // run an API call that returns the updated alert
  async function run(action, successText) {
    setMessage("");
    setActionError("");
    try {
      const { data } = await action();
      setData(data);
      setMessage(successText);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function createIncident(e) {
    e.preventDefault();
    setActionError("");
    try {
      const { data } = await incidentsApi.create({
        title: incidentTitle || `${alert.title} - ${alert.source_ip}`,
        description: alert.reason,
        severity: alert.severity,
        alert_ids: [alert.id],
        // admins copy the alert's analyst; an analyst may only assign the incident to themselves
        assigned_to: isAdmin ? alert.assignee?.id || null : alert.assignee?.id === user.id ? user.id : null,
      });
      navigate(`/incidents/${data.id}`);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  if (loading) return <Loading />;
  if (error) return <ErrorMessage message={error} />;

  return (
    <div className="space-y-6">
      <PageHeader title={alert.title} subtitle={`${alert.rule_code} · alert id ${alert.id}`}>
        <Link to="/alerts" className="btn-secondary">Back to alerts</Link>
      </PageHeader>

      <SuccessMessage message={message} />
      <ErrorMessage message={actionError} />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card space-y-3 lg:col-span-2">
          <div className="flex flex-wrap gap-2"><SeverityBadge value={alert.severity} /><StatusBadge value={alert.status} /></div>
          <dl className="grid grid-cols-3 gap-2 text-sm">
            <dt className="text-slate-400">Source IP</dt>
            <dd className="col-span-2"><Link to={`/profiles/${alert.source_ip}`} className="font-mono text-cyan-400 hover:underline">{alert.source_ip}</Link></dd>
            <dt className="text-slate-400">Detection reason</dt><dd className="col-span-2">{alert.reason}</dd>
            <dt className="text-slate-400">Related events</dt><dd className="col-span-2">{alert.event_count}</dd>
            <dt className="text-slate-400">Rule snapshot (embedded)</dt>
            <dd className="col-span-2 text-xs text-slate-300">
              rule_id {alert.detection?.rule_id} · threshold {alert.detection?.threshold} · window {alert.detection?.time_window_seconds}s
            </dd>
            <dt className="text-slate-400">Created</dt><dd className="col-span-2">{formatDate(alert.created_at)}</dd>
            <dt className="text-slate-400">Last updated</dt><dd className="col-span-2">{formatDate(alert.updated_at)}</dd>
            <dt className="text-slate-400">Incidents</dt>
            <dd className="col-span-2">
              {alert.incidents?.length ? alert.incidents.map((i) => (
                <Link key={i.id} to={`/incidents/${i.id}`} className="mr-3 text-cyan-400 hover:underline">{i.title}</Link>
              )) : "-"}
            </dd>
          </dl>
        </div>

        <div className="card space-y-4">
          <div>
            <label className="label">Change status</label>
            <select className="input" value={alert.status}
              onChange={(e) => run(() => alertsApi.update(alert.id, { status: e.target.value }), "Status updated")}>
              {["open", "investigating", "resolved", "false_positive"].map((s) => <option key={s} value={s}>{label(s)}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Assigned analyst</label>
            <AssigneeControl assignee={alert.assignee} users={users} itemName="alert"
              onAssign={(uid) => run(() => alertsApi.assign(alert.id, uid), uid === user.id && !isAdmin ? "You claimed this alert" : "Alert assigned")}
              onUnassign={() => run(() => alertsApi.assign(alert.id, null), "Alert unassigned")} />
          </div>
          <form onSubmit={createIncident} className="space-y-2 border-t border-slate-800 pt-4">
            <label className="label">Create incident from this alert</label>
            <input className="input" placeholder={`${alert.title} - ${alert.source_ip}`} value={incidentTitle} onChange={(e) => setIncidentTitle(e.target.value)} />
            <button className="btn-primary w-full">Create incident</button>
          </form>
        </div>
      </div>

      <div className="card">
        <h3 className="mb-3 text-sm font-semibold text-slate-300">Related security events (joined with $lookup)</h3>
        <div className="overflow-x-auto">
          <table className="table">
            <thead><tr><th>Timestamp</th><th>IP</th><th>Username</th><th>Event</th><th>Status</th><th>Description</th></tr></thead>
            <tbody>
              {alert.events.map((e) => (
                <tr key={e.id}>
                  <td className="whitespace-nowrap text-slate-400">{formatDate(e.timestamp)}</td>
                  <td className="font-mono">{e.ip_address}</td>
                  <td>{e.username || "-"}</td>
                  <td>{label(e.event_type)}</td>
                  <td><StatusBadge value={e.status} /></td>
                  <td className="text-slate-400">{e.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

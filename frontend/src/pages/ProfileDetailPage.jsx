import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import useFetch from "../hooks/useFetch.js";
import { useAuth } from "../hooks/useAuth.jsx";
import { errorMessage, profilesApi, rulesApi } from "../services/api.js";
import { formatDate, label } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import RiskScore from "../components/RiskScore.jsx";
import StatCard from "../components/StatCard.jsx";
import { SeverityBadge, StatusBadge } from "../components/Badge.jsx";
import { EmptyState, ErrorMessage, Loading, SuccessMessage } from "../components/States.jsx";

export default function ProfileDetailPage() {
  const { ip } = useParams();
  const { isAdmin } = useAuth();
  const { data: p, loading, error, setData, refresh } = useFetch(() => profilesApi.get(ip), [ip]);
  const [tags, setTags] = useState("");
  const [note, setNote] = useState("");
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");

  // fill the form when a profile is loaded
  useEffect(() => {
    if (p) {
      setTags(p.tags.join(", "));
      setNote(p.note);
    }
  }, [p]);

  async function run(action, successText) {
    setMessage("");
    setActionError("");
    try {
      await action();
      setMessage(successText);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  function save(e) {
    e.preventDefault();
    const list = tags.split(",").map((t) => t.trim()).filter(Boolean);
    run(async () => setData((await profilesApi.update(ip, { tags: list, note })).data), "Profile saved");
  }

  // the block list is the PostgreSQL table suspicious_ips
  const block = () => run(async () => {
    await rulesApi.addSuspiciousIp({ ip_address: ip, reason: `Risk score ${p.risk_score} (attacker profile)` });
    await refresh();
  }, "IP added to the suspicious list. New logins from it are blocked.");

  const unblock = () => run(async () => {
    await rulesApi.deleteSuspiciousIp(p.blocked.ip_id);
    await refresh();
  }, "IP removed from the suspicious list");

  if (loading) return <Loading />;
  if (error) return <ErrorMessage message={error} />;

  return (
    <div className="space-y-6">
      <PageHeader title={p.id} subtitle={`First seen ${formatDate(p.first_seen)} · last seen ${formatDate(p.last_seen)}`}>
        {isAdmin && (p.blocked
          ? <button className="btn-secondary" onClick={unblock}>Remove from suspicious list</button>
          : <button className="btn-danger" onClick={block}>Add to suspicious list</button>)}
        <Link to="/profiles" className="btn-secondary">Back to profiles</Link>
      </PageHeader>
      <SuccessMessage message={message} />
      <ErrorMessage message={actionError} />

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="card">
          <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">Risk score</p>
          <RiskScore score={p.risk_score} level={p.risk_level} />
          {p.blocked && <p className="mt-2 text-xs text-red-300">On the suspicious list: {p.blocked.reason}</p>}
        </div>
        <StatCard title="Events" value={p.total_events} />
        <StatCard title="Failed logins" value={p.failed_logins} accent="text-red-300" />
        <StatCard title="Successful logins" value={p.successful_logins} accent="text-emerald-300" />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card">
          <h3 className="mb-3 text-sm font-semibold text-slate-300">Usernames attacked</h3>
          {p.targeted_usernames.length === 0 ? <EmptyState text="No failed logins." /> : (
            <div className="flex flex-wrap gap-2">
              {p.targeted_usernames.map((u) => <span key={u} className="rounded bg-slate-800 px-2 py-1 font-mono text-xs">{u}</span>)}
            </div>
          )}
        </div>

        <div className="card">
          <h3 className="mb-3 text-sm font-semibold text-slate-300">Related IPs (same usernames attacked)</h3>
          {p.related_ips.length === 0 ? <EmptyState text="No other risky IP shares a username." /> : (
            <ul className="space-y-3">
              {p.related_ips.map((r) => (
                <li key={r.id} className="text-sm">
                  <div className="flex items-center justify-between">
                    <Link to={`/profiles/${r.id}`} className="font-mono text-cyan-300 hover:underline">{r.id}</Link>
                    <RiskScore score={r.risk_score} level={r.risk_level} />
                  </div>
                  <p className="text-xs text-slate-500">both attacked: {r.shared_usernames.join(", ")}</p>
                </li>
              ))}
            </ul>
          )}
        </div>

        <form onSubmit={save} className="card space-y-3">
          <h3 className="text-sm font-semibold text-slate-300">Analyst notes</h3>
          <div><label className="label" htmlFor="tags">Tags (separate with commas)</label>
            <input id="tags" className="input" placeholder="botnet, ssh" value={tags} onChange={(e) => setTags(e.target.value)} /></div>
          <div><label className="label" htmlFor="note">Note</label>
            <textarea id="note" className="input min-h-20" maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} /></div>
          <button className="btn-primary">Save</button>
        </form>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card">
          <h3 className="mb-3 text-sm font-semibold text-slate-300">Alerts</h3>
          {p.alerts.length === 0 ? <EmptyState text="No alerts." /> : (
            <ul className="space-y-3">
              {p.alerts.map((a) => (
                <li key={a.id} className="space-y-1 text-sm">
                  <Link to={`/alerts/${a.id}`} className="block text-cyan-300 hover:underline">{a.title}</Link>
                  <SeverityBadge value={a.severity} /> <StatusBadge value={a.status} />
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="card lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-300">Newest events</h3>
            <Link to={`/logs?ip=${p.id}`} className="text-xs text-cyan-400 hover:underline">View all</Link>
          </div>
          <div className="overflow-x-auto">
            <table className="table">
              <thead><tr><th>Time</th><th>User</th><th>Event</th><th>Status</th></tr></thead>
              <tbody>
                {p.recent_events.map((e) => (
                  <tr key={e.id}>
                    <td className="whitespace-nowrap text-slate-400">{formatDate(e.timestamp)}</td>
                    <td>{e.username || "-"}</td>
                    <td className="capitalize">{label(e.event_type)}</td>
                    <td><StatusBadge value={e.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

import { useState } from "react";
import { Link } from "react-router-dom";
import useFetch from "../hooks/useFetch.js";
import { useAuth } from "../hooks/useAuth.jsx";
import { errorMessage, profilesApi } from "../services/api.js";
import { formatDate } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import RiskScore from "../components/RiskScore.jsx";
import { SeverityBadge } from "../components/Badge.jsx";
import { EmptyState, ErrorMessage, Loading, SuccessMessage } from "../components/States.jsx";

const LEVELS = ["critical", "high", "medium", "low"];
const PAGE_SIZE = 25;

export default function ProfilesPage() {
  const { isAdmin } = useAuth();
  const [level, setLevel] = useState("");
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("");       // the search text that was submitted
  const [page, setPage] = useState(1);
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");
  const { data, loading, error, reload } = useFetch(
    () => profilesApi.list({ risk_level: level || undefined, search: filter || undefined, page, page_size: PAGE_SIZE }),
    [level, filter, page]);

  async function rebuild() {
    setMessage("");
    setActionError("");
    try {
      const { data: result } = await profilesApi.rebuild();
      setMessage(`${result.profiles} profiles recalculated from all events and alerts`);
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  const pages = Math.max(1, Math.ceil((data?.total || 0) / PAGE_SIZE));

  return (
    <div className="space-y-6">
      <PageHeader title="Attacker Profiles" subtitle="One MongoDB document per IP address, updated with every new event">
        {isAdmin && <button className="btn-secondary" onClick={rebuild}>Rebuild all</button>}
      </PageHeader>
      <SuccessMessage message={message} />
      <ErrorMessage message={actionError || error} onRetry={error ? reload : undefined} />

      {/* the numbers and the table come from one $facet query */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {LEVELS.map((l) => (
          <button key={l} aria-pressed={level === l} onClick={() => { setLevel(level === l ? "" : l); setPage(1); }}
            className={`card flex items-center justify-between hover:border-slate-600 ${level === l ? "border-cyan-500" : ""}`}>
            <SeverityBadge value={l} />
            <span className="text-2xl font-bold text-slate-100">{data?.levels[l] ?? "-"}</span>
          </button>
        ))}
      </div>

      <form className="flex max-w-md gap-2" onSubmit={(e) => { e.preventDefault(); setFilter(search); setPage(1); }}>
        <input className="input" aria-label="IP address" placeholder="IP address starts with..." value={search} onChange={(e) => setSearch(e.target.value)} />
        <button className="btn-primary">Search</button>
      </form>

      <div className="card">
        {loading && !data ? <Loading /> : !data?.items.length ? <EmptyState text="No profiles found." /> : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead><tr><th>IP address</th><th>Risk</th><th>Events</th><th>Failed logins</th><th>Usernames attacked</th><th>Tags</th><th>Last seen</th></tr></thead>
              <tbody>
                {data.items.map((p) => (
                  <tr key={p.id}>
                    <td><Link to={`/profiles/${p.id}`} className="font-mono text-cyan-300 hover:underline">{p.id}</Link></td>
                    <td><RiskScore score={p.risk_score} level={p.risk_level} /></td>
                    <td>{p.total_events}</td>
                    <td>{p.failed_logins}</td>
                    <td>{p.targeted_usernames.length}</td>
                    <td className="text-xs text-slate-400">{p.tags.join(", ") || "-"}</td>
                    <td className="whitespace-nowrap text-slate-400">{formatDate(p.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {pages > 1 && (
          <div className="mt-4 flex items-center justify-end gap-3 text-sm text-slate-400">
            <button className="btn-secondary py-1" disabled={page === 1} onClick={() => setPage(page - 1)}>Previous</button>
            Page {page} of {pages}
            <button className="btn-secondary py-1" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</button>
          </div>
        )}
      </div>
    </div>
  );
}

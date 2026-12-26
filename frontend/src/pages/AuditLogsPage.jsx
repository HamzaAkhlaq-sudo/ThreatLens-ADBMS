import { Fragment, useState } from "react";
import useFetch from "../hooks/useFetch.js";
import { auditApi } from "../services/api.js";
import { formatDate } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import { StatusBadge } from "../components/Badge.jsx";
import { EmptyState, ErrorMessage, Loading } from "../components/States.jsx";

const PAGE_SIZE = 50;

export default function AuditLogsPage() {
  const [filters, setFilters] = useState({ table_name: "", operation: "", source: "" });
  const [page, setPage] = useState(0);
  const [expanded, setExpanded] = useState(null);

  const { data, loading, error, reload } = useFetch(() => {
    const params = { limit: PAGE_SIZE, offset: page * PAGE_SIZE };
    Object.entries(filters).forEach(([k, v]) => { if (v) params[k] = v; });
    return auditApi.list(params);
  }, [JSON.stringify(filters), page]);

  const change = (e) => { setPage(0); setFilters({ ...filters, [e.target.name]: e.target.value }); };
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;

  return (
    <div className="space-y-6">
      <PageHeader title="Audit Logs" subtitle="PostgreSQL table audit_logs">
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </PageHeader>

      <div className="card text-sm text-slate-400">
        <span className="font-semibold text-slate-200">TRIGGER</span> rows are written automatically by PostgreSQL triggers on
        detection_rules, system_settings and suspicious_ips. <span className="font-semibold text-slate-200">BACKEND</span> rows
        are written by FastAPI for MongoDB changes (mongo:users, mongo:alerts, mongo:incidents), because PostgreSQL triggers cannot see MongoDB.
      </div>

      <div className="card grid gap-3 md:grid-cols-3">
        <select name="table_name" className="input" value={filters.table_name} onChange={change}>
          <option value="">All tables / collections</option>
          {data?.tables.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <select name="operation" className="input" value={filters.operation} onChange={change}>
          <option value="">All operations</option>
          {["INSERT", "UPDATE", "DELETE"].map((o) => <option key={o} value={o}>{o}</option>)}
        </select>
        <select name="source" className="input" value={filters.source} onChange={change}>
          <option value="">All sources</option>
          <option value="TRIGGER">TRIGGER (PostgreSQL)</option>
          <option value="BACKEND">BACKEND (MongoDB changes)</option>
        </select>
      </div>

      <ErrorMessage message={error} onRetry={reload} />
      <div className="card">
        {loading ? <Loading /> : !data?.items.length ? <EmptyState text="No audit records." /> : (
          <>
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>#</th><th>Timestamp</th><th>Operation</th><th>Table</th><th>Record ID</th><th>Changed by</th><th>Source</th><th></th></tr></thead>
                <tbody>
                  {data.items.map((row) => (
                    <Fragment key={row.audit_id}>
                      <tr>
                        <td className="text-slate-500">{row.audit_id}</td>
                        <td className="whitespace-nowrap text-slate-400">{formatDate(row.changed_at)}</td>
                        <td><StatusBadge value={row.operation} /></td>
                        <td className="font-mono text-xs">{row.table_name}</td>
                        <td className="max-w-[10rem] truncate font-mono text-xs" title={row.record_id}>{row.record_id}</td>
                        <td>{row.changed_by}</td>
                        <td><span className={`rounded px-2 py-0.5 text-xs ${row.source === "TRIGGER" ? "bg-cyan-500/15 text-cyan-300" : "bg-violet-500/15 text-violet-300"}`}>{row.source}</span></td>
                        <td><button className="text-xs text-cyan-400 hover:underline" onClick={() => setExpanded(expanded === row.audit_id ? null : row.audit_id)}>{expanded === row.audit_id ? "Hide" : "Data"}</button></td>
                      </tr>
                      {expanded === row.audit_id && (
                        <tr>
                          <td colSpan={8}>
                            <div className="grid gap-3 md:grid-cols-2">
                              <div><p className="label">Old data</p><pre className="overflow-x-auto rounded bg-slate-950 p-2 text-xs">{JSON.stringify(row.old_data, null, 2) || "null"}</pre></div>
                              <div><p className="label">New data</p><pre className="overflow-x-auto rounded bg-slate-950 p-2 text-xs">{JSON.stringify(row.new_data, null, 2) || "null"}</pre></div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-4 flex items-center justify-between text-sm text-slate-400">
              <span>{data.total} records · page {page + 1} of {totalPages}</span>
              <div className="flex gap-2">
                <button className="btn-secondary py-1" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
                <button className="btn-secondary py-1" disabled={page + 1 >= totalPages} onClick={() => setPage(page + 1)}>Next</button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

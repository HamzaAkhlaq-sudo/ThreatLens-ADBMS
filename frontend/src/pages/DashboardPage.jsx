import { Link } from "react-router-dom";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import useFetch from "../hooks/useFetch.js";
import { dashboardApi } from "../services/api.js";
import { formatDate, label } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import StatCard from "../components/StatCard.jsx";
import { SeverityBadge, StatusBadge } from "../components/Badge.jsx";
import { EmptyState, ErrorMessage, Loading } from "../components/States.jsx";

const SEVERITY_COLORS = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8" };
const PIE_COLORS = ["#22d3ee", "#a78bfa", "#f97316", "#34d399", "#f43f5e", "#eab308", "#94a3b8"];
const tooltipStyle = { backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: 8, color: "#e2e8f0" };

function ChartCard({ title, children }) {
  return (
    <div className="card">
      <h3 className="mb-4 text-sm font-semibold text-slate-300">{title}</h3>
      <div className="h-64">{children}</div>
    </div>
  );
}

export default function DashboardPage() {
  const stats = useFetch(() => dashboardApi.stats());
  const charts = useFetch(() => dashboardApi.charts());

  function reload() {
    stats.reload();
    charts.reload();
  }

  if (stats.loading && !stats.data) return <Loading text="Loading dashboard..." />;
  if (stats.error) return <ErrorMessage message={stats.error} onRetry={reload} />;

  const s = stats.data;
  const c = charts.data;

  return (
    <div className="space-y-6">
      <PageHeader title="Dashboard" subtitle="Live numbers calculated by MongoDB aggregation pipelines">
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </PageHeader>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard title="Security events" value={s.total_events} hint={`${s.events_last_24h} in last 24h`} />
        <StatCard title="Total alerts" value={s.total_alerts} hint={`${s.open_alerts} open / investigating`} accent="text-orange-300" />
        <StatCard title="Failed logins" value={s.failed_logins} hint={`${s.failed_logins_24h} in last 24h`} accent="text-red-300" />
        <StatCard title="Suspicious IPs" value={s.suspicious_ip_list_count} hint={`${s.flagged_ips} IPs have alerts`} accent="text-violet-300" />
      </div>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        {["critical", "high", "medium", "low"].map((sev) => (
          <div key={sev} className="card flex items-center justify-between">
            <SeverityBadge value={sev} />
            <span className="text-2xl font-bold" style={{ color: SEVERITY_COLORS[sev] }}>{s.alerts_by_severity[sev]}</span>
          </div>
        ))}
        <div className="card col-span-2 flex items-center justify-between lg:col-span-1">
          <span className="text-xs uppercase text-slate-400">Open incidents</span>
          <span className="text-2xl font-bold text-cyan-300">{s.open_incidents}/{s.total_incidents}</span>
        </div>
      </div>

      {charts.error && <ErrorMessage message={charts.error} onRetry={charts.reload} />}
      {c && (
        <div className="grid gap-4 lg:grid-cols-2">
          <ChartCard title="Alert trend (last 7 days)">
            <ResponsiveContainer>
              <AreaChart data={c.alert_trend}>
                <CartesianGrid stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#64748b" fontSize={12} tickFormatter={(d) => d.slice(5)} />
                <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend />
                <Area type="monotone" dataKey="alerts" name="All alerts" stroke="#22d3ee" fill="#22d3ee33" />
                <Area type="monotone" dataKey="high_or_critical" name="High/critical" stroke="#f97316" fill="#f9731633" />
              </AreaChart>
            </ResponsiveContainer>
          </ChartCard>

          <ChartCard title="Logins per day: failed vs successful">
            <ResponsiveContainer>
              <BarChart data={c.login_trend}>
                <CartesianGrid stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#64748b" fontSize={12} tickFormatter={(d) => d.slice(5)} />
                <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#1e293b" }} />
                <Legend />
                <Bar dataKey="failed" name="Failed" fill="#ef4444" radius={[4, 4, 0, 0]} />
                <Bar dataKey="success" name="Successful" fill="#34d399" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>

          <ChartCard title="Alerts by severity">
            <ResponsiveContainer>
              <BarChart data={c.alerts_by_severity}>
                <CartesianGrid stroke="#1e293b" />
                <XAxis dataKey="severity" stroke="#64748b" fontSize={12} />
                <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#1e293b" }} />
                <Bar dataKey="count" name="Alerts" radius={[4, 4, 0, 0]}>
                  {c.alerts_by_severity.map((row) => <Cell key={row.severity} fill={SEVERITY_COLORS[row.severity]} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>

          <ChartCard title="Security events by type">
            <ResponsiveContainer>
              <PieChart>
                <Pie data={c.events_by_type} dataKey="count" nameKey="event_type" innerRadius={50} outerRadius={90} paddingAngle={2}>
                  {c.events_by_type.map((row, i) => <Cell key={row.event_type} fill={PIE_COLORS[i % PIE_COLORS.length]} />)}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} formatter={(v, n) => [v, label(n)]} />
                <Legend formatter={(v) => label(v)} />
              </PieChart>
            </ResponsiveContainer>
          </ChartCard>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-300">Recent security events</h3>
            <Link to="/logs" className="text-xs text-cyan-400 hover:underline">View all</Link>
          </div>
          {s.recent_events.length === 0 ? <EmptyState /> : (
            <div className="overflow-x-auto">
              <table className="table">
                <thead><tr><th>Time</th><th>IP</th><th>User</th><th>Event</th><th>Status</th></tr></thead>
                <tbody>
                  {s.recent_events.map((e) => (
                    <tr key={e.id}>
                      <td className="whitespace-nowrap text-slate-400">{formatDate(e.timestamp)}</td>
                      <td className="font-mono">{e.ip_address}</td>
                      <td>{e.username || "-"}</td>
                      <td className="capitalize">{label(e.event_type)}</td>
                      <td><StatusBadge value={e.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="space-y-4">
          <div className="card">
            <h3 className="mb-3 text-sm font-semibold text-slate-300">Top attacking IPs (failed logins)</h3>
            {s.top_attacking_ips.length === 0 ? <EmptyState /> : (
              <ul className="space-y-2">
                {s.top_attacking_ips.map((ip) => (
                  <li key={ip.ip_address} className="flex items-center justify-between text-sm">
                    <Link to={`/profiles/${ip.ip_address}`} className="font-mono text-slate-200 hover:text-cyan-300">{ip.ip_address}</Link>
                    <span className="rounded bg-red-500/15 px-2 py-0.5 text-xs text-red-300">{ip.failed_attempts}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          {c && (
            <div className="card">
              <h3 className="mb-3 text-sm font-semibold text-slate-300">Incident statistics</h3>
              {c.incident_stats.length === 0 ? <EmptyState text="No incidents yet." /> : (
                <ul className="space-y-2">
                  {c.incident_stats.map((row) => (
                    <li key={row.status} className="flex items-center justify-between text-sm">
                      <StatusBadge value={row.status} />
                      <span className="font-semibold">{row.count}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

import { useState } from "react";
import useFetch from "../hooks/useFetch.js";
import { useAuth } from "../hooks/useAuth.jsx";
import { errorMessage, rulesApi } from "../services/api.js";
import { formatDate } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import { SeverityBadge } from "../components/Badge.jsx";
import { EmptyState, ErrorMessage, Loading, SuccessMessage } from "../components/States.jsx";

// One editable row per detection rule
function RuleRow({ rule, isAdmin, onSaved, onError }) {
  const [form, setForm] = useState({
    threshold: rule.threshold,
    time_window_seconds: rule.time_window_seconds,
    severity: rule.severity,
    is_enabled: rule.is_enabled,
  });
  const [saving, setSaving] = useState(false);

  async function save() {
    setSaving(true);
    try {
      await rulesApi.update(rule.rule_id, {
        ...form,
        threshold: Number(form.threshold),
        time_window_seconds: Number(form.time_window_seconds),
      });
      onSaved(`Rule ${rule.rule_code} saved in one transaction (rule + settings). Check the Audit Logs page.`);
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <tr>
      <td>
        <p className="font-medium text-slate-100">{rule.rule_name}</p>
        <p className="text-xs text-slate-500">{rule.rule_code} · {rule.description}</p>
      </td>
      <td><input type="number" className="input w-24" disabled={!isAdmin} value={form.threshold} onChange={(e) => setForm({ ...form, threshold: e.target.value })} /></td>
      <td><input type="number" className="input w-28" disabled={!isAdmin} value={form.time_window_seconds} onChange={(e) => setForm({ ...form, time_window_seconds: e.target.value })} /></td>
      <td>
        <select className="input w-28" disabled={!isAdmin} value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
          {["low", "medium", "high", "critical"].map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </td>
      <td><input type="checkbox" disabled={!isAdmin} checked={form.is_enabled} onChange={(e) => setForm({ ...form, is_enabled: e.target.checked })} /></td>
      <td className="whitespace-nowrap text-xs text-slate-400">{formatDate(rule.updated_at)}</td>
      <td>{isAdmin && <button className="btn-primary px-3 py-1" disabled={saving} onClick={save}>Save</button>}</td>
    </tr>
  );
}

export default function RulesPage() {
  const { isAdmin } = useAuth();
  const rules = useFetch(() => rulesApi.list());
  const ips = useFetch(() => rulesApi.suspiciousIps());
  const settings = useFetch(() => rulesApi.settings());
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");
  const [newIp, setNewIp] = useState({ ip_address: "", reason: "" });
  const [demo, setDemo] = useState(null);

  function ok(text) {
    setActionError("");
    setMessage(text);
    rules.reload();
    settings.reload();
  }
  function fail(text) {
    setMessage("");
    setActionError(text);
    rules.reload();       // reload to show that nothing changed after a ROLLBACK
  }

  async function addIp(e) {
    e.preventDefault();
    try {
      await rulesApi.addSuspiciousIp(newIp);
      setNewIp({ ip_address: "", reason: "" });
      setMessage("IP added to the suspicious list");
      setActionError("");
      ips.reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function removeIp(ip) {
    if (!window.confirm(`Remove ${ip.ip_address} from the suspicious list?`)) return;
    try {
      await rulesApi.deleteSuspiciousIp(ip.ip_id);
      ips.reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function runDemo() {
    try {
      const { data } = await rulesApi.transactionDemo(1);
      setDemo(data);
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function saveSetting(key, value) {
    try {
      await rulesApi.updateSetting(key, value);
      ok(`Setting ${key} saved`);
    } catch (err) {
      fail(errorMessage(err));
      settings.reload();
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Detection Rules" subtitle="Stored in PostgreSQL. Every change is written to audit_logs by a trigger." />

      <SuccessMessage message={message} />
      <ErrorMessage message={actionError} />
      {!isAdmin && <p className="text-sm text-amber-300">Read-only view: only admins can change rules.</p>}

      <div className="card">
        <h3 className="mb-3 text-sm font-semibold text-slate-300">Rules (table detection_rules)</h3>
        {rules.loading ? <Loading /> : rules.error ? <ErrorMessage message={rules.error} /> : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead><tr><th>Rule</th><th>Threshold</th><th>Window (s)</th><th>Severity</th><th>Enabled</th><th>Updated</th><th></th></tr></thead>
              <tbody>
                {rules.data.map((r) => (
                  // key includes updated_at so the row resets after a save or rollback
                  <RuleRow key={`${r.rule_id}-${r.updated_at}`} rule={r} isAdmin={isAdmin} onSaved={ok} onError={fail} />
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-3 text-xs text-slate-500">
          Limits are enforced twice: by Pydantic in the API and by PostgreSQL CHECK constraints (threshold 1-1000, window 10-86400).
        </p>
      </div>

      {isAdmin && (
        <div className="card space-y-3">
          <h3 className="text-sm font-semibold text-slate-300">Transaction ROLLBACK demonstration</h3>
          <p className="text-sm text-slate-400">
            Runs two updates on rule 1 in one transaction. The second breaks a CHECK constraint, so the whole transaction is rolled back.
          </p>
          <button className="btn-secondary" onClick={runDemo}>Run rollback demo</button>
          {demo && (
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-sm">
              <ol className="list-decimal space-y-1 pl-5 text-slate-300">{demo.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
              <p className={`mt-2 font-medium ${demo.unchanged ? "text-emerald-400" : "text-red-400"}`}>
                Threshold before: {demo.threshold_before} · after: {demo.threshold_after} → {demo.unchanged ? "unchanged (atomicity works)" : "changed!"}
              </p>
            </div>
          )}
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="card space-y-3">
          <h3 className="text-sm font-semibold text-slate-300">Suspicious IP list (table suspicious_ips)</h3>
          <p className="text-xs text-slate-500">
            Logins to ThreatLens from these IPs are refused (setting block_suspicious_ip_logins).
            Careful: on your own PC you log in from 127.0.0.1. If you add it, you are locked out at the next login.
            Unblock with <code className="text-amber-300">database/unblock_ip.sql</code> (see README).
          </p>
          {isAdmin && (
            <form onSubmit={addIp} className="flex flex-wrap gap-2">
              <input className="input flex-1" placeholder="IP address" value={newIp.ip_address} onChange={(e) => setNewIp({ ...newIp, ip_address: e.target.value })} required />
              <input className="input flex-1" placeholder="Reason" value={newIp.reason} onChange={(e) => setNewIp({ ...newIp, reason: e.target.value })} required minLength={3} />
              <button className="btn-primary">Add</button>
            </form>
          )}
          {ips.loading ? <Loading /> : !ips.data?.length ? <EmptyState text="The list is empty." /> : (
            <table className="table">
              <thead><tr><th>IP</th><th>Reason</th><th>Added by</th><th></th></tr></thead>
              <tbody>
                {ips.data.map((ip) => (
                  <tr key={ip.ip_id}>
                    <td className="font-mono">{ip.ip_address}</td>
                    <td className="text-slate-400">{ip.reason}</td>
                    <td className="text-xs text-slate-400">{ip.added_by}</td>
                    <td className="text-right">{isAdmin && <button className="btn-danger px-2 py-1 text-xs" onClick={() => removeIp(ip)}>Remove</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card space-y-3">
          <h3 className="text-sm font-semibold text-slate-300">System settings (table system_settings)</h3>
          {settings.loading ? <Loading /> : (
            <table className="table">
              <thead><tr><th>Key</th><th>Value</th><th>Type</th></tr></thead>
              <tbody>
                {settings.data?.map((s) => (
                  <tr key={`${s.setting_id}-${s.updated_at}`}>
                    <td><p className="font-mono text-xs">{s.setting_key}</p><p className="text-xs text-slate-500">{s.description}</p></td>
                    <td>
                      {s.setting_key.startsWith("rules_last") || !isAdmin ? (
                        <span className="text-xs text-slate-300">{s.setting_value}</span>
                      ) : s.value_type === "boolean" ? (
                        <select className="input py-1 text-xs" value={s.setting_value}
                          onChange={(e) => saveSetting(s.setting_key, e.target.value)}>
                          <option value="true">true</option>
                          <option value="false">false</option>
                        </select>
                      ) : (
                        <input className="input py-1 text-xs" defaultValue={s.setting_value}
                          onBlur={(e) => e.target.value !== s.setting_value && saveSetting(s.setting_key, e.target.value)} />
                      )}
                    </td>
                    <td className="text-xs text-slate-400">{s.value_type}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="text-xs text-slate-500">Booleans save when you pick a value; for text/number settings edit the value and click outside the box to save. Wrong types (e.g. text in an integer setting) are rejected by a CHECK constraint.</p>
        </div>
      </div>

      <SeverityLegend />
    </div>
  );
}

function SeverityLegend() {
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
      Severity levels: <SeverityBadge value="low" /> <SeverityBadge value="medium" /> <SeverityBadge value="high" /> <SeverityBadge value="critical" />
    </div>
  );
}

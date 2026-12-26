// Response checklist of one incident (embedded in the incident document).
import { useState } from "react";
import useFetch from "../hooks/useFetch.js";
import { errorMessage, playbooksApi } from "../services/api.js";
import { formatDate } from "../services/format.js";
import { ErrorMessage } from "./States.jsx";

export default function PlaybookSection({ incident, onChange }) {
  const { data: suggested, error: suggestError } = useFetch(() => playbooksApi.suggested(incident.id), [incident.id]);
  const { data: all } = useFetch(() => playbooksApi.list());
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function run(action) {
    setBusy(true);
    setError("");
    try {
      onChange((await action()).data);        // the API returns the updated incident
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  const steps = incident.playbook?.steps || [];
  const done = steps.filter((s) => s.done).length;
  const suggestedIds = (suggested || []).map((p) => p.id);
  const others = (all || []).filter((p) => !suggestedIds.includes(p.id));

  return (
    <div className="card space-y-4">
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-sm font-semibold text-slate-300">Response playbook (embedded checklist)</h3>
        {steps.length > 0 && <span className="whitespace-nowrap text-xs text-slate-400">{done} of {steps.length} done</span>}
      </div>
      <ErrorMessage message={error || suggestError} />

      {/* a playbook can be changed until the first step is done */}
      {done === 0 && (
        <div className="flex gap-2">
          <select className="input" aria-label="Playbook" value={selected} onChange={(e) => setSelected(e.target.value)}>
            <option value="">Choose a playbook...</option>
            {suggested?.length > 0 && (
              <optgroup label="Suggested for these alerts">
                {suggested.map((p) => <option key={p.id} value={p.id}>{p.title}</option>)}
              </optgroup>
            )}
            {others.length > 0 && (
              <optgroup label="Other playbooks">
                {others.map((p) => <option key={p.id} value={p.id}>{p.title}</option>)}
              </optgroup>
            )}
          </select>
          <button className="btn-primary" disabled={!selected || busy} onClick={() => run(() => playbooksApi.apply(incident.id, selected))}>Use</button>
        </div>
      )}

      {steps.length > 0 && (
        <>
          <p className="text-sm text-slate-200">{incident.playbook.title}</p>
          <div className="h-2 overflow-hidden rounded-full bg-slate-800">
            <div className="h-full bg-emerald-500 transition-all" style={{ width: `${(done / steps.length) * 100}%` }} />
          </div>
          <ul className="space-y-2">
            {steps.map((s) => (
              <li key={s.step_no}>
                <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-slate-800 p-2 text-sm">
                  <input type="checkbox" className="mt-1 h-4 w-4 accent-emerald-500" checked={s.done} disabled={busy}
                    onChange={(e) => run(() => playbooksApi.updateStep(incident.id, s.step_no, { done: e.target.checked }))} />
                  <span>
                    <span className={s.done ? "text-slate-500 line-through" : "text-slate-200"}>{s.title}</span>
                    {s.details && <span className="block text-xs text-slate-400">{s.details}</span>}
                    {s.done && <span className="block text-xs text-emerald-400">{s.done_by} · {formatDate(s.done_at)}</span>}
                  </span>
                </label>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

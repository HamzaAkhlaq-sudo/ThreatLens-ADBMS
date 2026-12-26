import { useState } from "react";
import useFetch from "../hooks/useFetch.js";
import { useAuth } from "../hooks/useAuth.jsx";
import { errorMessage, playbooksApi } from "../services/api.js";
import { label } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import { EmptyState, ErrorMessage, Loading, SuccessMessage } from "../components/States.jsx";

const RULES = ["BRUTE_FORCE", "MULTI_USERNAME", "SUSPICIOUS_IP"];
const emptyForm = { title: "", description: "", rule_codes: [], tags: "", steps: [{ title: "", details: "" }] };

export default function PlaybooksPage() {
  const { isAdmin } = useAuth();
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");           // the search text that was submitted
  const [rule, setRule] = useState("");
  const { data: playbooks, loading, error, reload } = useFetch(
    () => playbooksApi.list({ search: query || undefined, rule_code: rule || undefined }), [query, rule]);
  const [form, setForm] = useState(null);           // null = form is closed
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");

  function edit(p) {
    setForm({ id: p.id, title: p.title, description: p.description, rule_codes: p.rule_codes, tags: p.tags.join(", "),
              steps: p.steps.map((s) => ({ title: s.title, details: s.details })) });
    window.scrollTo(0, 0);
  }

  const setStep = (index, changes) =>
    setForm({ ...form, steps: form.steps.map((s, i) => (i === index ? { ...s, ...changes } : s)) });

  const toggleRule = (code) => setForm({ ...form, rule_codes: form.rule_codes.includes(code)
    ? form.rule_codes.filter((c) => c !== code) : [...form.rule_codes, code] });

  async function run(action, successText) {
    setMessage("");
    setActionError("");
    try {
      await action();
      setMessage(successText);
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  function submit(e) {
    e.preventDefault();
    const { id, ...rest } = form;
    const payload = { ...rest, tags: form.tags.split(",").map((t) => t.trim()).filter(Boolean) };
    run(async () => {
      await (id ? playbooksApi.update(id, payload) : playbooksApi.create(payload));
      setForm(null);
    }, id ? "Playbook updated" : "Playbook created");
  }

  function remove(p) {
    if (window.confirm(`Delete playbook "${p.title}"? Incidents that use it keep their copy.`)) {
      run(() => playbooksApi.remove(p.id), "Playbook deleted");
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Response Playbooks" subtitle="What to do for each kind of attack. Open an incident to use one.">
        {isAdmin && <button className="btn-primary" onClick={() => setForm(emptyForm)}>New playbook</button>}
      </PageHeader>
      <SuccessMessage message={message} />
      <ErrorMessage message={actionError} />

      {form && (
        <form onSubmit={submit} className="card space-y-4">
          <h3 className="text-sm font-semibold text-slate-300">{form.id ? "Edit playbook" : "New playbook"}</h3>
          <div className="grid gap-4 md:grid-cols-2">
            <div><label className="label" htmlFor="pb-title">Title *</label>
              <input id="pb-title" className="input" required minLength={3} maxLength={150} value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} /></div>
            <div><label className="label" htmlFor="pb-tags">Tags (separate with commas)</label>
              <input id="pb-tags" className="input" value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} /></div>
          </div>
          <div><label className="label" htmlFor="pb-desc">Description</label>
            <input id="pb-desc" className="input" maxLength={1000} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></div>
          <fieldset className="flex flex-wrap gap-4 text-sm">
            <legend className="label">Suggest for these alerts</legend>
            {RULES.map((code) => (
              <label key={code} className="flex items-center gap-2">
                <input type="checkbox" className="accent-cyan-500" checked={form.rule_codes.includes(code)} onChange={() => toggleRule(code)} />{label(code)}
              </label>
            ))}
          </fieldset>
          <div className="space-y-2">
            <p className="label">Steps *</p>
            {form.steps.map((s, i) => (
              <div key={i} className="flex items-center gap-2">
                <span className="w-5 text-sm text-slate-500">{i + 1}</span>
                <input className="input" aria-label={`Step ${i + 1}`} placeholder="What to do" required minLength={3} maxLength={150} value={s.title} onChange={(e) => setStep(i, { title: e.target.value })} />
                <input className="input" aria-label={`Step ${i + 1} details`} placeholder="Details" maxLength={500} value={s.details} onChange={(e) => setStep(i, { details: e.target.value })} />
                <button type="button" className="btn-secondary px-2 py-2 text-xs" disabled={form.steps.length === 1}
                  onClick={() => setForm({ ...form, steps: form.steps.filter((_, n) => n !== i) })}>Remove</button>
              </div>
            ))}
            <button type="button" className="btn-secondary" disabled={form.steps.length >= 20}
              onClick={() => setForm({ ...form, steps: [...form.steps, { title: "", details: "" }] })}>Add step</button>
          </div>
          <div className="flex gap-2">
            <button className="btn-primary">Save playbook</button>
            <button type="button" className="btn-secondary" onClick={() => setForm(null)}>Cancel</button>
          </div>
        </form>
      )}

      <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); setQuery(search); }}>
        <input className="input max-w-md" aria-label="Search playbooks" placeholder="Search words, for example: block password" value={search} onChange={(e) => setSearch(e.target.value)} />
        <button className="btn-primary">Search</button>
        <select className="input max-w-56" aria-label="Alert type" value={rule} onChange={(e) => setRule(e.target.value)}>
          <option value="">All alert types</option>
          {RULES.map((code) => <option key={code} value={code}>{label(code)}</option>)}
        </select>
      </form>

      <ErrorMessage message={error} onRetry={reload} />
      {loading && !playbooks ? <Loading /> : playbooks?.length === 0 ? <EmptyState text="No playbooks found." /> : (
        <div className="grid items-start gap-4 lg:grid-cols-2">
          {playbooks?.map((p) => (
            <div key={p.id} className="card space-y-3">
              <div>
                <h3 className="font-semibold text-slate-100">{p.title}</h3>
                <p className="mt-1 text-sm text-slate-400">{p.description}</p>
              </div>
              <ol className="list-decimal space-y-1 pl-5 text-sm text-slate-300">
                {p.steps.map((s) => (
                  <li key={s.step_no}>{s.title}{s.details && <span className="block text-xs text-slate-500">{s.details}</span>}</li>
                ))}
              </ol>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                <span>
                  {p.tags.map((t) => `#${t}`).join(" ")} · used {p.times_used} {p.times_used === 1 ? "time" : "times"}
                  {p.score !== undefined && ` · match score ${p.score.toFixed(1)}`}
                </span>
                {isAdmin && (
                  <span className="flex gap-2">
                    <button className="btn-secondary px-2 py-1 text-xs" onClick={() => edit(p)}>Edit</button>
                    <button className="btn-danger px-2 py-1 text-xs" onClick={() => remove(p)}>Delete</button>
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

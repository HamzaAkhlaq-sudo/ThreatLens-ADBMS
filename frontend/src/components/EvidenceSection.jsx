// Evidence Locker of one incident. The files are stored in MongoDB GridFS.
import { useRef, useState } from "react";
import useFetch from "../hooks/useFetch.js";
import { useAuth } from "../hooks/useAuth.jsx";
import { errorMessage, evidenceApi } from "../services/api.js";
import { formatBytes, formatDate, label } from "../services/format.js";
import { ErrorMessage, SuccessMessage } from "./States.jsx";

const ACCEPT = ".png,.jpg,.jpeg,.pdf,.txt,.log,.csv,.json,.pcap,.pcapng,.zip";
const small = "btn-secondary px-2 py-1 text-xs";

export default function EvidenceSection({ incidentId, onChange }) {
  const { isAdmin } = useAuth();
  const { data: files, error, refresh } = useFetch(() => evidenceApi.list(incidentId), [incidentId]);
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");
  const [openId, setOpenId] = useState(null);         // file whose chain of custody is shown
  const input = useRef(null);

  // run an action, then load the file list again
  async function run(action) {
    setBusy(true);
    setMessage("");
    setActionError("");
    try {
      await action();
    } catch (err) {
      // a failed download arrives as a Blob, so read the JSON inside it first
      if (err.response?.data instanceof Blob) err.response.data = JSON.parse(await err.response.data.text());
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
      refresh();
    }
  }

  function upload(e) {
    e.preventDefault();
    const file = input.current.files[0];
    run(async () => {
      await evidenceApi.upload(incidentId, file, description);
      setMessage(`${file.name} saved`);
      setDescription("");
      input.current.value = "";
      onChange();                                     // the incident history has a new entry
    });
  }

  const download = (f) => run(async () => {
    const { data } = await evidenceApi.download(f.id);
    const url = URL.createObjectURL(data);
    const a = document.createElement("a");
    a.href = url;
    a.download = f.filename;
    a.click();
    URL.revokeObjectURL(url);
  });

  const verify = (f) => run(async () => {
    const { data } = await evidenceApi.verify(f.id);
    if (data.intact) setMessage(`${f.filename} is unchanged since upload (SHA-256 matches)`);
    else setActionError(`${f.filename} was CHANGED after upload (SHA-256 does not match)`);
  });

  function remove(f) {
    if (!window.confirm(`Delete evidence ${f.filename}?`)) return;
    run(async () => {
      await evidenceApi.remove(f.id);
      setMessage(`${f.filename} deleted`);
      onChange();
    });
  }

  return (
    <div className="card space-y-4">
      <h3 className="text-sm font-semibold text-slate-300">Evidence files (GridFS)</h3>
      <form onSubmit={upload} className="space-y-2">
        <input ref={input} type="file" accept={ACCEPT} required aria-label="Evidence file"
          className="input file:mr-3 file:rounded file:border-0 file:bg-slate-700 file:px-3 file:py-1 file:text-slate-100" />
        <div className="flex gap-2">
          <input className="input" placeholder="What does this file show?" maxLength={300} value={description} onChange={(e) => setDescription(e.target.value)} />
          <button className="btn-primary" disabled={busy}>Upload</button>
        </div>
        <p className="text-xs text-slate-500">Images, PDF, logs, CSV, JSON, PCAP or ZIP, up to 10 MB.</p>
      </form>

      <SuccessMessage message={message} />
      <ErrorMessage message={actionError || error} />

      <ul className="space-y-3">
        {files?.map((f) => (
          <li key={f.id} className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
            <p className="break-all text-sm text-slate-200">{f.filename} <span className="text-xs text-slate-500">{formatBytes(f.length)}</span></p>
            {f.metadata.description && <p className="text-xs text-slate-400">{f.metadata.description}</p>}
            <p className="mt-1 text-xs text-slate-500">{f.metadata.uploaded_by} · {formatDate(f.uploadDate)}</p>
            <div className="mt-2 flex flex-wrap gap-2">
              <button className={small} disabled={busy} onClick={() => download(f)}>Download</button>
              <button className={small} disabled={busy} onClick={() => verify(f)}>Verify</button>
              <button className={small} onClick={() => setOpenId(openId === f.id ? null : f.id)}>Custody ({f.metadata.custody.length})</button>
              {isAdmin && <button className="btn-danger px-2 py-1 text-xs" disabled={busy} onClick={() => remove(f)}>Delete</button>}
            </div>
            {openId === f.id && (
              <div className="mt-3 space-y-1 border-t border-slate-800 pt-2 text-xs text-slate-400">
                <p className="break-all font-mono">SHA-256: {f.metadata.sha256}</p>
                {f.metadata.custody.map((c, i) => <p key={i}>{formatDate(c.at)} · {label(c.action)} by {c.by}</p>)}
              </div>
            )}
          </li>
        ))}
        {files?.length === 0 && <p className="text-sm text-slate-500">No evidence yet.</p>}
      </ul>
    </div>
  );
}

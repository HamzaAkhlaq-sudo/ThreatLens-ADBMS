// Loading, error and empty states used on every page
export function Loading({ text = "Loading..." }) {
  return (
    <div className="flex items-center gap-3 py-10 text-slate-400">
      <span className="h-5 w-5 animate-spin rounded-full border-2 border-slate-600 border-t-cyan-400" />
      {text}
    </div>
  );
}

export function ErrorMessage({ message, onRetry }) {
  if (!message) return null;
  return (
    <div className="flex items-center justify-between gap-3 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
      <span>{message}</span>
      {onRetry && <button className="btn-secondary py-1" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export function SuccessMessage({ message }) {
  if (!message) return null;
  return (
    <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-300">{message}</div>
  );
}

export function EmptyState({ text = "No records found." }) {
  return <p className="py-10 text-center text-sm text-slate-500">{text}</p>;
}

// Colored labels for severity and status values
const severityColors = {
  critical: "bg-red-500/15 text-red-300 border-red-500/40",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  medium: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
  low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
};

const statusColors = {
  open: "bg-red-500/10 text-red-300 border-red-500/30",
  investigating: "bg-amber-500/10 text-amber-300 border-amber-500/30",
  contained: "bg-violet-500/10 text-violet-300 border-violet-500/30",
  resolved: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  closed: "bg-slate-500/10 text-slate-300 border-slate-500/30",
  false_positive: "bg-slate-500/10 text-slate-300 border-slate-500/30",
  success: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  failure: "bg-red-500/10 text-red-300 border-red-500/30",
  INSERT: "bg-emerald-500/10 text-emerald-300 border-emerald-500/30",
  UPDATE: "bg-amber-500/10 text-amber-300 border-amber-500/30",
  DELETE: "bg-red-500/10 text-red-300 border-red-500/30",
};

const base = "inline-block whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-medium capitalize";

export function SeverityBadge({ value }) {
  return <span className={`${base} ${severityColors[value] || statusColors.closed}`}>{value}</span>;
}

export function StatusBadge({ value }) {
  return <span className={`${base} ${statusColors[value] || statusColors.closed}`}>{(value || "").replaceAll("_", " ")}</span>;
}

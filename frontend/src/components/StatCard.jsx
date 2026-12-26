export default function StatCard({ title, value, hint, accent = "text-cyan-300" }) {
  return (
    <div className="card">
      <p className="text-xs font-medium uppercase tracking-wide text-slate-400">{title}</p>
      <p className={`mt-2 text-3xl font-bold ${accent}`}>{value ?? "-"}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

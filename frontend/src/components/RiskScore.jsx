import { SeverityBadge } from "./Badge.jsx";

export default function RiskScore({ score, level }) {
  return (
    <span className="inline-flex items-center gap-2">
      <span className="w-8 text-right text-base font-bold text-slate-100">{score}</span>
      <SeverityBadge value={level} />
    </span>
  );
}

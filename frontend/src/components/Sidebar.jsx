import { NavLink } from "react-router-dom";
import { useAuth } from "../hooks/useAuth.jsx";

const links = [
  { to: "/", label: "Dashboard", icon: "M3 13h8V3H3v10Zm0 8h8v-6H3v6Zm10 0h8V11h-8v10Zm0-18v6h8V3h-8Z" },
  { to: "/logs", label: "Security Logs", icon: "M4 6h16M4 12h16M4 18h10" },
  { to: "/alerts", label: "Alerts", icon: "M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" },
  { to: "/incidents", label: "Incidents", icon: "M9 12h6m-6 4h6M7 4h10a2 2 0 0 1 2 2v14l-3-2-3 2-3-2-3 2V6a2 2 0 0 1 2-2Z" },
  { to: "/profiles", label: "Attacker Profiles", icon: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Zm0 5a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM12 1v4m0 14v4M1 12h4m14 0h4" },
  { to: "/playbooks", label: "Playbooks", icon: "M4 5a2 2 0 0 1 2-2h14v18H6a2 2 0 0 1-2-2V5Zm5 4 1.5 1.5L13 8m-4 6 1.5 1.5L13 13m3-3h1m-1 5h1" },
  { to: "/rules", label: "Detection Rules", icon: "M10.3 4.3a1.7 1.7 0 0 1 3.4 0l.2 1a7 7 0 0 1 1.7 1l1-.3a1.7 1.7 0 0 1 2 2.9l-.8.7a7 7 0 0 1 0 2l.8.7a1.7 1.7 0 0 1-2 2.9l-1-.3a7 7 0 0 1-1.7 1l-.2 1a1.7 1.7 0 0 1-3.4 0l-.2-1a7 7 0 0 1-1.7-1l-1 .3a1.7 1.7 0 0 1-2-2.9l.8-.7a7 7 0 0 1 0-2l-.8-.7a1.7 1.7 0 0 1 2-2.9l1 .3a7 7 0 0 1 1.7-1l.2-1ZM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z" },
  { to: "/audit-logs", label: "Audit Logs", icon: "M12 8v4l3 2m6-2a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z" },
  { to: "/users", label: "User Management", icon: "M17 20h5v-2a4 4 0 0 0-5-3.9M9 20H2v-2a4 4 0 0 1 7-2.6M15 7a3 3 0 1 1-6 0 3 3 0 0 1 6 0Zm6 3a2 2 0 1 1-4 0 2 2 0 0 1 4 0ZM7 10a2 2 0 1 1-4 0 2 2 0 0 1 4 0Z", adminOnly: true },
];

export default function Sidebar({ open, onClose }) {
  const { isAdmin } = useAuth();
  return (
    <>
      {/* dark overlay on small screens */}
      {open && <div className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={onClose} />}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 transform border-r border-slate-800 bg-slate-950 transition-transform lg:static lg:translate-x-0 ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center gap-2 border-b border-slate-800 px-5">
          <svg viewBox="0 0 24 24" className="h-7 w-7 fill-cyan-400"><path d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3Z" /></svg>
          <div>
            <p className="font-bold tracking-wide text-white">ThreatLens</p>
            <p className="text-[10px] uppercase tracking-widest text-cyan-400">Threat Detection</p>
          </div>
        </div>
        <nav className="space-y-1 p-3">
          {links
            .filter((l) => !l.adminOnly || isAdmin)
            .map((l) => (
              <NavLink
                key={l.to}
                to={l.to}
                end={l.to === "/"}
                onClick={onClose}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition ${
                    isActive ? "bg-cyan-500/10 text-cyan-300" : "text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                  }`
                }
              >
                <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                  <path d={l.icon} />
                </svg>
                {l.label}
              </NavLink>
            ))}
        </nav>
      </aside>
    </>
  );
}

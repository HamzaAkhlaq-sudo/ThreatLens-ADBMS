import { useNavigate } from "react-router-dom";
import { useAuth } from "../hooks/useAuth.jsx";

export default function Topbar({ onMenu }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  function handleLogout() {
    logout();
    navigate("/login");
  }

  return (
    <header className="flex h-16 items-center justify-between border-b border-slate-800 bg-slate-950/80 px-4 backdrop-blur lg:px-8">
      <button className="btn-secondary px-3 lg:hidden" onClick={onMenu} aria-label="Open menu">☰</button>
      <p className="hidden text-sm text-slate-400 lg:block">Security Monitoring &amp; Threat Detection System</p>
      <div className="flex items-center gap-4">
        <div className="text-right">
          <p className="text-sm font-medium text-slate-100">{user?.full_name || user?.username}</p>
          <p className="text-xs capitalize text-cyan-400">{user?.role?.name}</p>
        </div>
        <button className="btn-secondary" onClick={handleLogout}>Logout</button>
      </div>
    </header>
  );
}

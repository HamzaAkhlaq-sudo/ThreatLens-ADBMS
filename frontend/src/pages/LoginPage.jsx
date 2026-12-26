import { useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { useAuth } from "../hooks/useAuth.jsx";
import { errorMessage } from "../services/api.js";
import { ErrorMessage } from "../components/States.jsx";

export default function LoginPage() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [blocked, setBlocked] = useState(false);
  const [showDemo, setShowDemo] = useState(false);
  const [demoIp, setDemoIp] = useState("");
  const [loading, setLoading] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setBlocked(false);
    setLoading(true);
    try {
      await login(username, password, demoIp.trim() || null);
      navigate("/");
    } catch (err) {
      setError(errorMessage(err));
      // 403 + "Login blocked" = our IP is on the suspicious IP list
      setBlocked(err.response?.status === 403 && String(err.response?.data?.detail).startsWith("Login blocked"));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(ellipse_at_top,_#0e7490_0%,_#020617_55%)] p-4">
      <form onSubmit={handleSubmit} className="card w-full max-w-sm space-y-5 bg-slate-900/90 shadow-2xl">
        <div className="text-center">
          <svg viewBox="0 0 24 24" className="mx-auto h-12 w-12 fill-cyan-400"><path d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3Z" /></svg>
          <h1 className="mt-3 text-2xl font-bold text-white">ThreatLens</h1>
          <p className="text-sm text-slate-400">Sign in to the security dashboard</p>
        </div>
        <ErrorMessage message={error} />
        {blocked && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
            This attempt was logged and raised a SUSPICIOUS_IP alert. To unblock the IP, run in PowerShell
            (project folder):
            <code className="mt-2 block break-all rounded bg-slate-950 p-2 text-amber-100">
              psql -U postgres -h localhost -d threatlens -v ip={error.match(/address (\S+)/)?.[1] || "127.0.0.1"} -f database/unblock_ip.sql
            </code>
          </div>
        )}
        <div>
          <label className="label" htmlFor="username">Username</label>
          <input id="username" className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoFocus required />
        </div>
        <div>
          <label className="label" htmlFor="password">Password</label>
          <input id="password" type="password" className="input" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </div>
        {/* DEMO ONLY: pretend the login comes from another IP (backend refuses it unless enabled) */}
        <div>
          <button type="button" className="text-xs text-slate-500 hover:text-cyan-400" onClick={() => setShowDemo(!showDemo)}>
            {showDemo ? "Hide demo options" : "Demo options"}
          </button>
          {showDemo && (
            <div className="mt-2 rounded-lg border border-dashed border-amber-500/40 p-3">
              <label className="label" htmlFor="demo_ip">Pretend to log in from IP (demo only)</label>
              <input id="demo_ip" className="input" placeholder="e.g. 45.155.205.233" value={demoIp} onChange={(e) => setDemoIp(e.target.value)} />
              <p className="mt-1 text-[11px] text-slate-500">Works only when an admin sets demo_ip_override_enabled = true.</p>
            </div>
          )}
        </div>
        <button className="btn-primary w-full" disabled={loading}>{loading ? "Signing in..." : "Sign in"}</button>
      </form>
    </div>
  );
}

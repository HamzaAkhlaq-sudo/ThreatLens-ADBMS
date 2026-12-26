import { Navigate } from "react-router-dom";
import { useAuth } from "../hooks/useAuth.jsx";

// Redirects to /login when nobody is logged in.
// adminOnly: analysts see an "access denied" message instead of the page.
export default function ProtectedRoute({ children, adminOnly = false }) {
  const { user, isAdmin } = useAuth();
  if (!user) return <Navigate to="/login" replace />;
  if (adminOnly && !isAdmin) {
    return (
      <div className="card text-center">
        <h2 className="text-lg font-semibold text-red-400">Access denied</h2>
        <p className="mt-1 text-sm text-slate-400">This page requires the admin role.</p>
      </div>
    );
  }
  return children;
}

import { Navigate, Route, Routes } from "react-router-dom";
import ProtectedRoute from "./components/ProtectedRoute.jsx";
import MainLayout from "./layouts/MainLayout.jsx";
import LoginPage from "./pages/LoginPage.jsx";
import DashboardPage from "./pages/DashboardPage.jsx";
import LogsPage from "./pages/LogsPage.jsx";
import AlertsPage from "./pages/AlertsPage.jsx";
import AlertDetailPage from "./pages/AlertDetailPage.jsx";
import IncidentsPage from "./pages/IncidentsPage.jsx";
import IncidentDetailPage from "./pages/IncidentDetailPage.jsx";
import ProfilesPage from "./pages/ProfilesPage.jsx";
import ProfileDetailPage from "./pages/ProfileDetailPage.jsx";
import PlaybooksPage from "./pages/PlaybooksPage.jsx";
import UsersPage from "./pages/UsersPage.jsx";
import RulesPage from "./pages/RulesPage.jsx";
import AuditLogsPage from "./pages/AuditLogsPage.jsx";

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />

      {/* Every route inside needs a logged-in user */}
      <Route element={<ProtectedRoute><MainLayout /></ProtectedRoute>}>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/logs" element={<LogsPage />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/alerts/:id" element={<AlertDetailPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/incidents/:id" element={<IncidentDetailPage />} />
        <Route path="/profiles" element={<ProfilesPage />} />
        <Route path="/profiles/:ip" element={<ProfileDetailPage />} />
        <Route path="/playbooks" element={<PlaybooksPage />} />
        <Route path="/rules" element={<RulesPage />} />
        <Route path="/audit-logs" element={<AuditLogsPage />} />
        {/* Admin only */}
        <Route path="/users" element={<ProtectedRoute adminOnly><UsersPage /></ProtectedRoute>} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

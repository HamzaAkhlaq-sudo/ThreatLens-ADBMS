import { useState } from "react";
import useFetch from "../hooks/useFetch.js";
import { useAuth } from "../hooks/useAuth.jsx";
import { errorMessage, usersApi } from "../services/api.js";
import { formatDate } from "../services/format.js";
import PageHeader from "../components/PageHeader.jsx";
import { EmptyState, ErrorMessage, Loading, SuccessMessage } from "../components/States.jsx";

const emptyForm = { username: "", full_name: "", email: "", password: "", role: "analyst" };

export default function UsersPage() {
  const { user: me } = useAuth();
  const { data: users, loading, error, reload } = useFetch(() => usersApi.list());
  const [form, setForm] = useState(emptyForm);
  const [editingId, setEditingId] = useState(null);   // null = creating a new user
  const [showForm, setShowForm] = useState(false);
  const [message, setMessage] = useState("");
  const [actionError, setActionError] = useState("");

  function startCreate() {
    setEditingId(null);
    setForm(emptyForm);
    setShowForm(true);
  }

  function startEdit(u) {
    setEditingId(u.id);
    setForm({ username: u.username, full_name: u.full_name || "", email: u.email, password: "", role: u.role.name });
    setShowForm(true);
  }

  async function submit(e) {
    e.preventDefault();
    setMessage("");
    setActionError("");
    try {
      if (editingId) {
        const payload = { full_name: form.full_name, email: form.email, role: form.role };
        if (form.password) payload.password = form.password;   // empty = keep current password
        await usersApi.update(editingId, payload);
        setMessage("User updated");
      } else {
        await usersApi.create(form);
        setMessage("User created");
      }
      setShowForm(false);
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function toggleActive(u) {
    setActionError("");
    try {
      await usersApi.update(u.id, { is_active: !u.is_active });
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  async function remove(u) {
    if (!window.confirm(`Delete user ${u.username}? Alerts and incidents assigned to them become unassigned.`)) return;
    setActionError("");
    try {
      const { data } = await usersApi.remove(u.id);
      setMessage(`User deleted. ${data.alerts_unassigned} alert(s) and ${data.incidents_unassigned} incident(s) unassigned.`);
      reload();
    } catch (err) {
      setActionError(errorMessage(err));
    }
  }

  const set = (e) => setForm({ ...form, [e.target.name]: e.target.value });

  return (
    <div className="space-y-6">
      <PageHeader title="User Management" subtitle="MongoDB collection users (role details are embedded in each user)">
        <button className="btn-primary" onClick={startCreate}>Add user</button>
      </PageHeader>

      <SuccessMessage message={message} />
      <ErrorMessage message={actionError} />

      {showForm && (
        <form onSubmit={submit} className="card grid gap-4 md:grid-cols-3">
          <h3 className="text-sm font-semibold text-slate-300 md:col-span-3">{editingId ? `Edit ${form.username}` : "New user"}</h3>
          <div><label className="label">Username *</label><input name="username" className="input" value={form.username} onChange={set} disabled={!!editingId} required minLength={3} pattern="[a-zA-Z0-9._\-]+" /></div>
          <div><label className="label">Full name *</label><input name="full_name" className="input" value={form.full_name} onChange={set} required minLength={2} /></div>
          <div><label className="label">Email *</label><input type="email" name="email" className="input" value={form.email} onChange={set} required /></div>
          <div>
            <label className="label">{editingId ? "New password (optional)" : "Password * (min 8)"}</label>
            <input type="password" name="password" className="input" value={form.password} onChange={set} required={!editingId} minLength={8} />
          </div>
          <div>
            <label className="label">Role *</label>
            <select name="role" className="input" value={form.role} onChange={set}>
              <option value="analyst">analyst</option>
              <option value="admin">admin</option>
            </select>
          </div>
          <div className="flex items-end gap-2">
            <button className="btn-primary">{editingId ? "Save changes" : "Create user"}</button>
            <button type="button" className="btn-secondary" onClick={() => setShowForm(false)}>Cancel</button>
          </div>
        </form>
      )}

      <ErrorMessage message={error} onRetry={reload} />
      <div className="card">
        {loading ? <Loading /> : !users?.length ? <EmptyState /> : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead><tr><th>Username</th><th>Full name</th><th>Email</th><th>Role</th><th>Status</th><th>Last login</th><th className="text-right">Actions</th></tr></thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="font-medium">{u.username}{u.id === me.id && <span className="ml-2 text-xs text-cyan-400">(you)</span>}</td>
                    <td>{u.full_name}</td>
                    <td className="text-slate-400">{u.email}</td>
                    <td><span className={`rounded px-2 py-0.5 text-xs ${u.role.name === "admin" ? "bg-violet-500/15 text-violet-300" : "bg-cyan-500/15 text-cyan-300"}`}>{u.role.name}</span></td>
                    <td>{u.is_active ? <span className="text-emerald-400">active</span> : <span className="text-slate-500">disabled</span>}</td>
                    <td className="whitespace-nowrap text-slate-400">{formatDate(u.last_login)}</td>
                    <td className="space-x-2 whitespace-nowrap text-right">
                      <button className="btn-secondary px-2 py-1 text-xs" onClick={() => startEdit(u)}>Edit</button>
                      {u.id !== me.id && (
                        <>
                          <button className="btn-secondary px-2 py-1 text-xs" onClick={() => toggleActive(u)}>{u.is_active ? "Disable" : "Enable"}</button>
                          <button className="btn-danger px-2 py-1 text-xs" onClick={() => remove(u)}>Delete</button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

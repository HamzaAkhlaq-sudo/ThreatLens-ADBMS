// Who is assigned + how to change it.
//   Admin   -> dropdown with every active analyst (assign, reassign, unassign)
//   Analyst -> read-only name; if nobody has it yet, a "Claim" button (assign to me)
// The backend enforces the same rules; this only shows the right controls.
import { useAuth } from "../hooks/useAuth.jsx";

export default function AssigneeControl({ assignee, users, onAssign, onUnassign, itemName = "item" }) {
  const { user, isAdmin } = useAuth();
  const analysts = (users || []).filter((u) => u.is_active && u.role.name === "analyst");

  if (isAdmin) {
    return (
      <select className="input" value={assignee?.id || ""}
        onChange={(e) => (e.target.value ? onAssign(e.target.value) : onUnassign())}>
        <option value="">(unassigned)</option>
        {analysts.map((u) => <option key={u.id} value={u.id}>{u.full_name} ({u.username})</option>)}
      </select>
    );
  }

  return (
    <div className="space-y-2">
      <p className="text-sm text-slate-200">
        {assignee ? `${assignee.full_name || assignee.username} (${assignee.username})` : "Unassigned"}
        {assignee?.id === user.id && <span className="ml-2 text-xs text-cyan-400">(you)</span>}
      </p>
      {!assignee && (
        <button type="button" className="btn-primary w-full" onClick={() => onAssign(user.id)}>Claim this {itemName}</button>
      )}
      <p className="text-xs text-slate-500">Only admins can assign or reassign work to other analysts.</p>
    </div>
  );
}

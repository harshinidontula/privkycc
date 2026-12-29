import { AlertCircle, History, Loader2 } from "lucide-react";
import EmptyState from "./EmptyState";
import { formatDateTime } from "../lib/roles";

const STATUS_STYLES = {
  ACTIVE: "bg-teal-50 text-teal-700 ring-teal-600/20",
  VERIFIED: "bg-teal-50 text-teal-700 ring-teal-600/20",
  COMPLETED: "bg-teal-50 text-teal-700 ring-teal-600/20",
  GRANTED: "bg-teal-50 text-teal-700 ring-teal-600/20",
  APPROVED: "bg-blue-50 text-blue-700 ring-blue-600/20",
  PENDING: "bg-amber-50 text-amber-800 ring-amber-600/20",
  REVOKED: "bg-red-50 text-red-700 ring-red-600/20",
  REJECTED: "bg-red-50 text-red-700 ring-red-600/20",
  DENIED: "bg-red-50 text-red-700 ring-red-600/20",
  INVALID: "bg-red-50 text-red-700 ring-red-600/20",
  EXPIRED: "bg-slate-100 text-slate-600 ring-slate-500/20",
};

export function StatusBadge({ value }) {
  const style = STATUS_STYLES[value] || "bg-navy-50 text-navy-700 ring-navy-600/15";
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-semibold ring-1 ring-inset ${style}`}
    >
      {value}
    </span>
  );
}

export function StatCard({ label, value, icon: Icon, hint }) {
  return (
    <div className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs">
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">{label}</p>
        {Icon && (
          <div className="h-9 w-9 rounded-lg bg-teal-50 text-teal-700 flex items-center justify-center">
            <Icon className="h-4.5 w-4.5" />
          </div>
        )}
      </div>
      <p className="mt-3 text-3xl font-bold tracking-tight text-navy-900">{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

export function SectionCard({ title, subtitle, action, children }) {
  return (
    <section className="rounded-2xl bg-white border border-slate-200 shadow-xs overflow-hidden">
      <div className="px-6 py-4 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-bold text-navy-900">{title}</h2>
          {subtitle && <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>}
        </div>
        {action}
      </div>
      <div className="p-6">{children}</div>
    </section>
  );
}

export function DashboardStateView({ loading, error, onRetry }) {
  if (loading) {
    return (
      <div className="rounded-2xl bg-white border border-slate-200 p-12 flex items-center justify-center gap-3 text-sm text-navy-800">
        <Loader2 className="h-5 w-5 animate-spin text-teal-600" />
        Loading workspace data from PrivKYC API…
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-2xl bg-red-50 border border-red-200 p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-start gap-3 text-red-700">
          <AlertCircle className="h-5 w-5 shrink-0 mt-0.5" />
          <div>
            <h3 className="text-sm font-semibold">Unable to load dashboard</h3>
            <p className="text-xs mt-1">{error}</p>
          </div>
        </div>
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="rounded-lg bg-red-700 hover:bg-red-800 px-4 py-2 text-xs font-semibold text-white cursor-pointer self-start sm:self-auto"
          >
            Try Again
          </button>
        )}
      </div>
    );
  }

  return null;
}

export function AuditLogTable({ logs = [] }) {
  if (logs.length === 0) {
    return (
      <EmptyState
        icon={History}
        title="No audit events yet"
        description="Account authentication and future credential or verification events will appear here."
      />
    );
  }

  return (
    <div className="overflow-x-auto -mx-6 px-6">
      <table className="min-w-full divide-y divide-slate-200 text-sm">
        <thead>
          <tr className="text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
            <th className="py-3 pr-4">Action</th>
            <th className="py-3 pr-4">Resource</th>
            <th className="py-3 pr-4">Role</th>
            <th className="py-3">Timestamp</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {logs.map((log) => (
            <tr key={log.id} className="hover:bg-slate-50/70">
              <td className="py-3 pr-4 font-mono text-xs font-semibold text-navy-900">
                {log.action}
              </td>
              <td className="py-3 pr-4 text-xs text-slate-600">{log.resource_type}</td>
              <td className="py-3 pr-4">
                <span className="inline-flex rounded-md bg-navy-50 px-2 py-0.5 text-[11px] font-medium text-navy-700">
                  {log.actor_role || "SYSTEM"}
                </span>
              </td>
              <td className="py-3 text-xs text-slate-500 whitespace-nowrap">
                {formatDateTime(log.created_at)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function PhaseTwoBanner({ title, description }) {
  return (
    <div className="rounded-2xl bg-navy-900 text-white p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
      <div>
        <span className="inline-flex items-center rounded-full bg-teal-500/20 px-2.5 py-0.5 text-[11px] font-semibold text-teal-300 ring-1 ring-inset ring-teal-400/25">
          Phase 1 Foundation Active
        </span>
        <h3 className="mt-2 text-base font-semibold">{title}</h3>
        <p className="mt-1 text-xs text-slate-300 max-w-2xl leading-relaxed">{description}</p>
      </div>
    </div>
  );
}

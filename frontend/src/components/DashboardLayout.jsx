import { Link, useNavigate } from "react-router-dom";
import { LogOut, RefreshCw, Shield } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { ROLE_META } from "../lib/roles";
import BrandLogo from "./BrandLogo";

export default function DashboardLayout({
  title,
  subtitle,
  activeTab,
  onTabChange,
  tabs = [],
  onRefresh,
  refreshing = false,
  children,
}) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const meta = ROLE_META[user?.role] || ROLE_META.USER;

  async function handleLogout() {
    await logout();
    navigate("/", { replace: true });
  }

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col">
      <header className="sticky top-0 z-30 bg-navy-900 text-white border-b border-white/10">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-5 min-w-0">
            <Link to="/" className="shrink-0">
              <BrandLogo inverted />
            </Link>
            <div className="hidden md:flex items-center gap-2 pl-5 border-l border-white/15">
              <span className="inline-flex items-center gap-1.5 rounded-full bg-teal-500/15 px-2.5 py-1 text-xs font-medium text-teal-300 ring-1 ring-inset ring-teal-400/25">
                <Shield className="h-3.5 w-3.5" />
                {meta.shortLabel}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 min-w-0">
            <div className="hidden sm:block text-right min-w-0">
              <p className="text-sm font-medium text-white truncate">{user?.full_name}</p>
              <p className="text-xs text-slate-300 truncate">
                {user?.organization_name || user?.email}
              </p>
            </div>
            {onRefresh && (
              <button
                type="button"
                onClick={onRefresh}
                disabled={refreshing}
                className="inline-flex items-center gap-1.5 rounded-lg bg-white/10 hover:bg-white/15 px-3 py-2 text-xs font-medium text-white transition cursor-pointer disabled:opacity-60"
                title="Refresh dashboard data"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
                <span className="hidden sm:inline">Refresh</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 px-3 py-2 text-xs font-medium text-white transition cursor-pointer"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
        </div>
      </header>

      <div className="bg-white border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-6">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3 pb-5">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-teal-700">
                {meta.label} Workspace
              </p>
              <h1 className="mt-1 text-2xl font-bold tracking-tight text-navy-900">{title}</h1>
              {subtitle && <p className="mt-1 text-sm text-slate-600">{subtitle}</p>}
            </div>
            <div className="text-xs text-slate-500 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 self-start sm:self-auto">
              Signed in as <span className="font-medium text-navy-900">{user?.email}</span>
            </div>
          </div>

          {tabs.length > 0 && (
            <nav className="flex gap-1 overflow-x-auto -mb-px" aria-label="Dashboard sections">
              {tabs.map((tab) => {
                const Icon = tab.icon;
                const isActive = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => onTabChange(tab.id)}
                    className={`inline-flex items-center gap-2 whitespace-nowrap px-4 py-3 text-sm font-medium border-b-2 transition cursor-pointer ${
                      isActive
                        ? "border-teal-600 text-teal-700"
                        : "border-transparent text-slate-600 hover:text-navy-900 hover:border-slate-300"
                    }`}
                  >
                    {Icon && <Icon className="h-4 w-4" />}
                    {tab.label}
                  </button>
                );
              })}
            </nav>
          )}
        </div>
      </div>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {children}
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-500">
          <span>PrivKYC — Your Identity. Your Privacy. Your Control.</span>
          <span>Phase 1 Foundation · Live API Session</span>
        </div>
      </footer>
    </div>
  );
}

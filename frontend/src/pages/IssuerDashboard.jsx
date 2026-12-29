import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Copy,
  FileKey2,
  FilePlus2,
  History,
  KeyRound,
  LayoutDashboard,
  Loader2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Users,
} from "lucide-react";
import DashboardLayout from "../components/DashboardLayout";
import {
  AuditLogTable,
  DashboardStateView,
  SectionCard,
  StatCard,
  StatusBadge,
} from "../components/DashboardPrimitives";
import EmptyState from "../components/EmptyState";
import { dashboardApi, issuerApi } from "../lib/api";
import { formatDateTime, truncateHash } from "../lib/roles";

const TABS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "issue", label: "Issue Credential", icon: FilePlus2 },
  { id: "registry", label: "Credential Registry", icon: Search },
  { id: "audit", label: "Audit Log", icon: History },
];

const STATUS_FILTERS = ["ALL", "ACTIVE", "EXPIRED", "REVOKED"];

const INITIAL_FORM = {
  holder_email: "",
  holder_password: "",
  full_name: "",
  date_of_birth: "",
  mock_id_number: "",
  citizenship: "",
  address: "",
  kyc_tier: "TIER_2",
  credential_type: "MOCK_KYC_IDENTITY",
  validity_days: 365,
};

export default function IssuerDashboard() {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialTab = searchParams.get("tab");
  const validTab = TABS.some((t) => t.id === initialTab) ? initialTab : "overview";

  const [activeTab, setActiveTab] = useState(validTab);
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  // Registry search/filter state
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [tierFilter, setTierFilter] = useState("ALL");
  const [registry, setRegistry] = useState({
    items: [],
    total: 0,
    counts: { ALL: 0, ACTIVE: 0, EXPIRED: 0, REVOKED: 0 },
  });
  const [registryLoading, setRegistryLoading] = useState(false);
  const [registryError, setRegistryError] = useState("");

  // Issue form state
  const [form, setForm] = useState(INITIAL_FORM);
  const [issuing, setIssuing] = useState(false);
  const [issueError, setIssueError] = useState("");
  const [issuedResult, setIssuedResult] = useState(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const changeTab = (tabId) => {
    setActiveTab(tabId);
    setSearchParams(tabId === "overview" ? {} : { tab: tabId }, { replace: true });
  };

  const loadDashboard = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    setError("");

    try {
      const response = await dashboardApi.getIssuer();
      setData(response);
    } catch (err) {
      setError(err.message || "Failed to load identity issuer dashboard.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  const loadRegistry = useCallback(async () => {
    setRegistryLoading(true);
    setRegistryError("");
    try {
      const response = await issuerApi.listCredentials({
        q: searchQuery,
        status: statusFilter,
        kyc_tier: tierFilter,
      });
      setRegistry(response);
    } catch (err) {
      setRegistryError(err.message || "Failed to search credentials.");
    } finally {
      setRegistryLoading(false);
    }
  }, [searchQuery, statusFilter, tierFilter]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    if (activeTab === "registry") {
      const timer = setTimeout(() => {
        loadRegistry();
      }, 200);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [activeTab, loadRegistry]);

  async function handleCopyPublicKey() {
    if (!data?.issuer_public_key) return;
    try {
      await navigator.clipboard.writeText(data.issuer_public_key);
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 1800);
    } catch {
      // Ignore clipboard permission failures.
    }
  }

  async function handleIssueSubmit(event) {
    event.preventDefault();
    setIssueError("");
    setIssuedResult(null);
    setIssuing(true);

    try {
      const payload = {
        holder_email: form.holder_email.trim(),
        holder_password: form.holder_password.trim() || null,
        full_name: form.full_name.trim(),
        date_of_birth: form.date_of_birth,
        mock_id_number: form.mock_id_number.trim(),
        citizenship: form.citizenship.trim(),
        address: form.address.trim(),
        kyc_tier: form.kyc_tier,
        credential_type: form.credential_type,
        validity_days: Number(form.validity_days) || 365,
      };
      const result = await issuerApi.issueCredential(payload);
      setIssuedResult(result);
      setForm(INITIAL_FORM);
      loadDashboard(true);
    } catch (err) {
      setIssueError(err.message || "Failed to issue credential.");
    } finally {
      setIssuing(false);
    }
  }

  const handleRefreshAll = () => {
    loadDashboard(true);
    if (activeTab === "registry") loadRegistry();
  };

  const stats = data?.stats || {};

  return (
    <DashboardLayout
      title="Identity Issuer Console"
      subtitle={
        data?.user?.organization_name
          ? `${data.user.organization_name} · Poseidon commitments & Ed25519 credential signing`
          : "Issue, verify, search, and revoke mock identity credentials."
      }
      tabs={TABS}
      activeTab={activeTab}
      onTabChange={changeTab}
      onRefresh={handleRefreshAll}
      refreshing={refreshing}
    >
      <DashboardStateView
        loading={loading}
        error={!loading ? error : ""}
        onRetry={() => loadDashboard(false)}
      />

      {!loading && !error && data && (
        <div className="space-y-6">
          {/* OVERVIEW */}
          {activeTab === "overview" && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
                <StatCard
                  label="Total Issued"
                  value={stats.total_issued ?? 0}
                  icon={FileKey2}
                  hint="All credentials"
                />
                <StatCard
                  label="Active"
                  value={stats.active_credentials ?? 0}
                  icon={ShieldCheck}
                  hint="Valid & unexpired"
                />
                <StatCard
                  label="Expired"
                  value={stats.expired_credentials ?? 0}
                  icon={Clock}
                  hint="Past validity date"
                />
                <StatCard
                  label="Revoked"
                  value={stats.revoked_credentials ?? 0}
                  icon={ShieldAlert}
                  hint="Invalidated by issuer"
                />
                <StatCard
                  label="Holders"
                  value={stats.active_holders ?? 0}
                  icon={Users}
                  hint="Distinct users"
                />
              </div>

              {/* Active Ed25519 Public Key Card */}
              <div className="rounded-2xl bg-navy-900 text-white p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-5">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-full bg-teal-500/20 px-2.5 py-0.5 text-[11px] font-semibold text-teal-300 ring-1 ring-inset ring-teal-400/25">
                      <KeyRound className="h-3.5 w-3.5" />
                      Ed25519 Signing Active
                    </span>
                    <span className="rounded-full bg-white/10 px-2.5 py-0.5 text-[11px] font-mono text-slate-200">
                      circomlib-bn254-poseidon-v1
                    </span>
                  </div>
                  <h3 className="mt-2.5 text-base font-semibold">
                    Issuer Public Key{" "}
                    {data.issuer_key_id && (
                      <span className="font-mono text-xs text-teal-300 ml-1">
                        (ID: {data.issuer_key_id})
                      </span>
                    )}
                  </h3>
                  <p className="mt-1 text-xs font-mono text-slate-300 break-all">
                    {data.issuer_public_key || "Public key unavailable — check backend configuration."}
                  </p>
                  <p className="mt-2 text-[11px] text-slate-400">
                    Private signing key remains exclusively in the Python backend and is never sent to
                    the frontend. Mock identity data only — no Aadhaar integration.
                  </p>
                </div>

                <div className="flex flex-wrap gap-2.5 shrink-0">
                  {data.issuer_public_key && (
                    <button
                      type="button"
                      onClick={handleCopyPublicKey}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-white/10 hover:bg-white/15 px-3.5 py-2 text-xs font-semibold text-white transition cursor-pointer"
                    >
                      {copiedKey ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-teal-300" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copiedKey ? "Copied" : "Copy Public Key"}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => changeTab("issue")}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 hover:bg-teal-500 px-4 py-2 text-xs font-semibold text-white transition cursor-pointer"
                  >
                    <FilePlus2 className="h-3.5 w-3.5" />
                    Issue Credential
                  </button>
                </div>
              </div>

              <SectionCard
                title="Recently Issued Credentials"
                subtitle="Latest Ed25519-signed Poseidon commitments"
                action={
                  <button
                    type="button"
                    onClick={() => changeTab("registry")}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-teal-700 hover:text-teal-800 cursor-pointer"
                  >
                    Search Registry
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                }
              >
                {data.issued_credentials.length === 0 ? (
                  <EmptyState
                    icon={FileKey2}
                    title="No credentials issued yet"
                    description="Use the Issue Credential tab to register a user with mock identity details and generate a signed Poseidon commitment."
                  />
                ) : (
                  <CredentialTable items={data.issued_credentials.slice(0, 8)} />
                )}
              </SectionCard>

              <SectionCard
                title="Recent Issuer Audit Activity"
                subtitle="Issuance, signature verification, expiry, and revocation logs"
              >
                <AuditLogTable logs={data.audit_logs.slice(0, 6)} />
              </SectionCard>
            </>
          )}

          {/* ISSUE CREDENTIAL */}
          {activeTab === "issue" && (
            <div className="space-y-6">
              {issuedResult && (
                <div className="rounded-2xl bg-teal-50 border border-teal-200 p-6">
                  <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                    <div className="flex items-start gap-3">
                      <CheckCircle2 className="h-5 w-5 text-teal-700 shrink-0 mt-0.5" />
                      <div>
                        <h3 className="text-sm font-bold text-navy-900">
                          Credential Issued & Signed Successfully
                        </h3>
                        <p className="mt-1 text-xs text-slate-700">
                          ID:{" "}
                          <span className="font-mono font-semibold text-navy-900">
                            {issuedResult.credential_id}
                          </span>{" "}
                          · Tier:{" "}
                          <span className="font-semibold">{issuedResult.mock_identity.kyc_tier}</span>{" "}
                          · Key ID:{" "}
                          <span className="font-mono">{issuedResult.issuer_key_id}</span>
                        </p>
                        <p className="mt-1 text-[11px] font-mono text-slate-600 break-all">
                          Poseidon Commitment: {issuedResult.commitment_hash}
                        </p>
                      </div>
                    </div>
                    <Link
                      to={`/dashboard/issuer/credentials/${encodeURIComponent(issuedResult.credential_id)}`}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-navy-900 hover:bg-navy-800 px-4 py-2 text-xs font-semibold text-white shrink-0 transition"
                    >
                      View & Verify Details
                      <ArrowRight className="h-3.5 w-3.5" />
                    </Link>
                  </div>
                </div>
              )}

              <SectionCard
                title="Register Mock Identity & Issue Credential"
                subtitle="Generates a unique credential ID, BN254 Poseidon commitment, and Ed25519 signature."
                action={
                  <span className="inline-flex items-center rounded-full bg-amber-50 px-2.5 py-1 text-[11px] font-semibold text-amber-800 ring-1 ring-inset ring-amber-600/20">
                    MOCK DATA ONLY · NOT AADHAAR
                  </span>
                }
              >
                {issueError && (
                  <div
                    role="alert"
                    className="mb-5 flex items-start gap-2.5 rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700"
                  >
                    <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                    <span>{issueError}</span>
                  </div>
                )}

                <form onSubmit={handleIssueSubmit} className="space-y-6">
                  <div className="grid md:grid-cols-2 gap-5">
                    <div>
                      <label htmlFor="iss-email" className="block text-sm font-medium text-navy-900">
                        Holder Email
                      </label>
                      <input
                        id="iss-email"
                        type="email"
                        required
                        value={form.holder_email}
                        onChange={(e) => setForm({ ...form, holder_email: e.target.value })}
                        placeholder="holder@example.com"
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      />
                      <p className="mt-1 text-[11px] text-slate-500">
                        Links to an existing USER account or registers a new mock holder.
                      </p>
                    </div>

                    <div>
                      <label htmlFor="iss-pass" className="block text-sm font-medium text-navy-900">
                        Initial Holder Password{" "}
                        <span className="text-xs font-normal text-slate-400">(optional)</span>
                      </label>
                      <input
                        id="iss-pass"
                        type="password"
                        minLength={8}
                        value={form.holder_password}
                        onChange={(e) => setForm({ ...form, holder_password: e.target.value })}
                        placeholder="Leave blank if holder already exists"
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      />
                    </div>

                    <div>
                      <label htmlFor="iss-name" className="block text-sm font-medium text-navy-900">
                        Full Name (Mock)
                      </label>
                      <input
                        id="iss-name"
                        type="text"
                        required
                        minLength={2}
                        value={form.full_name}
                        onChange={(e) => setForm({ ...form, full_name: e.target.value })}
                        placeholder="Aarav Sharma"
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      />
                    </div>

                    <div>
                      <label htmlFor="iss-dob" className="block text-sm font-medium text-navy-900">
                        Date of Birth
                      </label>
                      <input
                        id="iss-dob"
                        type="date"
                        required
                        value={form.date_of_birth}
                        onChange={(e) => setForm({ ...form, date_of_birth: e.target.value })}
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      />
                    </div>

                    <div>
                      <label htmlFor="iss-mockid" className="block text-sm font-medium text-navy-900">
                        Mock ID Number
                      </label>
                      <input
                        id="iss-mockid"
                        type="text"
                        required
                        minLength={4}
                        value={form.mock_id_number}
                        onChange={(e) => setForm({ ...form, mock_id_number: e.target.value })}
                        placeholder="MOCK-ID-2026-8421"
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm font-mono focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      />
                    </div>

                    <div>
                      <label htmlFor="iss-citizen" className="block text-sm font-medium text-navy-900">
                        Citizenship
                      </label>
                      <input
                        id="iss-citizen"
                        type="text"
                        required
                        minLength={2}
                        value={form.citizenship}
                        onChange={(e) => setForm({ ...form, citizenship: e.target.value })}
                        placeholder="India"
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      />
                    </div>

                    <div className="md:col-span-2">
                      <label htmlFor="iss-addr" className="block text-sm font-medium text-navy-900">
                        Residential Address (Mock)
                      </label>
                      <input
                        id="iss-addr"
                        type="text"
                        required
                        minLength={5}
                        value={form.address}
                        onChange={(e) => setForm({ ...form, address: e.target.value })}
                        placeholder="42MG Road, Indiranagar, Bengaluru 560038"
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      />
                    </div>

                    <div>
                      <label htmlFor="iss-tier" className="block text-sm font-medium text-navy-900">
                        KYC Tier
                      </label>
                      <select
                        id="iss-tier"
                        value={form.kyc_tier}
                        onChange={(e) => setForm({ ...form, kyc_tier: e.target.value })}
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      >
                        <option value="TIER_1">TIER_1 — Basic Identity</option>
                        <option value="TIER_2">TIER_2 — Standard KYC</option>
                        <option value="TIER_3">TIER_3 — Enhanced Due Diligence</option>
                      </select>
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label htmlFor="iss-type" className="block text-sm font-medium text-navy-900">
                          Credential Type
                        </label>
                        <select
                          id="iss-type"
                          value={form.credential_type}
                          onChange={(e) => setForm({ ...form, credential_type: e.target.value })}
                          className="mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                        >
                          <option value="MOCK_KYC_IDENTITY">MOCK_KYC_IDENTITY</option>
                          <option value="MOCK_ADDRESS_PROOF">MOCK_ADDRESS_PROOF</option>
                          <option value="MOCK_AGE_VERIFICATION">MOCK_AGE_VERIFICATION</option>
                        </select>
                      </div>

                      <div>
                        <label htmlFor="iss-valid" className="block text-sm font-medium text-navy-900">
                          Validity (Days)
                        </label>
                        <input
                          id="iss-valid"
                          type="number"
                          min={1}
                          max={3650}
                          required
                          value={form.validity_days}
                          onChange={(e) => setForm({ ...form, validity_days: e.target.value })}
                          className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                        />
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-4 border-t border-slate-100">
                    <p className="text-xs text-slate-500">
                      Computes a BN254 Poseidon commitment and signs with Ed25519 on the Python
                      backend.
                    </p>
                    <button
                      type="submit"
                      disabled={issuing}
                      className="inline-flex items-center justify-center gap-2 rounded-xl bg-teal-600 hover:bg-teal-700 disabled:opacity-60 px-6 py-2.5 text-sm font-semibold text-white shadow-sm transition cursor-pointer"
                    >
                      {issuing ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <FilePlus2 className="h-4 w-4" />
                      )}
                      {issuing ? "Computing & Signing…" : "Issue & Sign Credential"}
                    </button>
                  </div>
                </form>
              </SectionCard>
            </div>
          )}

          {/* CREDENTIAL REGISTRY & SEARCH */}
          {activeTab === "registry" && (
            <SectionCard
              title="Credential Search & Registry"
              subtitle="Filter issued credentials by status, KYC tier, holder name, email, mock ID, or Poseidon commitment."
              action={
                <span className="text-xs font-medium text-slate-500">
                  Showing {registry.total} record{registry.total === 1 ? "" : "s"}
                </span>
              }
            >
              <div className="space-y-4 mb-6">
                <div className="flex flex-col md:flex-row gap-3">
                  <div className="relative flex-1">
                    <Search className="h-4 w-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="search"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Search credential ID, name, email, mock ID, citizenship…"
                      className="block w-full rounded-xl border border-slate-300 bg-white pl-10 pr-4 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                    />
                  </div>
                  <select
                    value={tierFilter}
                    onChange={(e) => setTierFilter(e.target.value)}
                    className="rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                  >
                    <option value="ALL">All KYC Tiers</option>
                    <option value="TIER_1">TIER_1</option>
                    <option value="TIER_2">TIER_2</option>
                    <option value="TIER_3">TIER_3</option>
                  </select>
                </div>

                <div className="flex flex-wrap gap-2">
                  {STATUS_FILTERS.map((st) => {
                    const selected = statusFilter === st;
                    return (
                      <button
                        key={st}
                        type="button"
                        onClick={() => setStatusFilter(st)}
                        className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-semibold transition cursor-pointer ${
                          selected
                            ? "bg-navy-900 text-white"
                            : "bg-slate-100 text-slate-700 hover:bg-slate-200"
                        }`}
                      >
                        {st}
                        <span
                          className={`rounded-full px-1.5 py-0.5 text-[10px] ${
                            selected ? "bg-white/20 text-white" : "bg-white text-slate-600"
                          }`}
                        >
                          {registry.counts?.[st] ?? 0}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {registryError && (
                <div className="mb-4 rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-xs text-red-700">
                  {registryError}
                </div>
              )}

              {registryLoading ? (
                <div className="py-12 flex items-center justify-center gap-2 text-sm text-navy-800">
                  <Loader2 className="h-4 w-4 animate-spin text-teal-600" />
                  Searching registry…
                </div>
              ) : registry.items.length === 0 ? (
                <EmptyState
                  icon={Search}
                  title="No matching credentials found"
                  description="Try adjusting your search query or filters, or issue a new mock identity credential."
                />
              ) : (
                <CredentialTable items={registry.items} />
              )}
            </SectionCard>
          )}

          {/* AUDIT LOG */}
          {activeTab === "audit" && (
            <SectionCard
              title="Issuer Audit Trail"
              subtitle="Every issuance, verification, expiry update, and revocation logged in PostgreSQL"
            >
              <AuditLogTable logs={data.audit_logs} />
            </SectionCard>
          )}
        </div>
      )}
    </DashboardLayout>
  );
}

function CredentialTable({ items }) {
  return (
    <div className="overflow-x-auto -mx-6 px-6">
      <table className="min-w-full divide-y divide-slate-200 text-sm">
        <thead>
          <tr className="text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
            <th className="py-3 pr-4">Credential ID</th>
            <th className="py-3 pr-4">Holder</th>
            <th className="py-3 pr-4">Mock ID / Tier</th>
            <th className="py-3 pr-4">Poseidon Commitment</th>
            <th className="py-3 pr-4">Status</th>
            <th className="py-3 pr-4">Expires</th>
            <th className="py-3 text-right">Action</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {items.map((cred) => {
            const credId = cred.credential_id || cred.id;
            return (
              <tr key={cred.id} className="hover:bg-slate-50/80 transition">
                <td className="py-3 pr-4 font-mono text-xs font-semibold text-navy-900 whitespace-nowrap">
                  {credId}
                </td>
                <td className="py-3 pr-4">
                  <p className="text-xs font-semibold text-navy-900">
                    {cred.holder_name || "—"}
                  </p>
                  <p className="text-[11px] text-slate-500">{cred.holder_email || ""}</p>
                </td>
                <td className="py-3 pr-4">
                  <p className="font-mono text-xs text-slate-700">
                    {cred.mock_id_number || "—"}
                  </p>
                  {cred.kyc_tier && (
                    <span className="inline-flex mt-0.5 rounded bg-navy-50 px-1.5 py-0.5 text-[10px] font-semibold text-navy-700">
                      {cred.kyc_tier}
                    </span>
                  )}
                </td>
                <td className="py-3 pr-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                  {truncateHash(cred.commitment_hash, 10, 6)}
                </td>
                <td className="py-3 pr-4">
                  <StatusBadge value={cred.status} />
                </td>
                <td className="py-3 pr-4 text-xs text-slate-500 whitespace-nowrap">
                  {formatDateTime(cred.expires_at)}
                </td>
                <td className="py-3 text-right whitespace-nowrap">
                  <Link
                    to={`/dashboard/issuer/credentials/${encodeURIComponent(credId)}`}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white hover:border-teal-400 hover:text-teal-700 px-3 py-1.5 text-xs font-semibold text-navy-900 transition"
                  >
                    Details
                    <ArrowRight className="h-3 w-3" />
                  </Link>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

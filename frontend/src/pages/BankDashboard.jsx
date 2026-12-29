import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Copy,
  FileCheck2,
  History,
  KeyRound,
  LayoutDashboard,
  Loader2,
  Lock,
  Send,
  ShieldCheck,
  ShieldX,
  UserCheck,
  XCircle,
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
import { bankApi } from "../lib/api";
import { formatDateTime, truncateHash } from "../lib/roles";

const TABS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "create", label: "New Request", icon: Send },
  { id: "requests", label: "Requests & Verify", icon: ShieldCheck },
  { id: "history", label: "History & Proof Hashes", icon: FileCheck2 },
  { id: "audit", label: "Compliance Log", icon: History },
];

export default function BankDashboard() {
  const [activeTab, setActiveTab] = useState("overview");
  const [data, setData] = useState(null);
  const [customers, setCustomers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  // Create request form state
  const [selectedEmail, setSelectedEmail] = useState("");
  const [purpose, setPurpose] = useState("");
  const [nonceTtl, setNonceTtl] = useState(60);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState("");
  const [createSuccess, setCreateSuccess] = useState(null);

  // Manual Groth16 verify modal/inline state
  const [verifyTargetId, setVerifyTargetId] = useState(null);
  const [proofJsonInput, setProofJsonInput] = useState("");
  const [signalsJsonInput, setSignalsJsonInput] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [verifyFeedback, setVerifyFeedback] = useState(null);
  const [copiedNonceId, setCopiedNonceId] = useState("");

  const loadAll = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    setError("");

    try {
      const [overviewRes, usersRes] = await Promise.all([
        bankApi.overview(),
        bankApi.users(),
      ]);
      setData(overviewRes);
      const userList = usersRes?.users || [];
      setCustomers(userList);
      setSelectedEmail((prev) => prev || userList[0]?.email || "");
    } catch (err) {
      setError(err.message || "Failed to load bank verifier dashboard.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  async function handleCopyNonce(reqId, nonce) {
    if (!nonce) return;
    try {
      await navigator.clipboard.writeText(nonce);
      setCopiedNonceId(reqId);
      setTimeout(() => setCopiedNonceId(""), 1500);
    } catch {
      // Ignore clipboard failures.
    }
  }

  async function handleCreateRequest(event) {
    event.preventDefault();
    setCreateError("");
    setCreateSuccess(null);
    setCreating(true);
    try {
      const created = await bankApi.createRequest({
        holder_email: selectedEmail,
        requested_attribute: "AGE",
        condition: ">= 18",
        purpose: purpose.trim(),
        nonce_ttl_minutes: Number(nonceTtl) || 60,
      });
      setCreateSuccess(created);
      setPurpose("");
      await loadAll(true);
    } catch (err) {
      setCreateError(err.message || "Failed to create verification request.");
    } finally {
      setCreating(false);
    }
  }

  async function handleVerifyProof(event, requestId) {
    event.preventDefault();
    setVerifying(true);
    setVerifyFeedback(null);
    try {
      let proof;
      let publicSignals;
      try {
        proof = JSON.parse(proofJsonInput);
        publicSignals = JSON.parse(signalsJsonInput);
      } catch {
        setVerifyFeedback({
          result: "REJECTED",
          message: "Proof and public signals must be valid JSON.",
        });
        setVerifying(false);
        return;
      }

      const res = await bankApi.verifyProof(requestId, { proof, publicSignals });
      setVerifyFeedback({
        result: res.result || "VERIFIED",
        message: res.message || "Groth16 proof verified cryptographically.",
      });
      setProofJsonInput("");
      setSignalsJsonInput("");
      setVerifyTargetId(null);
      await loadAll(true);
    } catch (err) {
      const detail = err?.data?.detail;
      const reason =
        typeof detail === "object" && detail?.reason
          ? detail.reason
          : err.message || "Verification rejected.";
      setVerifyFeedback({
        result: "REJECTED",
        message: reason,
      });
      await loadAll(true);
    } finally {
      setVerifying(false);
    }
  }

  const stats = data?.stats || {};
  const requests = data?.requests || [];
  const verifiedHistory = requests.filter((r) => r.verification_result);

  return (
    <DashboardLayout
      title="Bank Verifier Console"
      subtitle={
        data?.user?.organization_name
          ? `${data.user.organization_name} · Groth16 AGE >= 18 verification with CSPRNG challenge nonces`
          : "Create age verification requests, verify Groth16 proofs, and prevent replay attacks."
      }
      tabs={TABS}
      activeTab={activeTab}
      onTabChange={setActiveTab}
      onRefresh={() => loadAll(true)}
      refreshing={refreshing}
    >
      <DashboardStateView
        loading={loading}
        error={!loading ? error : ""}
        onRetry={() => loadAll(false)}
      />

      {!loading && !error && data && (
        <div className="space-y-6">
          {verifyFeedback && (
            <div
              className={`rounded-xl border px-4 py-3 text-sm flex items-start gap-2.5 ${
                verifyFeedback.result === "VERIFIED"
                  ? "bg-teal-50 border-teal-200 text-teal-800"
                  : "bg-red-50 border-red-200 text-red-700"
              }`}
            >
              {verifyFeedback.result === "VERIFIED" ? (
                <CheckCircle2 className="h-5 w-5 shrink-0 mt-0.5 text-teal-700" />
              ) : (
                <ShieldX className="h-5 w-5 shrink-0 mt-0.5 text-red-700" />
              )}
              <div>
                <p className="font-bold">Verdict: {verifyFeedback.result}</p>
                <p className="text-xs mt-0.5">{verifyFeedback.message}</p>
              </div>
            </div>
          )}

          {/* OVERVIEW */}
          {activeTab === "overview" && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
                <StatCard label="Total Requests" value={stats.total_requests ?? 0} icon={Send} />
                <StatCard label="Pending" value={stats.pending_requests ?? 0} icon={Clock} />
                <StatCard label="VERIFIED" value={stats.verified_count ?? 0} icon={ShieldCheck} />
                <StatCard label="REJECTED" value={stats.rejected_count ?? 0} icon={XCircle} />
                <StatCard
                  label="Nonces Consumed"
                  value={stats.consumed_nonces ?? 0}
                  icon={KeyRound}
                />
                <StatCard
                  label="Expired Nonces"
                  value={stats.expired_nonces ?? 0}
                  icon={AlertCircle}
                />
              </div>

              <div className="rounded-2xl bg-navy-900 text-white p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div>
                  <span className="inline-flex items-center gap-1.5 rounded-full bg-teal-500/20 px-2.5 py-0.5 text-[11px] font-semibold text-teal-300 ring-1 ring-teal-400/25">
                    <Lock className="h-3.5 w-3.5" />
                    Zero-Knowledge Privacy Active
                  </span>
                  <h3 className="mt-2 text-base font-semibold">
                    Raw identity details are never exposed to banks
                  </h3>
                  <p className="mt-1 text-xs text-slate-300 max-w-2xl leading-relaxed">
                    Every challenge nonce is generated using Python <code>secrets</code>, expires
                    automatically, and is consumed inside an atomic database transaction to block
                    replay attacks. Only Groth16 BN254 pairing verdicts are stored.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab("create")}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 hover:bg-teal-500 px-4 py-2.5 text-xs font-semibold text-white shrink-0 cursor-pointer"
                >
                  <Send className="h-4 w-4" />
                  Create Age Request
                </button>
              </div>

              <SectionCard
                title="Recent Verification Requests"
                subtitle="Latest customer requests and cryptographic verdicts"
              >
                {requests.length === 0 ? (
                  <EmptyState
                    icon={Send}
                    title="No verification requests yet"
                    description="Create your first AGE >= 18 verification request to generate a secure challenge nonce and send it to a customer's wallet."
                  />
                ) : (
                  <div className="overflow-x-auto -mx-6 px-6">
                    <table className="min-w-full divide-y divide-slate-200 text-sm">
                      <thead>
                        <tr className="text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
                          <th className="py-3 pr-4">Customer</th>
                          <th className="py-3 pr-4">Predicate</th>
                          <th className="py-3 pr-4">Challenge Nonce</th>
                          <th className="py-3 pr-4">Status</th>
                          <th className="py-3">Verdict</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {requests.slice(0, 6).map((r) => (
                          <tr key={r.id}>
                            <td className="py-3 pr-4">
                              <p className="text-xs font-semibold text-navy-900">{r.holder_name}</p>
                              <p className="text-[11px] text-slate-500">{r.holder_email}</p>
                            </td>
                            <td className="py-3 pr-4 font-mono text-xs text-slate-700">
                              {r.requested_attribute} {r.condition}
                            </td>
                            <td className="py-3 pr-4 font-mono text-xs text-slate-600">
                              {truncateHash(r.nonce, 8, 6)}
                            </td>
                            <td className="py-3 pr-4">
                              <StatusBadge value={r.status} />
                            </td>
                            <td className="py-3">
                              {r.verification_result ? (
                                <StatusBadge value={r.verification_result} />
                              ) : (
                                <span className="text-xs text-slate-400">Awaiting</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </SectionCard>
            </>
          )}

          {/* CREATE VERIFICATION REQUEST */}
          {activeTab === "create" && (
            <div className="space-y-6">
              {createSuccess && (
                <div className="rounded-2xl bg-teal-50 border border-teal-200 p-5">
                  <div className="flex items-start gap-3">
                    <CheckCircle2 className="h-5 w-5 text-teal-700 shrink-0 mt-0.5" />
                    <div className="min-w-0">
                      <p className="text-sm font-bold text-navy-900">
                        Verification Request Sent to Customer Wallet
                      </p>
                      <p className="text-xs text-slate-700 mt-1">
                        Customer: <strong>{createSuccess.holder_email}</strong> · Nonce expires:{" "}
                        {formatDateTime(createSuccess.nonce_expires_at)}
                      </p>
                      <p className="text-[11px] font-mono text-slate-600 break-all mt-1">
                        Challenge Nonce: {createSuccess.nonce}
                      </p>
                    </div>
                  </div>
                </div>
              )}

              <SectionCard
                title="Create AGE >= 18 Verification Request"
                subtitle="Generates a unique CSPRNG challenge nonce with expiry using Python secrets and sends it to the selected user's wallet."
              >
                {createError && (
                  <div className="mb-5 rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700 flex items-start gap-2">
                    <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                    <span>{createError}</span>
                  </div>
                )}

                {customers.length === 0 ? (
                  <EmptyState
                    icon={UserCheck}
                    title="No registered customers found"
                    description="Register a USER account (or ask an Identity Issuer to register one) before sending a verification request."
                  />
                ) : (
                  <form onSubmit={handleCreateRequest} className="space-y-5 max-w-2xl">
                    <div>
                      <label htmlFor="bk-user" className="block text-sm font-medium text-navy-900">
                        Select Registered Customer
                      </label>
                      <select
                        id="bk-user"
                        required
                        value={selectedEmail}
                        onChange={(e) => setSelectedEmail(e.target.value)}
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      >
                        {customers.map((u) => (
                          <option key={u.id} value={u.email}>
                            {u.full_name} ({u.email}) —{" "}
                            {u.has_active_credential
                              ? "Has Active Credential"
                              : u.revoked_credentials > 0
                              ? "Credential Revoked"
                              : "No Credential Yet"}
                          </option>
                        ))}
                      </select>
                      <p className="mt-1 text-[11px] text-slate-500 flex items-center gap-1">
                        <Lock className="h-3 w-3" />
                        No DOB, address, mock ID, or citizenship is visible to the bank.
                      </p>
                    </div>

                    <div className="grid sm:grid-cols-2 gap-4">
                      <div>
                        <label className="block text-sm font-medium text-navy-900">
                          Predicate
                        </label>
                        <div className="mt-1.5 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-sm font-mono font-semibold text-navy-900">
                          AGE &gt;= 18 (Groth16 ZKP)
                        </div>
                      </div>
                      <div>
                        <label htmlFor="bk-ttl" className="block text-sm font-medium text-navy-900">
                          Nonce Expiry (Minutes)
                        </label>
                        <input
                          id="bk-ttl"
                          type="number"
                          min={1}
                          max={1440}
                          required
                          value={nonceTtl}
                          onChange={(e) => setNonceTtl(e.target.value)}
                          className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                        />
                      </div>
                    </div>

                    <div>
                      <label htmlFor="bk-purpose" className="block text-sm font-medium text-navy-900">
                        Verification Purpose
                      </label>
                      <input
                        id="bk-purpose"
                        type="text"
                        required
                        minLength={5}
                        maxLength={300}
                        value={purpose}
                        onChange={(e) => setPurpose(e.target.value)}
                        placeholder="e.g. Digital savings account onboarding age eligibility"
                        className="mt-1.5 block w-full rounded-xl border border-slate-300 px-3.5 py-2.5 text-sm focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={creating}
                      className="inline-flex items-center gap-2 rounded-xl bg-teal-600 hover:bg-teal-700 disabled:opacity-60 px-6 py-2.5 text-sm font-semibold text-white cursor-pointer"
                    >
                      {creating ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <Send className="h-4 w-4" />
                      )}
                      {creating ? "Generating Nonce…" : "Send Verification Request"}
                    </button>
                  </form>
                )}
              </SectionCard>
            </div>
          )}

          {/* REQUESTS & VERIFY */}
          {activeTab === "requests" && (
            <SectionCard
              title="Verification Requests & Groth16 Proof Verification"
              subtitle="Challenge nonces are validated and consumed atomically to eliminate replay attacks."
            >
              {requests.length === 0 ? (
                <EmptyState
                  icon={ShieldCheck}
                  title="No requests created yet"
                  description="Send an age verification request from the New Request tab."
                />
              ) : (
                <div className="space-y-4">
                  {requests.map((r) => (
                    <div
                      key={r.id}
                      className="rounded-2xl border border-slate-200 bg-white p-5 space-y-3"
                    >
                      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                        <div>
                          <p className="text-sm font-bold text-navy-900">
                            {r.holder_name}{" "}
                            <span className="font-normal text-xs text-slate-500">
                              ({r.holder_email})
                            </span>
                          </p>
                          <p className="text-xs text-slate-600 mt-0.5">{r.purpose}</p>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge value={r.status} />
                          {r.verification_result && <StatusBadge value={r.verification_result} />}
                          {r.nonce_consumed && (
                            <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-[10px] font-semibold text-slate-700">
                              NONCE CONSUMED
                            </span>
                          )}
                          {r.nonce_expired && (
                            <span className="rounded-full bg-amber-50 px-2.5 py-0.5 text-[10px] font-semibold text-amber-800">
                              NONCE EXPIRED
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="grid sm:grid-cols-3 gap-3 bg-slate-50 rounded-xl p-3.5 text-xs border border-slate-100">
                        <div className="sm:col-span-2 min-w-0">
                          <div className="flex items-center justify-between">
                            <span className="text-slate-500">Challenge Nonce</span>
                            {r.nonce && (
                              <button
                                type="button"
                                onClick={() => handleCopyNonce(r.id, r.nonce)}
                                className="inline-flex items-center gap-1 text-[11px] text-teal-700 font-medium cursor-pointer"
                              >
                                {copiedNonceId === r.id ? (
                                  <CheckCircle2 className="h-3 w-3" />
                                ) : (
                                  <Copy className="h-3 w-3" />
                                )}
                                {copiedNonceId === r.id ? "Copied" : "Copy"}
                              </button>
                            )}
                          </div>
                          <p className="font-mono text-[11px] text-navy-900 break-all mt-0.5">
                            {r.nonce || "—"}
                          </p>
                        </div>
                        <div>
                          <span className="text-slate-500">Nonce Expires</span>
                          <p className="font-medium text-navy-900 mt-0.5">
                            {formatDateTime(r.nonce_expires_at)}
                          </p>
                        </div>
                      </div>

                      {!r.nonce_consumed && (
                        <div>
                          <button
                            type="button"
                            onClick={() =>
                              setVerifyTargetId(verifyTargetId === r.id ? null : r.id)
                            }
                            className="inline-flex items-center gap-1.5 rounded-lg border border-teal-200 bg-teal-50 hover:bg-teal-100 px-3 py-1.5 text-xs font-semibold text-teal-800 cursor-pointer"
                          >
                            <ShieldCheck className="h-3.5 w-3.5" />
                            {verifyTargetId === r.id
                              ? "Close Proof Verifier"
                              : "Submit & Verify Groth16 Proof"}
                          </button>

                          {verifyTargetId === r.id && (
                            <form
                              onSubmit={(e) => handleVerifyProof(e, r.id)}
                              className="mt-3 p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-3"
                            >
                              <div>
                                <label className="block text-xs font-semibold text-navy-900">
                                  Proof JSON (SnarkJS Groth16)
                                </label>
                                <textarea
                                  rows={3}
                                  required
                                  value={proofJsonInput}
                                  onChange={(e) => setProofJsonInput(e.target.value)}
                                  placeholder='{"pi_a": [...], "pi_b": [...], "pi_c": [...]}'
                                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs"
                                />
                              </div>
                              <div>
                                <label className="block text-xs font-semibold text-navy-900">
                                  Public Signals JSON (7 BN254 elements)
                                </label>
                                <textarea
                                  rows={2}
                                  required
                                  value={signalsJsonInput}
                                  onChange={(e) => setSignalsJsonInput(e.target.value)}
                                  placeholder='["nullifier", "year", "month", "day", "Ax", "Ay", "nonce"]'
                                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs"
                                />
                              </div>
                              <button
                                type="submit"
                                disabled={verifying}
                                className="inline-flex items-center gap-1.5 rounded-lg bg-navy-900 hover:bg-navy-800 disabled:opacity-60 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                              >
                                {verifying && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                                Verify Proof (Pure Python BN254 Pairing)
                              </button>
                            </form>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </SectionCard>
          )}

          {/* HISTORY & PROOF HASHES */}
          {activeTab === "history" && (
            <SectionCard
              title="Verification History & Proof Hashes"
              subtitle="Completed verdicts and proof hashes — zero raw customer PII stored or shown."
            >
              {verifiedHistory.length === 0 ? (
                <EmptyState
                  icon={FileCheck2}
                  title="No completed verifications yet"
                  description="Once proofs are verified or rejected, their hashes and audit verdicts will appear here."
                />
              ) : (
                <div className="overflow-x-auto -mx-6 px-6">
                  <table className="min-w-full divide-y divide-slate-200 text-sm">
                    <thead>
                      <tr className="text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
                        <th className="py-3 pr-4">Customer</th>
                        <th className="py-3 pr-4">Predicate</th>
                        <th className="py-3 pr-4">Proof Hash</th>
                        <th className="py-3 pr-4">Verdict</th>
                        <th className="py-3">Consumed At</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {verifiedHistory.map((r) => (
                        <tr key={r.id}>
                          <td className="py-3 pr-4">
                            <p className="text-xs font-semibold text-navy-900">{r.holder_name}</p>
                            <p className="text-[11px] text-slate-500">{r.holder_email}</p>
                          </td>
                          <td className="py-3 pr-4 font-mono text-xs text-slate-700">
                            {r.requested_attribute} {r.condition}
                          </td>
                          <td className="py-3 pr-4 font-mono text-xs text-slate-600">
                            {truncateHash(r.proof?.proof_hash, 12, 8)}
                          </td>
                          <td className="py-3 pr-4">
                            <StatusBadge value={r.verification_result} />
                          </td>
                          <td className="py-3 text-xs text-slate-500 whitespace-nowrap">
                            {formatDateTime(r.nonce_consumed_at || r.proof?.verified_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </SectionCard>
          )}

          {/* COMPLIANCE AUDIT LOG */}
          {activeTab === "audit" && (
            <SectionCard
              title="Compliance Audit Log"
              subtitle="Recorded request creation, Groth16 verification, and rejection events"
            >
              <AuditLogTable logs={data.audit_logs} />
            </SectionCard>
          )}
        </div>
      )}
    </DashboardLayout>
  );
}

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  Building2,
  CheckCircle2,
  Clock,
  FileCheck2,
  History,
  Inbox,
  Landmark,
  LayoutDashboard,
  Loader2,
  Lock,
  ShieldCheck,
  ShieldOff,
  UserCheck,
  Wallet,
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
import { walletApi } from "../lib/api";
import { formatDateTime, truncateHash } from "../lib/roles";
import { generateBrowserAgeProof } from "../lib/zkProver";

const TABS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "credentials", label: "My Credentials", icon: Wallet },
  { id: "requests", label: "Verification Requests", icon: Inbox },
  { id: "history", label: "Verification History", icon: FileCheck2 },
  { id: "audit", label: "Audit Log", icon: History },
];

const REQUEST_FILTERS = ["ALL", "PENDING", "APPROVED", "DENIED", "COMPLETED"];

export default function UserDashboard() {
  const [activeTab, setActiveTab] = useState("overview");
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  const [requestFilter, setRequestFilter] = useState("ALL");
  const [selectedCredMap, setSelectedCredMap] = useState({});
  const [busyRequestId, setBusyRequestId] = useState(null);
  const [actionMessage, setActionMessage] = useState("");
  const [actionError, setActionError] = useState("");

  const loadWallet = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    setError("");

    try {
      const response = await walletApi.overview();
      setData(response);
    } catch (err) {
      setError(err.message || "Failed to load your digital wallet.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadWallet();
  }, [loadWallet]);

  const activeCredentials = useMemo(
    () => (data?.credentials || []).filter((c) => c.status === "ACTIVE"),
    [data]
  );

  const filteredRequests = useMemo(() => {
    const list = data?.requests || [];
    if (requestFilter === "ALL") return list;
    return list.filter((r) => r.status === requestFilter);
  }, [data, requestFilter]);

  function getSelectedCred(reqId) {
    return selectedCredMap[reqId] || activeCredentials[0]?.credential_id || "";
  }

  async function runBrowserGroth16Flow(reqId, credId) {
    // 1. Fetch holder-only witness + server-bound requestNonce
    const zkBundle = await walletApi.getZkInput(reqId, credId);
    // 2. Generate real Groth16 BN254 proof strictly inside the user's browser via SnarkJS
    const { proof, publicSignals, provingMs } = await generateBrowserAgeProof({
      input: zkBundle.input,
      wasmUrl: zkBundle.artifacts?.wasm || "/zk/age.wasm",
      zkeyUrl: zkBundle.artifacts?.zkey || "/zk/age_final.zkey",
    });
    // 3. Submit ONLY { proof, publicSignals } to Python FastAPI for BN254 pairing verification
    const verified = await walletApi.submitGroth16Proof(reqId, {
      proof,
      publicSignals,
      credential_id: zkBundle.credential_id,
    });
    return { verified, provingMs };
  }

  async function handleConsent(req, decision, generateProof = true) {
    setBusyRequestId(req.id);
    setActionMessage("");
    setActionError("");

    try {
      const credId = decision === "APPROVE" ? getSelectedCred(req.id) || null : null;
      const updated = await walletApi.decideConsent(req.id, {
        decision,
        credential_id: credId,
        generate_proof: false,
      });

      if (decision === "DENY") {
        setActionMessage(
          `Request from ${updated.bank_organization || updated.bank_name} denied. No proof was generated.`
        );
      } else if (generateProof) {
        setActionMessage("Consent granted. Generating Groth16 ZK proof in your browser via SnarkJS…");
        const { provingMs } = await runBrowserGroth16Flow(req.id, credId);
        setActionMessage(
          `Real Groth16 BN254 proof generated in browser (${provingMs}ms) and verified by Python FastAPI pairing check. DOB, address & ID stayed private.`
        );
      } else {
        setActionMessage(
          `Consent approved for ${updated.bank_organization || updated.bank_name}. Click "Generate ZK Proof Now" to prove in browser.`
        );
      }
      await loadWallet(true);
    } catch (err) {
      setActionError(err.message || "Unable to submit consent decision or generate Groth16 proof.");
    } finally {
      setBusyRequestId(null);
    }
  }

  async function handleGenerateProof(req) {
    setBusyRequestId(req.id);
    setActionMessage("Generating Groth16 ZK proof in your browser via SnarkJS…");
    setActionError("");

    try {
      const { verified, provingMs } = await runBrowserGroth16Flow(
        req.id,
        getSelectedCred(req.id) || null
      );
      setActionMessage(
        `Real Groth16 proof generated in browser (${provingMs}ms) and verified by Python backend — Status: ${verified.proof?.verification_status}. Zero raw PII exposed.`
      );
      await loadWallet(true);
    } catch (err) {
      setActionMessage("");
      setActionError(err.message || "Unable to generate or verify Groth16 proof.");
    } finally {
      setBusyRequestId(null);
    }
  }

  const stats = data?.stats || {};
  const counts = data?.request_counts || {};

  return (
    <DashboardLayout
      title="User Digital Wallet"
      subtitle="Control your identity credentials, consent decisions, and privacy-preserving proof generation."
      tabs={TABS}
      activeTab={activeTab}
      onTabChange={setActiveTab}
      onRefresh={() => loadWallet(true)}
      refreshing={refreshing}
    >
      <DashboardStateView
        loading={loading}
        error={!loading ? error : ""}
        onRetry={() => loadWallet(false)}
      />

      {!loading && !error && data && (
        <div className="space-y-6">
          {actionMessage && (
            <div className="rounded-xl bg-teal-50 border border-teal-200 px-4 py-3 text-sm text-teal-800 flex items-start gap-2.5">
              <CheckCircle2 className="h-4.5 w-4.5 shrink-0 mt-0.5 text-teal-700" />
              <span>{actionMessage}</span>
            </div>
          )}
          {actionError && (
            <div className="rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700 flex items-start gap-2.5">
              <AlertCircle className="h-4.5 w-4.5 shrink-0 mt-0.5" />
              <span>{actionError}</span>
            </div>
          )}

          {/* OVERVIEW */}
          {activeTab === "overview" && (
            <>
              {/* Profile + Privacy Guarantee Card */}
              <div className="rounded-2xl bg-navy-900 text-white p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-5">
                <div className="flex items-start gap-4">
                  <div className="h-12 w-12 rounded-xl bg-teal-500/20 text-teal-300 ring-1 ring-teal-400/25 flex items-center justify-center shrink-0">
                    <UserCheck className="h-6 w-6" />
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-lg font-bold">{data.user.full_name}</h2>
                      <span className="rounded-full bg-teal-500/20 px-2.5 py-0.5 text-[11px] font-mono font-semibold text-teal-300">
                        {data.user.role}
                      </span>
                    </div>
                    <p className="text-xs text-slate-300 mt-0.5">{data.user.email}</p>
                    <p className="mt-2 inline-flex items-center gap-1.5 text-xs text-slate-300">
                      <Lock className="h-3.5 w-3.5 text-teal-400" />
                      Raw DOB, address, and ID number are never disclosed to banks. Proofs are
                      generated only after your explicit approval.
                    </p>
                  </div>
                </div>

                {stats.pending_requests > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setRequestFilter("PENDING");
                      setActiveTab("requests");
                    }}
                    className="inline-flex items-center gap-2 rounded-xl bg-teal-600 hover:bg-teal-500 px-4 py-2.5 text-xs font-semibold text-white shrink-0 transition cursor-pointer"
                  >
                    <Inbox className="h-4 w-4" />
                    Review {stats.pending_requests} Pending Request
                    {stats.pending_requests === 1 ? "" : "s"}
                  </button>
                )}
              </div>

              <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
                <StatCard
                  label="Active Credentials"
                  value={stats.active_credentials ?? 0}
                  icon={Wallet}
                  hint={`${stats.total_credentials ?? 0} total issued`}
                />
                <StatCard
                  label="Pending"
                  value={stats.pending_requests ?? 0}
                  icon={Clock}
                  hint="Awaiting consent"
                />
                <StatCard
                  label="Approved"
                  value={stats.approved_requests ?? 0}
                  icon={CheckCircle2}
                  hint="Ready for proof"
                />
                <StatCard
                  label="Denied"
                  value={stats.denied_requests ?? 0}
                  icon={XCircle}
                  hint="No proof shared"
                />
                <StatCard
                  label="Completed"
                  value={stats.completed_requests ?? 0}
                  icon={ShieldCheck}
                  hint={`${stats.verified_proofs ?? 0} verified proofs`}
                />
              </div>

              <div className="grid lg:grid-cols-2 gap-6">
                <SectionCard
                  title="Wallet Credentials"
                  subtitle="Latest credentials received from Identity Issuers"
                  action={
                    <button
                      type="button"
                      onClick={() => setActiveTab("credentials")}
                      className="text-xs font-semibold text-teal-700 hover:text-teal-800 cursor-pointer"
                    >
                      View All
                    </button>
                  }
                >
                  {data.credentials.length === 0 ? (
                    <EmptyState
                      icon={Wallet}
                      title="No credentials received yet"
                      description="Once an Identity Issuer registers and signs a mock identity credential for your email, it will appear here."
                    />
                  ) : (
                    <div className="space-y-3">
                      {data.credentials.slice(0, 3).map((cred) => (
                        <div
                          key={cred.id}
                          className="rounded-xl border border-slate-200 p-4 flex items-center justify-between gap-3"
                        >
                          <div className="min-w-0">
                            <p className="font-mono text-xs font-bold text-navy-900 truncate">
                              {cred.credential_id}
                            </p>
                            <p className="text-xs text-slate-600 mt-0.5 truncate">
                              {cred.issuer_organization || cred.issuer_name} ·{" "}
                              {cred.kyc_tier || "KYC"}
                            </p>
                          </div>
                          <StatusBadge value={cred.status} />
                        </div>
                      ))}
                    </div>
                  )}
                </SectionCard>

                <SectionCard
                  title="Recent Bank Requests"
                  subtitle="Latest verification requests requiring your control"
                  action={
                    <button
                      type="button"
                      onClick={() => setActiveTab("requests")}
                      className="text-xs font-semibold text-teal-700 hover:text-teal-800 cursor-pointer"
                    >
                      Manage Requests
                    </button>
                  }
                >
                  {data.requests.length === 0 ? (
                    <EmptyState
                      icon={Inbox}
                      title="No verification requests yet"
                      description="Requests sent by verified banks (such as AGE >= 18 verification) will appear here for your approval."
                    />
                  ) : (
                    <div className="space-y-3">
                      {data.requests.slice(0, 3).map((req) => (
                        <div
                          key={req.id}
                          className="rounded-xl border border-slate-200 p-4 flex items-center justify-between gap-3"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-bold text-navy-900 truncate">
                              {req.bank_organization || req.bank_name}
                            </p>
                            <p className="text-xs text-slate-600 mt-0.5 font-mono">
                              {req.requested_attribute} {req.condition}
                            </p>
                          </div>
                          <StatusBadge value={req.status} />
                        </div>
                      ))}
                    </div>
                  )}
                </SectionCard>
              </div>
            </>
          )}

          {/* CREDENTIALS */}
          {activeTab === "credentials" && (
            <SectionCard
              title="Credentials Received from Issuers"
              subtitle="Signed BN254 Poseidon commitments held in your private wallet"
            >
              {data.credentials.length === 0 ? (
                <EmptyState
                  icon={Wallet}
                  title="Your wallet has no credentials yet"
                  description="Ask an Identity Issuer to issue a mock identity credential linked to your account email."
                />
              ) : (
                <div className="grid md:grid-cols-2 gap-5">
                  {data.credentials.map((cred) => (
                    <div
                      key={cred.id}
                      className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs flex flex-col justify-between"
                    >
                      <div>
                        <div className="flex items-start justify-between gap-3">
                          <div className="flex items-center gap-2.5">
                            <div className="h-10 w-10 rounded-xl bg-navy-900 text-teal-400 flex items-center justify-center shrink-0">
                              <Building2 className="h-5 w-5" />
                            </div>
                            <div>
                              <p className="text-sm font-bold text-navy-900">
                                {cred.issuer_organization || cred.issuer_name}
                              </p>
                              <p className="text-[11px] text-slate-500">
                                {cred.credential_type}
                                {cred.kyc_tier ? ` · ${cred.kyc_tier}` : ""}
                              </p>
                            </div>
                          </div>
                          <StatusBadge value={cred.status} />
                        </div>

                        <dl className="mt-5 grid grid-cols-2 gap-3 text-xs">
                          <div className="col-span-2">
                            <dt className="text-slate-500">Credential ID</dt>
                            <dd className="font-mono font-semibold text-navy-900 mt-0.5">
                              {cred.credential_id}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-slate-500">Issued On</dt>
                            <dd className="font-medium text-navy-900 mt-0.5">
                              {formatDateTime(cred.issued_at)}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-slate-500">Expires On</dt>
                            <dd className="font-medium text-navy-900 mt-0.5">
                              {formatDateTime(cred.expires_at)}
                            </dd>
                          </div>
                          <div className="col-span-2">
                            <dt className="text-slate-500">Poseidon Commitment</dt>
                            <dd className="font-mono text-[11px] text-slate-700 mt-0.5 break-all bg-slate-50 rounded-lg px-2.5 py-1.5 border border-slate-200">
                              {cred.commitment_hash}
                            </dd>
                          </div>
                        </dl>
                      </div>

                      <div className="mt-4 pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <span className="inline-flex items-center gap-1 font-medium text-teal-700">
                          <ShieldCheck className="h-3.5 w-3.5" />
                          {cred.signature_algorithm} Signed
                          {cred.issuer_key_id ? ` (${cred.issuer_key_id})` : ""}
                        </span>
                        <span className="inline-flex items-center gap-1 text-slate-500">
                          <Lock className="h-3 w-3" />
                          PII kept private
                        </span>
                      </div>

                      {cred.revoked_at && (
                        <p className="mt-3 rounded-lg bg-red-50 border border-red-200 px-3 py-2 text-[11px] text-red-700">
                          Revoked on {formatDateTime(cred.revoked_at)}
                          {cred.revocation_reason ? `: ${cred.revocation_reason}` : ""}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </SectionCard>
          )}

          {/* VERIFICATION REQUESTS */}
          {activeTab === "requests" && (
            <SectionCard
              title="Bank Verification Requests"
              subtitle="Review requested attribute, condition, and purpose before granting consent. Proofs are generated strictly after approval."
              action={
                <span className="inline-flex items-center gap-1.5 rounded-full bg-teal-50 px-3 py-1 text-[11px] font-semibold text-teal-700 ring-1 ring-inset ring-teal-600/20">
                  <Lock className="h-3 w-3" />
                  Zero Raw PII Shared
                </span>
              }
            >
              <div className="flex flex-wrap gap-2 mb-6">
                {REQUEST_FILTERS.map((st) => {
                  const selected = requestFilter === st;
                  return (
                    <button
                      key={st}
                      type="button"
                      onClick={() => setRequestFilter(st)}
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
                        {counts[st] ?? 0}
                      </span>
                    </button>
                  );
                })}
              </div>

              {filteredRequests.length === 0 ? (
                <EmptyState
                  icon={Inbox}
                  title={`No ${requestFilter === "ALL" ? "" : requestFilter.toLowerCase() + " "}verification requests`}
                  description="When a bank requests a predicate proof like AGE >= 18, it will appear here with full consent controls."
                />
              ) : (
                <div className="space-y-4">
                  {filteredRequests.map((req) => {
                    const isBusy = busyRequestId === req.id;
                    return (
                      <div
                        key={req.id}
                        className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs space-y-4"
                      >
                        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                          <div className="flex items-start gap-3">
                            <div className="h-10 w-10 rounded-xl bg-navy-50 text-navy-800 flex items-center justify-center shrink-0">
                              <Landmark className="h-5 w-5" />
                            </div>
                            <div>
                              <h3 className="text-sm font-bold text-navy-900">
                                {req.bank_organization || req.bank_name}
                              </h3>
                              <p className="text-xs text-slate-500 mt-0.5">
                                Requested {formatDateTime(req.created_at)}
                              </p>
                            </div>
                          </div>
                          <StatusBadge value={req.status} />
                        </div>

                        <div className="grid sm:grid-cols-3 gap-3 text-xs bg-slate-50 rounded-xl p-4 border border-slate-100">
                          <div>
                            <p className="text-slate-500">Requested Attribute</p>
                            <p className="font-mono font-bold text-navy-900 mt-0.5">
                              {req.requested_attribute}
                            </p>
                          </div>
                          <div>
                            <p className="text-slate-500">Condition</p>
                            <p className="font-mono font-bold text-teal-700 mt-0.5">
                              {req.condition}
                            </p>
                          </div>
                          <div>
                            <p className="text-slate-500">Purpose</p>
                            <p className="font-medium text-navy-900 mt-0.5">{req.purpose}</p>
                          </div>
                        </div>

                        <p className="text-[11px] text-slate-500 flex items-center gap-1.5">
                          <ShieldOff className="h-3.5 w-3.5 text-teal-600 shrink-0" />
                          Privacy protection: DOB, exact age, residential address, and mock ID
                          number are NEVER revealed to {req.bank_organization || "the bank"}.
                        </p>

                        {/* PENDING Actions */}
                        {req.status === "PENDING" && (
                          <div className="pt-3 border-t border-slate-100 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                            <div className="flex-1 max-w-md">
                              {activeCredentials.length === 0 ? (
                                <p className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
                                  You have no active credential to prove{" "}
                                  <strong>
                                    {req.requested_attribute} {req.condition}
                                  </strong>
                                  . You can still deny this request.
                                </p>
                              ) : (
                                <select
                                  value={getSelectedCred(req.id)}
                                  onChange={(e) =>
                                    setSelectedCredMap((prev) => ({
                                      ...prev,
                                      [req.id]: e.target.value,
                                    }))
                                  }
                                  className="block w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-mono focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                                >
                                  {activeCredentials.map((c) => (
                                    <option key={c.id} value={c.credential_id}>
                                      {c.credential_id} ({c.kyc_tier || c.credential_type})
                                    </option>
                                  ))}
                                </select>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                disabled={isBusy || activeCredentials.length === 0}
                                onClick={() => handleConsent(req, "APPROVE", true)}
                                className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 hover:bg-teal-700 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                              >
                                {isBusy ? (
                                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                                ) : (
                                  <CheckCircle2 className="h-3.5 w-3.5" />
                                )}
                                APPROVE & Generate Proof
                              </button>
                              <button
                                type="button"
                                disabled={isBusy || activeCredentials.length === 0}
                                onClick={() => handleConsent(req, "APPROVE", false)}
                                className="inline-flex items-center gap-1.5 rounded-xl border border-navy-200 bg-white hover:bg-navy-50 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-navy-900 cursor-pointer"
                              >
                                Approve Only
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => handleConsent(req, "DENY", false)}
                                className="inline-flex items-center gap-1.5 rounded-xl border border-red-200 bg-white hover:bg-red-50 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-red-700 cursor-pointer"
                              >
                                <XCircle className="h-3.5 w-3.5" />
                                DENY
                              </button>
                            </div>
                          </div>
                        )}

                        {/* APPROVED — Proof not yet generated */}
                        {req.status === "APPROVED" && (
                          <div className="pt-3 border-t border-slate-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                            <p className="text-xs text-blue-800">
                              Consent approved at{" "}
                              <strong>{formatDateTime(req.consent?.granted_at)}</strong>. Ready to
                              generate privacy-preserving proof.
                            </p>
                            <button
                              type="button"
                              disabled={isBusy || activeCredentials.length === 0}
                              onClick={() => handleGenerateProof(req)}
                              className="inline-flex items-center gap-1.5 rounded-xl bg-teal-600 hover:bg-teal-700 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer self-start sm:self-auto"
                            >
                              {isBusy ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : (
                                <ShieldCheck className="h-3.5 w-3.5" />
                              )}
                              Generate Proof Now
                            </button>
                          </div>
                        )}

                        {/* DENIED */}
                        {req.status === "DENIED" && (
                          <div className="pt-3 border-t border-slate-100 text-xs text-red-700 flex items-center gap-2">
                            <XCircle className="h-4 w-4 shrink-0" />
                            Consent denied on {formatDateTime(req.consent?.created_at)}. No proof
                            was generated and no data was shared.
                          </div>
                        )}

                        {/* COMPLETED */}
                        {req.status === "COMPLETED" && req.proof && (
                          <div className="pt-3 border-t border-slate-100 space-y-2.5">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                              <span className="font-semibold text-teal-800">
                                Consent approved ({formatDateTime(req.consent?.granted_at)}) · Proof
                                generated ({req.proof.circuit_name})
                              </span>
                              <StatusBadge value={req.proof.verification_status} />
                            </div>
                            <div className="rounded-xl bg-slate-50 border border-slate-200 p-3 text-[11px] font-mono text-slate-700 break-all">
                              <p>
                                <span className="text-slate-500">Proof Hash:</span>{" "}
                                {req.proof.proof_hash}
                              </p>
                              <p className="mt-1">
                                <span className="text-slate-500">Protocol:</span>{" "}
                                {req.proof.public_signals_json?.protocol?.toUpperCase() || "GROTH16"} (
                                {req.proof.public_signals_json?.curve || "bn128"}) ·{" "}
                                <span className="text-slate-500">Disclosed Result:</span>{" "}
                                {req.proof.public_signals_json?.predicate} ={" "}
                                <strong className="text-teal-700">
                                  {String(req.proof.public_signals_json?.satisfied).toUpperCase()}
                                </strong>{" "}
                                (no DOB, address, or ID shared)
                              </p>
                              {req.proof.public_signals_json?.nullifier_hash && (
                                <p className="mt-1">
                                  <span className="text-slate-500">Nullifier:</span>{" "}
                                  {truncateHash(req.proof.public_signals_json.nullifier_hash, 12, 8)}
                                </p>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </SectionCard>
          )}

          {/* VERIFICATION HISTORY */}
          {activeTab === "history" && (
            <div className="space-y-6">
              <SectionCard
                title="Generated Proofs"
                subtitle="Cryptographic proofs produced only after your explicit consent approval"
              >
                {data.proofs.length === 0 ? (
                  <EmptyState
                    icon={FileCheck2}
                    title="No proofs generated yet"
                    description="Approve a bank verification request to generate a Poseidon-bound AGE >= 18 proof."
                  />
                ) : (
                  <div className="overflow-x-auto -mx-6 px-6">
                    <table className="min-w-full divide-y divide-slate-200 text-sm">
                      <thead>
                        <tr className="text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
                          <th className="py-3 pr-4">Circuit</th>
                          <th className="py-3 pr-4">Predicate</th>
                          <th className="py-3 pr-4">Proof Hash</th>
                          <th className="py-3 pr-4">Result</th>
                          <th className="py-3">Generated</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {data.proofs.map((proof) => (
                          <tr key={proof.id}>
                            <td className="py-3 pr-4 font-mono text-xs font-semibold text-navy-900">
                              {proof.circuit_name}
                            </td>
                            <td className="py-3 pr-4 font-mono text-xs text-slate-700">
                              {proof.public_signals_json?.predicate || "—"}
                            </td>
                            <td className="py-3 pr-4 font-mono text-xs text-slate-600">
                              {truncateHash(proof.proof_hash)}
                            </td>
                            <td className="py-3 pr-4">
                              <StatusBadge value={proof.verification_status} />
                            </td>
                            <td className="py-3 text-xs text-slate-500 whitespace-nowrap">
                              {formatDateTime(proof.created_at)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </SectionCard>

              <SectionCard
                title="Consent Decisions Log"
                subtitle="Immutable timestamps of every APPROVE and DENY action stored in PostgreSQL"
              >
                {data.consents.length === 0 ? (
                  <EmptyState
                    icon={History}
                    title="No consent decisions recorded"
                    description="Every consent approval or denial you make is logged here with a UTC timestamp."
                  />
                ) : (
                  <div className="overflow-x-auto -mx-6 px-6">
                    <table className="min-w-full divide-y divide-slate-200 text-sm">
                      <thead>
                        <tr className="text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
                          <th className="py-3 pr-4">Decision</th>
                          <th className="py-3 pr-4">Disclosed Claim</th>
                          <th className="py-3">Timestamp</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {data.consents.map((c) => (
                          <tr key={c.id}>
                            <td className="py-3 pr-4">
                              <StatusBadge value={c.decision} />
                            </td>
                            <td className="py-3 pr-4 font-mono text-xs text-slate-700">
                              {c.disclosed_claims_json?.length
                                ? c.disclosed_claims_json.join(", ")
                                : "None (Denied)"}
                            </td>
                            <td className="py-3 text-xs text-slate-500 whitespace-nowrap">
                              {formatDateTime(c.granted_at || c.created_at)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </SectionCard>
            </div>
          )}

          {/* AUDIT LOG */}
          {activeTab === "audit" && (
            <SectionCard
              title="Account Audit Trail"
              subtitle="Security, consent, and proof generation events recorded in audit_logs"
            >
              <AuditLogTable logs={data.audit_logs} />
            </SectionCard>
          )}
        </div>
      )}
    </DashboardLayout>
  );
}

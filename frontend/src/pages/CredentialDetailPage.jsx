import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  AlertCircle,
  ArrowLeft,
  CalendarClock,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  UserCheck,
} from "lucide-react";
import DashboardLayout from "../components/DashboardLayout";
import {
  AuditLogTable,
  DashboardStateView,
  SectionCard,
  StatusBadge,
} from "../components/DashboardPrimitives";
import { issuerApi } from "../lib/api";
import { formatDateTime } from "../lib/roles";

export default function CredentialDetailPage() {
  const { credentialId } = useParams();

  const [cred, setCred] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifyError, setVerifyError] = useState("");

  const [showSalt, setShowSalt] = useState(false);
  const [copiedField, setCopiedField] = useState("");

  const [expiryInput, setExpiryInput] = useState("");
  const [updatingExpiry, setUpdatingExpiry] = useState(false);
  const [expiryMessage, setExpiryMessage] = useState("");
  const [expiryError, setExpiryError] = useState("");

  const [revokeReason, setRevokeReason] = useState("");
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState("");

  const loadCredential = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) setRefreshing(true);
      else setLoading(true);
      setError("");
      try {
        const data = await issuerApi.getCredential(credentialId);
        setCred(data);
        if (data.expires_at) {
          const dt = new Date(data.expires_at);
          if (!Number.isNaN(dt.getTime())) {
            setExpiryInput(dt.toISOString().slice(0, 16));
          }
        }
      } catch (err) {
        setError(err.message || "Failed to load credential details.");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [credentialId]
  );

  useEffect(() => {
    loadCredential();
  }, [loadCredential]);

  async function copyText(field, value) {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      setTimeout(() => setCopiedField(""), 1600);
    } catch {
      // Ignore clipboard failures.
    }
  }

  async function handleVerify() {
    setVerifying(true);
    setVerifyError("");
    try {
      const result = await issuerApi.verifyCredential(credentialId);
      setVerifyResult(result);
      loadCredential(true);
    } catch (err) {
      setVerifyError(err.message || "Failed to verify credential signature.");
    } finally {
      setVerifying(false);
    }
  }

  async function handleUpdateExpiry(event) {
    event.preventDefault();
    if (!expiryInput) return;
    setUpdatingExpiry(true);
    setExpiryMessage("");
    setExpiryError("");
    try {
      const iso = new Date(expiryInput).toISOString();
      const updated = await issuerApi.updateExpiry(credentialId, iso);
      setCred(updated);
      setVerifyResult(null);
      setExpiryMessage(
        `Expiry updated and credential re-signed with Ed25519 (Status: ${updated.status}).`
      );
    } catch (err) {
      setExpiryError(err.message || "Failed to update expiry.");
    } finally {
      setUpdatingExpiry(false);
    }
  }

  async function handleRevoke(event) {
    event.preventDefault();
    setRevoking(true);
    setRevokeError("");
    try {
      const updated = await issuerApi.revokeCredential(
        credentialId,
        revokeReason.trim() || "Revoked by identity issuer"
      );
      setCred(updated);
      setRevokeReason("");
      setVerifyResult(null);
    } catch (err) {
      setRevokeError(err.message || "Failed to revoke credential.");
    } finally {
      setRevoking(false);
    }
  }

  return (
    <DashboardLayout
      title={cred ? cred.credential_id : "Credential Details"}
      subtitle="Cryptographic commitment, Ed25519 signature verification, expiry, and revocation controls."
      onRefresh={() => loadCredential(true)}
      refreshing={refreshing}
    >
      <div className="mb-5">
        <Link
          to="/dashboard/issuer?tab=registry"
          className="inline-flex items-center gap-1.5 text-sm font-medium text-navy-700 hover:text-teal-700 transition"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Credential Registry
        </Link>
      </div>

      <DashboardStateView
        loading={loading}
        error={!loading ? error : ""}
        onRetry={() => loadCredential(false)}
      />

      {!loading && !error && cred && (
        <div className="space-y-6">
          {/* Summary Header Card */}
          <div className="rounded-2xl bg-white border border-slate-200 p-6 shadow-xs flex flex-col lg:flex-row lg:items-center justify-between gap-5">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <StatusBadge value={cred.status} />
                <span className="rounded-full bg-navy-50 px-2.5 py-0.5 text-[11px] font-semibold text-navy-700">
                  {cred.mock_identity.kyc_tier}
                </span>
                <span className="rounded-full bg-amber-50 px-2.5 py-0.5 text-[11px] font-semibold text-amber-800 ring-1 ring-inset ring-amber-600/20">
                  MOCK IDENTITY · NOT AADHAAR
                </span>
              </div>
              <h2 className="mt-3 text-xl font-bold font-mono text-navy-900">
                {cred.credential_id}
              </h2>
              <p className="mt-1 text-xs text-slate-500">
                Type: <span className="font-semibold text-navy-900">{cred.credential_type}</span> ·
                Issued: {formatDateTime(cred.issued_at)} · Expires:{" "}
                {formatDateTime(cred.expires_at)}
              </p>
              {cred.revoked_at && (
                <p className="mt-2 text-xs text-red-700 font-medium">
                  Revoked on {formatDateTime(cred.revoked_at)}
                  {cred.revocation_reason ? ` — ${cred.revocation_reason}` : ""}
                </p>
              )}
            </div>

            <button
              type="button"
              onClick={handleVerify}
              disabled={verifying}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-teal-600 hover:bg-teal-700 disabled:opacity-60 px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition cursor-pointer shrink-0"
            >
              {verifying ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <ShieldCheck className="h-4 w-4" />
              )}
              {verifying ? "Verifying…" : "Verify Signature & Commitment"}
            </button>
          </div>

          {/* Live Cryptographic Verification Verdict */}
          {verifyError && (
            <div className="rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700 flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              {verifyError}
            </div>
          )}

          {verifyResult && (
            <div
              className={`rounded-2xl border p-5 ${
                verifyResult.overall_valid
                  ? "bg-teal-50 border-teal-200"
                  : "bg-red-50 border-red-200"
              }`}
            >
              <div className="flex items-start gap-3">
                {verifyResult.overall_valid ? (
                  <CheckCircle2 className="h-5 w-5 text-teal-700 shrink-0 mt-0.5" />
                ) : (
                  <ShieldX className="h-5 w-5 text-red-700 shrink-0 mt-0.5" />
                )}
                <div className="flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-bold text-navy-900">{verifyResult.message}</h3>
                    <StatusBadge value={verifyResult.effective_status} />
                  </div>
                  <div className="mt-3 grid sm:grid-cols-3 gap-3 text-xs">
                    <div className="rounded-lg bg-white/80 p-3 border border-slate-200/70">
                      <p className="text-slate-500">Ed25519 Signature</p>
                      <p
                        className={`mt-1 font-semibold ${
                          verifyResult.signature_valid ? "text-teal-700" : "text-red-700"
                        }`}
                      >
                        {verifyResult.signature_valid ? "VALID" : "INVALID"}
                      </p>
                    </div>
                    <div className="rounded-lg bg-white/80 p-3 border border-slate-200/70">
                      <p className="text-slate-500">Poseidon Commitment</p>
                      <p
                        className={`mt-1 font-semibold ${
                          verifyResult.commitment_valid ? "text-teal-700" : "text-red-700"
                        }`}
                      >
                        {verifyResult.commitment_valid ? "MATCHED" : "MISMATCH"}
                      </p>
                    </div>
                    <div className="rounded-lg bg-white/80 p-3 border border-slate-200/70">
                      <p className="text-slate-500">Verified At</p>
                      <p className="mt-1 font-medium text-navy-900">
                        {formatDateTime(verifyResult.verified_at)}
                      </p>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          <div className="grid lg:grid-cols-2 gap-6">
            {/* Mock Identity Details */}
            <SectionCard
              title="Mock Identity Details"
              subtitle={`Holder account: ${cred.holder_email}`}
              action={<UserCheck className="h-4.5 w-4.5 text-teal-600" />}
            >
              <dl className="grid sm:grid-cols-2 gap-4 text-sm">
                <DetailRow label="Full Name" value={cred.mock_identity.full_name} />
                <DetailRow label="Date of Birth" value={cred.mock_identity.date_of_birth} />
                <DetailRow
                  label="Mock ID Number"
                  value={cred.mock_identity.mock_id_number}
                  mono
                />
                <DetailRow label="Citizenship" value={cred.mock_identity.citizenship} />
                <DetailRow label="KYC Tier" value={cred.mock_identity.kyc_tier} />
                <DetailRow label="Schema Version" value={`v${cred.schema_version}`} />
                <div className="sm:col-span-2">
                  <DetailRow label="Address (Mock)" value={cred.mock_identity.address} />
                </div>
              </dl>
            </SectionCard>

            {/* Lifecycle Controls */}
            <SectionCard
              title="Expiry & Revocation Controls"
              subtitle="Authorized issuer lifecycle management"
              action={<CalendarClock className="h-4.5 w-4.5 text-navy-700" />}
            >
              <div className="space-y-6">
                {/* Update Expiry */}
                <form onSubmit={handleUpdateExpiry} className="space-y-3">
                  <label htmlFor="det-expiry" className="block text-xs font-semibold text-navy-900">
                    Update Expiry Timestamp (UTC / Local)
                  </label>
                  <div className="flex flex-col sm:flex-row gap-2.5">
                    <input
                      id="det-expiry"
                      type="datetime-local"
                      required
                      disabled={cred.status === "REVOKED" || updatingExpiry}
                      value={expiryInput}
                      onChange={(e) => setExpiryInput(e.target.value)}
                      className="flex-1 rounded-xl border border-slate-300 px-3.5 py-2 text-sm disabled:bg-slate-100 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                    />
                    <button
                      type="submit"
                      disabled={cred.status === "REVOKED" || updatingExpiry}
                      className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-navy-900 hover:bg-navy-800 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                    >
                      {updatingExpiry && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                      Update & Re-Sign
                    </button>
                  </div>
                  {expiryMessage && (
                    <p className="text-xs text-teal-700 font-medium">{expiryMessage}</p>
                  )}
                  {expiryError && <p className="text-xs text-red-700">{expiryError}</p>}
                </form>

                <hr className="border-slate-100" />

                {/* Revoke Credential */}
                {cred.status === "REVOKED" ? (
                  <div className="rounded-xl bg-red-50 border border-red-200 p-4 flex items-start gap-2.5 text-xs text-red-700">
                    <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
                    <div>
                      <p className="font-semibold">This credential is permanently revoked.</p>
                      <p className="mt-0.5">
                        Reason: {cred.revocation_reason || "Revoked by identity issuer"}
                      </p>
                    </div>
                  </div>
                ) : (
                  <form onSubmit={handleRevoke} className="space-y-3">
                    <label
                      htmlFor="det-revoke"
                      className="block text-xs font-semibold text-red-700"
                    >
                      Revoke Credential
                    </label>
                    <input
                      id="det-revoke"
                      type="text"
                      minLength={3}
                      maxLength={300}
                      value={revokeReason}
                      onChange={(e) => setRevokeReason(e.target.value)}
                      placeholder="Reason (e.g. Suspected compromise or holder request)"
                      className="block w-full rounded-xl border border-red-200 px-3.5 py-2 text-sm focus:border-red-500 focus:outline-none focus:ring-2 focus:ring-red-500/20"
                    />
                    {revokeError && <p className="text-xs text-red-700">{revokeError}</p>}
                    <button
                      type="submit"
                      disabled={revoking}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-red-600 hover:bg-red-700 disabled:opacity-60 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                    >
                      {revoking ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <ShieldAlert className="h-3.5 w-3.5" />
                      )}
                      Revoke Credential
                    </button>
                  </form>
                )}
              </div>
            </SectionCard>
          </div>

          {/* Cryptographic Artifacts */}
          <SectionCard
            title="Poseidon Commitment & Ed25519 Signature"
            subtitle={`Scheme: ${cred.poseidon_version} · Algorithm: ${cred.signature_algorithm} · Key ID: ${cred.issuer_key_id || "—"}`}
            action={<KeyRound className="h-4.5 w-4.5 text-teal-600" />}
          >
            <div className="space-y-5">
              <CopyableCodeField
                label="Poseidon Commitment (Hex)"
                value={cred.commitment_hash}
                copied={copiedField === "hex"}
                onCopy={() => copyText("hex", cred.commitment_hash)}
              />

              {cred.commitment_dec && (
                <CopyableCodeField
                  label="Poseidon Commitment (BN254 Field Decimal)"
                  value={cred.commitment_dec}
                  copied={copiedField === "dec"}
                  onCopy={() => copyText("dec", cred.commitment_dec)}
                />
              )}

              <div>
                <p className="text-xs font-semibold text-slate-600 mb-2">
                  Canonical ZKP Circuit Input Order ({cred.commitment_fields.length} elements)
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {cred.commitment_fields.map((field, idx) => (
                    <span
                      key={field}
                      className="inline-flex items-center gap-1 rounded-md bg-navy-50 px-2.5 py-1 text-[11px] font-mono text-navy-800"
                    >
                      <span className="text-teal-700 font-bold">{idx + 1}.</span>
                      {field}
                    </span>
                  ))}
                </div>
              </div>

              {cred.commitment_salt && (
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <span className="text-xs font-semibold text-slate-600">
                      Commitment Salt (Field Blinding Factor)
                    </span>
                    <button
                      type="button"
                      onClick={() => setShowSalt((s) => !s)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:text-teal-800 cursor-pointer"
                    >
                      {showSalt ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                      {showSalt ? "Hide" : "Reveal"}
                    </button>
                  </div>
                  <div className="rounded-xl bg-slate-50 border border-slate-200 px-3.5 py-2.5 font-mono text-xs text-navy-900 break-all">
                    {showSalt ? cred.commitment_salt : "••••••••••••••••••••••••••••••••••••••••"}
                  </div>
                </div>
              )}

              <CopyableCodeField
                label="Ed25519 Signature (Base64)"
                value={cred.signature_ed25519 || "—"}
                copied={copiedField === "sig"}
                onCopy={() => copyText("sig", cred.signature_ed25519)}
              />

              <CopyableCodeField
                label="Issuer Ed25519 Public Key (Base64 — Private Key Never Exposed)"
                value={cred.issuer_public_key || "—"}
                copied={copiedField === "pub"}
                onCopy={() => copyText("pub", cred.issuer_public_key)}
              />
            </div>
          </SectionCard>

          {/* Audit Trail for this credential */}
          <SectionCard
            title="Credential Audit Trail"
            subtitle={`Events recorded for ${cred.credential_id}`}
          >
            <AuditLogTable logs={cred.audit_logs} />
          </SectionCard>
        </div>
      )}
    </DashboardLayout>
  );
}

function DetailRow({ label, value, mono = false }) {
  return (
    <div>
      <dt className="text-xs font-medium text-slate-500">{label}</dt>
      <dd className={`mt-0.5 text-sm font-semibold text-navy-900 ${mono ? "font-mono" : ""}`}>
        {value || "—"}
      </dd>
    </div>
  );
}

function CopyableCodeField({ label, value, copied, onCopy }) {
  return (
    <div>
      <div className="flex items-center justify-between mb-1.5">
        <span className="text-xs font-semibold text-slate-600">{label}</span>
        {value && value !== "—" && (
          <button
            type="button"
            onClick={onCopy}
            className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:text-teal-800 cursor-pointer"
          >
            {copied ? <CheckCircle2 className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? "Copied" : "Copy"}
          </button>
        )}
      </div>
      <div className="rounded-xl bg-slate-50 border border-slate-200 px-3.5 py-2.5 font-mono text-xs text-navy-900 break-all">
        {value}
      </div>
    </div>
  );
}

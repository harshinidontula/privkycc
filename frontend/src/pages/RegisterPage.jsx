import { useState } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  Building2,
  Eye,
  EyeOff,
  Landmark,
  Loader2,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import BrandLogo from "../components/BrandLogo";
import { useAuth } from "../context/AuthContext";
import { ROLE_META, ROLES, getDashboardPath } from "../lib/roles";

const ROLE_OPTIONS = [
  { key: ROLES.USER, icon: UserCheck },
  { key: ROLES.IDENTITY_ISSUER, icon: Building2 },
  { key: ROLES.BANK, icon: Landmark },
];

export default function RegisterPage() {
  const { register, isAuthenticated, user } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const initialRoleParam = searchParams.get("role");
  const initialRole = ROLE_META[initialRoleParam] ? initialRoleParam : ROLES.USER;

  const [role, setRole] = useState(initialRole);
  const [fullName, setFullName] = useState("");
  const [organizationName, setOrganizationName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  if (isAuthenticated && user) {
    return <Navigate to={getDashboardPath(user.role)} replace />;
  }

  const requiresOrg = ROLE_META[role]?.requiresOrganization;

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");

    if (password.length < 8) {
      setError("Password must be at least 8 characters long.");
      return;
    }

    if (requiresOrg && !organizationName.trim()) {
      setError("Organization name is required for Identity Issuer and Bank accounts.");
      return;
    }

    setSubmitting(true);
    try {
      const createdUser = await register({
        full_name: fullName.trim(),
        email: email.trim(),
        password,
        role,
        organization_name: requiresOrg ? organizationName.trim() : null,
      });
      if (!createdUser?.role) {
        setError("Registration succeeded, but no valid user role was returned. Please sign in.");
        return;
      }
      navigate(getDashboardPath(createdUser.role), { replace: true });
    } catch (err) {
      setError(err?.message || "Unable to create account. Please review your details.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen grid lg:grid-cols-12 bg-slate-50">
      {/* Left Brand Panel */}
      <div className="hidden lg:flex lg:col-span-5 bg-navy-900 text-white p-12 flex-col justify-between relative overflow-hidden">
        <div className="absolute -top-24 -right-24 h-80 w-80 rounded-full bg-teal-500/15 blur-3xl pointer-events-none" />
        <Link to="/" className="relative z-10 w-fit">
          <BrandLogo inverted size="lg" />
        </Link>

        <div className="relative z-10 max-w-sm">
          <span className="inline-flex items-center gap-1.5 rounded-full bg-teal-500/15 px-3 py-1 text-xs font-medium text-teal-300 ring-1 ring-teal-400/25">
            <ShieldCheck className="h-3.5 w-3.5" />
            Role-Scoped Onboarding
          </span>
          <h2 className="mt-5 text-3xl font-bold tracking-tight leading-tight">
            Create your PrivKYC account
          </h2>
          <p className="mt-4 text-sm text-slate-300 leading-relaxed">
            Choose your participation role in the identity ecosystem. Each role receives a
            dedicated, server-protected dashboard backed by Neon PostgreSQL.
          </p>

          <div className="mt-8 space-y-3 text-xs text-slate-300">
            <div className="rounded-lg bg-white/5 p-3 ring-1 ring-white/10">
              <strong className="text-white">USER</strong> — Manage personal credentials and consent.
            </div>
            <div className="rounded-lg bg-white/5 p-3 ring-1 ring-white/10">
              <strong className="text-white">IDENTITY_ISSUER</strong> — Issue identity commitments.
            </div>
            <div className="rounded-lg bg-white/5 p-3 ring-1 ring-white/10">
              <strong className="text-white">BANK</strong> — Request and verify KYC proofs.
            </div>
          </div>
        </div>

        <p className="relative z-10 text-xs text-slate-400">
          Your Identity. Your Privacy. Your Control.
        </p>
      </div>

      {/* Right Form Panel */}
      <div className="lg:col-span-7 flex flex-col justify-center px-6 py-10 sm:px-12">
        <div className="w-full max-w-lg mx-auto">
          <div className="lg:hidden mb-8">
            <Link to="/">
              <BrandLogo showTagline />
            </Link>
          </div>

          <div className="rounded-2xl bg-white p-8 shadow-sm border border-slate-200">
            <h1 className="text-2xl font-bold tracking-tight text-navy-900">Get started</h1>
            <p className="mt-1.5 text-sm text-slate-600">
              Select your role and create a securely hashed account.
            </p>

            {error && (
              <div
                role="alert"
                className="mt-5 flex items-start gap-2.5 rounded-xl bg-red-50 border border-red-200 px-3.5 py-3 text-sm text-red-700"
              >
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="mt-6 space-y-5">
              {/* Role Selector */}
              <div>
                <span className="block text-sm font-medium text-navy-900 mb-2">Account role</span>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  {ROLE_OPTIONS.map(({ key, icon: Icon }) => {
                    const meta = ROLE_META[key];
                    const selected = role === key;
                    return (
                      <button
                        key={key}
                        type="button"
                        onClick={() => setRole(key)}
                        className={`rounded-xl border p-3 text-left transition cursor-pointer ${
                          selected
                            ? "border-teal-600 bg-teal-50/70 ring-1 ring-teal-600"
                            : "border-slate-200 bg-white hover:border-slate-300"
                        }`}
                      >
                        <Icon
                          className={`h-4 w-4 ${selected ? "text-teal-700" : "text-navy-700"}`}
                        />
                        <p className="mt-2 text-xs font-bold text-navy-900">{meta.label}</p>
                        <p className="text-[10px] font-mono text-slate-500 mt-0.5 truncate">
                          {meta.shortLabel}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div>
                <label htmlFor="reg-name" className="block text-sm font-medium text-navy-900">
                  Full name
                </label>
                <input
                  id="reg-name"
                  type="text"
                  required
                  minLength={2}
                  maxLength={150}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Morgan"
                  className="mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-navy-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                />
              </div>

              {requiresOrg && (
                <div>
                  <label htmlFor="reg-org" className="block text-sm font-medium text-navy-900">
                    {role === ROLES.BANK ? "Bank / Institution name" : "Issuer organization name"}
                  </label>
                  <input
                    id="reg-org"
                    type="text"
                    required
                    maxLength={180}
                    value={organizationName}
                    onChange={(e) => setOrganizationName(e.target.value)}
                    placeholder={
                      role === ROLES.BANK
                        ? "Meridian National Bank"
                        : "CivicTrust Identity Authority"
                    }
                    className="mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-navy-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                  />
                </div>
              )}

              <div>
                <label htmlFor="reg-email" className="block text-sm font-medium text-navy-900">
                  Email address
                </label>
                <input
                  id="reg-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@institution.com"
                  className="mt-1.5 block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-navy-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                />
              </div>

              <div>
                <label htmlFor="reg-password" className="block text-sm font-medium text-navy-900">
                  Password
                </label>
                <div className="relative mt-1.5">
                  <input
                    id="reg-password"
                    type={showPassword ? "text" : "password"}
                    required
                    minLength={8}
                    maxLength={72}
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="At least 8 characters"
                    className="block w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 pr-10 text-sm text-navy-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-500/20"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-400 hover:text-navy-800 cursor-pointer"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
                <p className="mt-1 text-xs text-slate-500">
                  Stored securely as a salted bcrypt hash — never plaintext.
                </p>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-navy-900 hover:bg-navy-800 disabled:opacity-60 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition cursor-pointer"
              >
                {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
                {submitting ? "Creating account…" : `Create ${ROLE_META[role].label} Account`}
              </button>
            </form>

            <p className="mt-6 text-center text-sm text-slate-600">
              Already have an account?{" "}
              <Link to="/login" className="font-semibold text-teal-700 hover:text-teal-800">
                Sign in
              </Link>
            </p>
          </div>

          <p className="mt-6 text-center text-xs text-slate-500">
            <Link to="/" className="hover:text-navy-900 transition">
              ← Back to PrivKYC Home
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}

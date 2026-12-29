import { useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { AlertCircle, Eye, EyeOff, Loader2, Lock, ShieldCheck } from "lucide-react";
import BrandLogo from "../components/BrandLogo";
import { useAuth } from "../context/AuthContext";
import { getDashboardPath } from "../lib/roles";

export default function LoginPage() {
  const { login, isAuthenticated, user } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  if (isAuthenticated && user) {
    return <Navigate to={getDashboardPath(user.role)} replace />;
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const signedInUser = await login({ email: email.trim(), password });
      if (!signedInUser?.role) {
        setError("Login succeeded, but no valid user role was returned. Please try again.");
        return;
      }
      navigate(getDashboardPath(signedInUser.role), { replace: true });
    } catch (err) {
      setError(err?.message || "Unable to sign in. Please check your credentials.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen grid lg:grid-cols-12 bg-slate-50">
      {/* Left Brand Panel */}
      <div className="hidden lg:flex lg:col-span-5 bg-navy-900 text-white p-12 flex-col justify-between relative overflow-hidden">
        <div className="absolute -bottom-24 -right-24 h-80 w-80 rounded-full bg-teal-500/15 blur-3xl pointer-events-none" />
        <Link to="/" className="relative z-10 w-fit">
          <BrandLogo inverted size="lg" />
        </Link>

        <div className="relative z-10 max-w-sm">
          <span className="inline-flex items-center gap-1.5 rounded-full bg-teal-500/15 px-3 py-1 text-xs font-medium text-teal-300 ring-1 ring-teal-400/25">
            <ShieldCheck className="h-3.5 w-3.5" />
            Protected Access
          </span>
          <h2 className="mt-5 text-3xl font-bold tracking-tight leading-tight">
            Your Identity. Your Privacy. Your Control.
          </h2>
          <p className="mt-4 text-sm text-slate-300 leading-relaxed">
            Sign in with your verified PrivKYC account to access your role-specific workspace —
            authenticated via FastAPI, bcrypt, and signed JWT tokens.
          </p>
        </div>

        <div className="relative z-10 flex items-center gap-2 text-xs text-slate-400">
          <Lock className="h-4 w-4 text-teal-400" />
          All sign-in events are securely recorded in audit_logs.
        </div>
      </div>

      {/* Right Form Panel */}
      <div className="lg:col-span-7 flex flex-col justify-center px-6 py-12 sm:px-12">
        <div className="w-full max-w-md mx-auto">
          <div className="lg:hidden mb-8">
            <Link to="/">
              <BrandLogo showTagline />
            </Link>
          </div>

          <div className="rounded-2xl bg-white p-8 shadow-sm border border-slate-200">
            <h1 className="text-2xl font-bold tracking-tight text-navy-900">Sign in to PrivKYC</h1>
            <p className="mt-1.5 text-sm text-slate-600">
              Enter your credentials to open your role-based dashboard.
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
              <div>
                <label htmlFor="login-email" className="block text-sm font-medium text-navy-900">
                  Email address
                </label>
                <input
                  id="login-email"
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
                <label htmlFor="login-password" className="block text-sm font-medium text-navy-900">
                  Password
                </label>
                <div className="relative mt-1.5">
                  <input
                    id="login-password"
                    type={showPassword ? "text" : "password"}
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter your password"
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
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-teal-600 hover:bg-teal-700 disabled:opacity-60 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition cursor-pointer"
              >
                {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
                {submitting ? "Signing in…" : "Sign In"}
              </button>
            </form>

            <p className="mt-6 text-center text-sm text-slate-600">
              Don&apos;t have an account?{" "}
              <Link to="/register" className="font-semibold text-teal-700 hover:text-teal-800">
                Create one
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

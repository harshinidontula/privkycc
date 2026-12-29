import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  ArrowRight,
  Building2,
  CheckCircle2,
  Database,
  FileCheck2,
  KeyRound,
  Landmark,
  Lock,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import BrandLogo from "../components/BrandLogo";
import { useAuth } from "../context/AuthContext";
import { healthApi } from "../lib/api";
import { getDashboardPath } from "../lib/roles";

const ROLE_CARDS = [
  {
    role: "USER",
    title: "Identity Holder",
    badge: "USER",
    icon: UserCheck,
    description:
      "Own your verified identity credentials, review incoming bank requests, and decide precisely what claims to disclose.",
    points: [
      "Private credential wallet & status view",
      "Granular consent grant & revocation history",
      "Zero-knowledge proof audit trail",
    ],
  },
  {
    role: "IDENTITY_ISSUER",
    title: "Identity Issuer",
    badge: "IDENTITY_ISSUER",
    icon: Building2,
    description:
      "Trusted agencies and KYC providers issuing cryptographic identity commitments without storing raw bank interactions.",
    points: [
      "Dedicated issuer compliance workspace",
      "Credential commitment & lifecycle tracking",
      "Immutable issuance audit records",
    ],
  },
  {
    role: "BANK",
    title: "Bank / Verifier",
    badge: "BANK",
    icon: Landmark,
    description:
      "Financial institutions requesting minimal KYC assertions and verifying proofs without collecting excess PII.",
    points: [
      "Scoped verification request management",
      "Cryptographic proof verification log",
      "Regulatory-ready audit visibility",
    ],
  },
];

const SECURITY_PILLARS = [
  {
    icon: KeyRound,
    title: "Secure Auth & Hashing",
    description: "Salted bcrypt password hashing paired with signed, expiring HS256 JWT tokens.",
  },
  {
    icon: Lock,
    title: "Role-Based Isolation",
    description: "Strict FastAPI RBAC guards separating USER, IDENTITY_ISSUER, and BANK routes.",
  },
  {
    icon: Database,
    title: "Neon PostgreSQL + ORM",
    description:
      "Six normalized SQLAlchemy tables covering users, credentials, requests, consents, proofs, and logs.",
  },
  {
    icon: FileCheck2,
    title: "Continuous Audit Trail",
    description: "Every registration, sign-in, failed attempt, and sign-out is recorded in audit_logs.",
  },
];

export default function LandingPage() {
  const { isAuthenticated, user } = useAuth();
  const [health, setHealth] = useState({ state: "checking", api: null, db: null });

  useEffect(() => {
    const controller = new AbortController();
    Promise.allSettled([
      healthApi.api(controller.signal),
      healthApi.database(controller.signal),
    ]).then(([apiRes, dbRes]) => {
      if (controller.signal.aborted) return;
      const apiOk = apiRes.status === "fulfilled" && apiRes.value?.status === "ok";
      const dbData = dbRes.status === "fulfilled" ? dbRes.value : null;
      const dbOk = Boolean(dbData?.connected && dbData?.status === "ok");

      setHealth({
        state: apiOk && dbOk ? "healthy" : apiOk ? "degraded" : "offline",
        api: apiRes.status === "fulfilled" ? apiRes.value : null,
        db: dbData,
      });
    });
    return () => controller.abort();
  }, []);

  const dashboardPath = user ? getDashboardPath(user.role) : "/login";

  return (
    <div className="min-h-screen bg-white text-navy-900 flex flex-col">
      {/* Header */}
      <header className="sticky top-0 z-30 bg-white/90 backdrop-blur-md border-b border-slate-200/80">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <Link to="/" className="shrink-0">
            <BrandLogo />
          </Link>

          <nav className="hidden md:flex items-center gap-8 text-sm font-medium text-slate-600">
            <a href="#architecture" className="hover:text-navy-900 transition">
              Architecture
            </a>
            <a href="#roles" className="hover:text-navy-900 transition">
              Roles
            </a>
            <a href="#security" className="hover:text-navy-900 transition">
              Security
            </a>
            <a href="#status" className="hover:text-navy-900 transition">
              Status
            </a>
          </nav>

          <div className="flex items-center gap-2.5">
            {isAuthenticated ? (
              <Link
                to={dashboardPath}
                className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 hover:bg-teal-700 px-4 py-2 text-sm font-semibold text-white shadow-xs transition"
              >
                Open Dashboard
                <ArrowRight className="h-4 w-4" />
              </Link>
            ) : (
              <>
                <Link
                  to="/login"
                  className="rounded-lg px-3.5 py-2 text-sm font-medium text-navy-800 hover:bg-slate-100 transition"
                >
                  Sign In
                </Link>
                <Link
                  to="/register"
                  className="inline-flex items-center gap-1.5 rounded-lg bg-navy-900 hover:bg-navy-800 px-4 py-2 text-sm font-semibold text-white shadow-xs transition"
                >
                  Get Started
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1">
        {/* Hero */}
        <section className="relative overflow-hidden border-b border-slate-100">
          <div className="absolute inset-0 bg-grid-subtle opacity-60 pointer-events-none" />
          <div className="absolute -top-32 right-0 h-96 w-96 rounded-full bg-teal-100/50 blur-3xl pointer-events-none" />
          <div className="absolute bottom-0 -left-24 h-80 w-80 rounded-full bg-navy-100/60 blur-3xl pointer-events-none" />

          <div className="relative max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-20 lg:py-28">
            <div className="grid lg:grid-cols-12 gap-12 items-center">
              <div className="lg:col-span-7">
                <div className="inline-flex items-center gap-2 rounded-full bg-teal-50 px-3.5 py-1.5 text-xs font-semibold text-teal-700 ring-1 ring-inset ring-teal-600/20">
                  <ShieldCheck className="h-4 w-4" />
                  Phase 1 Foundation · Privacy-Preserving KYC Platform
                </div>

                <h1 className="mt-6 text-4xl sm:text-5xl lg:text-6xl font-bold tracking-tight text-navy-900 leading-[1.08]">
                  Priv<span className="text-teal-600">KYC</span>
                </h1>
                <p className="mt-3 text-xl sm:text-2xl font-semibold text-navy-700 tracking-tight">
                  Your Identity. Your Privacy. Your Control.
                </p>

                <p className="mt-5 text-base sm:text-lg text-slate-600 max-w-xl leading-relaxed">
                  A modern foundation for consent-first identity verification connecting users,
                  trusted identity issuers, and banks through a secure Python FastAPI backend and
                  Neon PostgreSQL database.
                </p>

                <div className="mt-8 flex flex-wrap items-center gap-3.5">
                  <Link
                    to={isAuthenticated ? dashboardPath : "/register"}
                    className="inline-flex items-center gap-2 rounded-xl bg-teal-600 hover:bg-teal-700 px-6 py-3 text-sm font-semibold text-white shadow-sm transition"
                  >
                    {isAuthenticated ? "Go to Your Dashboard" : "Create an Account"}
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                  {!isAuthenticated && (
                    <Link
                      to="/login"
                      className="inline-flex items-center gap-2 rounded-xl bg-white hover:bg-slate-50 px-6 py-3 text-sm font-semibold text-navy-900 ring-1 ring-inset ring-slate-300 transition"
                    >
                      Sign In
                    </Link>
                  )}
                </div>

                <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-xs font-medium text-slate-600">
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="h-4 w-4 text-teal-600" />
                    React + Vite + Tailwind
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="h-4 w-4 text-teal-600" />
                    FastAPI + SQLAlchemy
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="h-4 w-4 text-teal-600" />
                    Neon PostgreSQL
                  </span>
                </div>
              </div>

              {/* Architecture Visual Card */}
              <div className="lg:col-span-5" id="architecture">
                <div className="rounded-2xl bg-navy-900 p-6 sm:p-8 text-white shadow-xl ring-1 ring-white/10">
                  <div className="flex items-center justify-between pb-5 border-b border-white/10">
                    <div>
                      <p className="text-[11px] font-semibold uppercase tracking-widest text-teal-400">
                        Trust Architecture
                      </p>
                      <h2 className="mt-1 text-lg font-semibold">Three-Party KYC Model</h2>
                    </div>
                    <span className="rounded-full bg-teal-500/15 px-2.5 py-1 text-[11px] font-medium text-teal-300 ring-1 ring-teal-400/25">
                      Phase 1 Ready
                    </span>
                  </div>

                  <div className="mt-6 space-y-3.5">
                    <div className="rounded-xl bg-white/5 p-4 ring-1 ring-white/10 flex items-start gap-3.5">
                      <div className="h-9 w-9 rounded-lg bg-teal-500/20 text-teal-300 flex items-center justify-center shrink-0">
                        <Building2 className="h-4.5 w-4.5" />
                      </div>
                      <div>
                        <p className="text-sm font-semibold">1. Identity Issuer</p>
                        <p className="text-xs text-slate-300 mt-0.5 leading-relaxed">
                          Verifies source documents and anchors signed credential commitments.
                        </p>
                      </div>
                    </div>

                    <div className="rounded-xl bg-white/10 p-4 ring-1 ring-teal-400/30 flex items-start gap-3.5">
                      <div className="h-9 w-9 rounded-lg bg-teal-500 text-navy-950 flex items-center justify-center shrink-0">
                        <UserCheck className="h-4.5 w-4.5" />
                      </div>
                      <div>
                        <p className="text-sm font-semibold">2. Identity Holder (User)</p>
                        <p className="text-xs text-slate-200 mt-0.5 leading-relaxed">
                          Retains full control over credentials, consent decisions, and disclosures.
                        </p>
                      </div>
                    </div>

                    <div className="rounded-xl bg-white/5 p-4 ring-1 ring-white/10 flex items-start gap-3.5">
                      <div className="h-9 w-9 rounded-lg bg-teal-500/20 text-teal-300 flex items-center justify-center shrink-0">
                        <Landmark className="h-4.5 w-4.5" />
                      </div>
                      <div>
                        <p className="text-sm font-semibold">3. Bank / Verifier</p>
                        <p className="text-xs text-slate-300 mt-0.5 leading-relaxed">
                          Requests targeted KYC verification and logs proof outcomes for audit.
                        </p>
                      </div>
                    </div>
                  </div>

                  <p className="mt-6 pt-4 border-t border-white/10 text-[11px] text-slate-400">
                    Zero-knowledge proof circuits are reserved in{" "}
                    <code className="text-teal-300">circuits/</code> for Phase 2.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Roles Section */}
        <section id="roles" className="py-20 bg-slate-50/70 border-b border-slate-100">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            <div className="max-w-2xl">
              <p className="text-xs font-semibold uppercase tracking-widest text-teal-700">
                Role-Based Dashboards
              </p>
              <h2 className="mt-2 text-3xl font-bold tracking-tight text-navy-900">
                Purpose-built workspaces for every participant
              </h2>
              <p className="mt-3 text-slate-600">
                Every account is authenticated against PostgreSQL with strict role guards on both
                API endpoints and frontend routes.
              </p>
            </div>

            <div className="mt-12 grid md:grid-cols-3 gap-6">
              {ROLE_CARDS.map((card) => {
                const Icon = card.icon;
                return (
                  <div
                    key={card.role}
                    className="group rounded-2xl bg-white p-7 border border-slate-200 shadow-xs hover:border-teal-300 hover:shadow-md transition flex flex-col"
                  >
                    <div className="flex items-center justify-between">
                      <div className="h-11 w-11 rounded-xl bg-navy-900 text-teal-400 flex items-center justify-center">
                        <Icon className="h-5 w-5" />
                      </div>
                      <span className="rounded-full bg-navy-50 px-2.5 py-1 text-[11px] font-semibold text-navy-700 font-mono">
                        {card.badge}
                      </span>
                    </div>

                    <h3 className="mt-5 text-lg font-bold text-navy-900">{card.title}</h3>
                    <p className="mt-2 text-sm text-slate-600 leading-relaxed">
                      {card.description}
                    </p>

                    <ul className="mt-5 space-y-2.5 text-sm text-slate-700 flex-1">
                      {card.points.map((point) => (
                        <li key={point} className="flex items-start gap-2">
                          <CheckCircle2 className="h-4 w-4 text-teal-600 shrink-0 mt-0.5" />
                          <span>{point}</span>
                        </li>
                      ))}
                    </ul>

                    <Link
                      to={`/register?role=${card.role}`}
                      className="mt-6 inline-flex items-center gap-1.5 text-sm font-semibold text-teal-700 hover:text-teal-800"
                    >
                      Register as {card.title}
                      <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-0.5" />
                    </Link>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Security Pillars */}
        <section id="security" className="py-20 bg-white border-b border-slate-100">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            <div className="text-center max-w-2xl mx-auto">
              <p className="text-xs font-semibold uppercase tracking-widest text-teal-700">
                Foundation Engineering
              </p>
              <h2 className="mt-2 text-3xl font-bold tracking-tight text-navy-900">
                Built with zero shortcuts or dummy auth
              </h2>
              <p className="mt-3 text-slate-600">
                All authentication, authorization, and audit logging run exclusively in Python
                FastAPI backed by SQLAlchemy and Neon PostgreSQL.
              </p>
            </div>

            <div className="mt-12 grid sm:grid-cols-2 lg:grid-cols-4 gap-6">
              {SECURITY_PILLARS.map((pillar) => {
                const Icon = pillar.icon;
                return (
                  <div
                    key={pillar.title}
                    className="rounded-xl border border-slate-200 bg-slate-50/50 p-6"
                  >
                    <div className="h-10 w-10 rounded-lg bg-teal-50 text-teal-700 ring-1 ring-inset ring-teal-600/20 flex items-center justify-center">
                      <Icon className="h-5 w-5" />
                    </div>
                    <h3 className="mt-4 text-sm font-bold text-navy-900">{pillar.title}</h3>
                    <p className="mt-1.5 text-xs text-slate-600 leading-relaxed">
                      {pillar.description}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Live System Status */}
        <section id="status" className="py-14 bg-slate-50">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            <div className="rounded-2xl bg-white border border-slate-200 p-6 sm:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
              <div className="flex items-start gap-4">
                <div className="h-11 w-11 rounded-xl bg-navy-50 text-navy-800 flex items-center justify-center shrink-0">
                  <Activity className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-navy-900">
                    Live Backend & Database Health
                  </h3>
                  <p className="mt-1 text-sm text-slate-600">
                    Directly queries <code className="text-xs font-mono bg-slate-100 px-1.5 py-0.5 rounded">/health</code> and{" "}
                    <code className="text-xs font-mono bg-slate-100 px-1.5 py-0.5 rounded">/health/db</code> on the Python FastAPI server.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3 text-xs font-semibold">
                <span
                  className={`inline-flex items-center gap-2 rounded-full px-3.5 py-1.5 ring-1 ring-inset ${
                    health.api?.status === "ok"
                      ? "bg-teal-50 text-teal-700 ring-teal-600/20"
                      : health.state === "checking"
                      ? "bg-slate-100 text-slate-600 ring-slate-300/60"
                      : "bg-amber-50 text-amber-800 ring-amber-600/20"
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      health.api?.status === "ok"
                        ? "bg-teal-500"
                        : health.state === "checking"
                        ? "bg-slate-400 animate-pulse"
                        : "bg-amber-500"
                    }`}
                  />
                  API:{" "}
                  {health.state === "checking"
                    ? "Checking…"
                    : health.api?.status === "ok"
                    ? "Online"
                    : "Unreachable"}
                </span>

                <span
                  className={`inline-flex items-center gap-2 rounded-full px-3.5 py-1.5 ring-1 ring-inset ${
                    health.db?.connected && health.db?.status === "ok"
                      ? "bg-teal-50 text-teal-700 ring-teal-600/20"
                      : health.state === "checking"
                      ? "bg-slate-100 text-slate-600 ring-slate-300/60"
                      : "bg-amber-50 text-amber-800 ring-amber-600/20"
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      health.db?.connected && health.db?.status === "ok"
                        ? "bg-teal-500"
                        : health.state === "checking"
                        ? "bg-slate-400 animate-pulse"
                        : "bg-amber-500"
                    }`}
                  />
                  Database:{" "}
                  {health.state === "checking"
                    ? "Checking…"
                    : health.db?.connected && health.db?.status === "ok"
                    ? `Connected (${health.db.dialect}${health.db.latency_ms ? ` · ${health.db.latency_ms}ms` : ""})`
                    : health.db?.error || "Not Connected"}
                </span>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="bg-navy-950 text-slate-300">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-6">
          <BrandLogo inverted showTagline />
          <div className="flex flex-wrap items-center gap-6 text-sm">
            <Link to="/login" className="hover:text-teal-400 transition">
              Sign In
            </Link>
            <Link to="/register" className="hover:text-teal-400 transition">
              Register
            </Link>
            <span className="text-xs text-slate-500">© 2026 PrivKYC · Phase 1</span>
          </div>
        </div>
      </footer>
    </div>
  );
}

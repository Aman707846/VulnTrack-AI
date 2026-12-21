"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  Activity,
  ArrowRight,
  Building2,
  FileSearch,
  GlobeLock,
  History,
  LayoutDashboard,
  Menu,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";

import BrandLogo from "@/app/components/brand-logo";
import SiteFooter from "@/app/components/site-footer";
import { primaryButtonClassName, secondaryButtonClassName } from "@/app/components/ui";
import { loadUser, restoreSession } from "@/lib/session";
import { getWorkspacePathForRole } from "@/lib/workspaces";

const FEATURES = [
  {
    href: "/scan-upload",
    icon: FileSearch,
    eyebrow: "Real-Time Inspection",
    title: "File & URL Scanner",
    description:
      "Multi-layer magic-byte verification, entropy packing checks, URLhaus & MalwareBazaar OSINT, and community victim-risk scoring.",
  },
  {
    href: "/dashboard",
    icon: LayoutDashboard,
    eyebrow: "Posture Telemetry",
    title: "Security Dashboard",
    description:
      "Live asset risk distribution, 7-day threat trends, average severity score, and recent scan activity at a glance.",
  },
  {
    href: "/malware-intelligence",
    icon: ShieldAlert,
    eyebrow: "Hash & Vendor Intel",
    title: "Malware Intelligence",
    description:
      "Trusted vendor registry, SHA-256 fingerprint history, signature telemetry, and malware family trend analytics.",
  },
  {
    href: "/threat-intelligence",
    icon: Radar,
    eyebrow: "CVE & MITRE ATT&CK",
    title: "Threat Intelligence",
    description:
      "Automated NVD CVE synchronization, MITRE ATT&CK technique mapping, and active indicator correlation.",
  },
  {
    href: "/ai-dashboard",
    icon: Sparkles,
    eyebrow: "AI Security Copilot",
    title: "AI Intel & Risk Scoring",
    description:
      "Ask the AI copilot about active threats, compute multi-signal risk scores, and generate executive or technical reports.",
  },
  {
    href: "/organization",
    icon: Building2,
    eyebrow: "Tenant & RBAC",
    title: "Governance & Roles",
    description:
      "Organization management, role-based access control, tenant security baselines, and auditable scan history.",
  },
];

export default function HomePage() {
  const [user, setUser] = useState(null);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    const cached = loadUser();
    if (cached) {
      setUser(cached);
    }
    restoreSession().then((sessionUser) => {
      if (sessionUser) {
        setUser(sessionUser);
      }
    });
  }, []);

  const workspacePath = user ? getWorkspacePathForRole(user?.role?.code) : "/login";

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-30 border-b border-vt-line bg-[rgba(5,11,23,0.86)] backdrop-blur-xl">
        <div className="mx-auto flex w-full max-w-[1440px] items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
          <Link href="/" className="min-w-0">
            <BrandLogo size={40} />
          </Link>

          <nav className="hidden items-center gap-5 text-sm text-[#cfe0ff] lg:flex">
            <Link href="/scan-upload" className="transition hover:text-vt-accent">
              Scanner
            </Link>
            <Link href="/dashboard" className="transition hover:text-vt-accent">
              Dashboard
            </Link>
            <Link href="/malware-intelligence" className="transition hover:text-vt-accent">
              Malware Intel
            </Link>
            <Link href="/threat-intelligence" className="transition hover:text-vt-accent">
              Threat Intel
            </Link>
            <Link href="/ai-dashboard" className="transition hover:text-vt-accent">
              AI Copilot
            </Link>
          </nav>

          <div className="flex items-center gap-2.5">
            {user ? (
              <Link href={workspacePath} className={`${primaryButtonClassName} hidden sm:inline-flex`}>
                <span>Open Workspace</span>
                <ArrowRight size={16} />
              </Link>
            ) : (
              <>
                <Link href="/login" className={`${secondaryButtonClassName} hidden sm:inline-flex`}>
                  Sign in
                </Link>
                <Link href="/register" className={`${primaryButtonClassName} hidden sm:inline-flex`}>
                  Get started
                </Link>
              </>
            )}
            <button
              type="button"
              aria-label="Toggle compact menu"
              onClick={() => setMenuOpen((prev) => !prev)}
              className="grid h-11 w-11 place-items-center rounded-2xl border border-vt-line bg-white/6 text-white transition hover:bg-white/10"
            >
              {menuOpen ? <X size={19} /> : <Menu size={19} />}
            </button>
          </div>
        </div>

        {menuOpen ? (
          <div className="border-t border-vt-line bg-[rgba(6,13,26,0.96)] px-4 py-4 sm:px-6 lg:px-8">
            <div className="mx-auto grid w-full max-w-[1440px] gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {FEATURES.map((item) => {
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => setMenuOpen(false)}
                    className="flex items-center gap-3 rounded-2xl border border-white/8 bg-white/4 px-4 py-3 text-sm font-medium text-white transition hover:border-vt-accent/40 hover:bg-white/8"
                  >
                    <Icon size={17} className="shrink-0 text-vt-accent" />
                    <span>{item.title}</span>
                  </Link>
                );
              })}
              <Link
                href="/history"
                onClick={() => setMenuOpen(false)}
                className="flex items-center gap-3 rounded-2xl border border-white/8 bg-white/4 px-4 py-3 text-sm font-medium text-white transition hover:border-vt-accent/40 hover:bg-white/8"
              >
                <History size={17} className="shrink-0 text-vt-accent" />
                <span>Scan History</span>
              </Link>
              <Link
                href={user ? workspacePath : "/login"}
                onClick={() => setMenuOpen(false)}
                className="flex items-center gap-3 rounded-2xl border border-[rgba(115,240,207,0.28)] bg-[rgba(115,240,207,0.1)] px-4 py-3 text-sm font-semibold text-vt-accent"
              >
                <ShieldCheck size={17} className="shrink-0" />
                <span>{user ? "My Role Workspace" : "Sign in / Register"}</span>
              </Link>
            </div>
          </div>
        ) : null}
      </header>

      <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-10 px-4 py-8 sm:px-6 lg:px-8 lg:py-12">
        <section className="relative overflow-hidden rounded-[32px] border border-vt-line bg-[linear-gradient(150deg,rgba(14,24,48,0.92),rgba(6,11,24,0.96))] p-6 shadow-[0_30px_90px_rgba(2,6,23,0.5)] sm:p-10">
          <div className="grid gap-8 lg:grid-cols-[1.2fr_0.8fr] lg:items-center">
            <div className="grid gap-5">
              <div className="inline-flex w-fit items-center gap-2 rounded-full border border-[rgba(115,240,207,0.25)] bg-[rgba(115,240,207,0.08)] px-3.5 py-1.5 text-xs font-bold uppercase tracking-[0.16em] text-vt-accent">
                <Activity size={14} />
                Active Cyber Surveillance Platform
              </div>
              <h1 className="text-[clamp(2rem,4.5vw,3.8rem)] font-semibold leading-[1.03] tracking-[-0.04em] text-white">
                Inspect every URL and file before it reaches your users.
              </h1>
              <p className="max-w-2xl text-base leading-7 text-[#b3c3e3]">
                VulnTrack AI combines live OSINT feeds (URLhaus, MalwareBazaar, RDAP, TLS), deep binary &amp;
                magic-byte inspection, MITRE ATT&amp;CK mapping, and AI risk scoring into one unified security console.
              </p>
              <div className="flex flex-wrap gap-3 pt-1">
                <Link href="/scan-upload" className={primaryButtonClassName}>
                  <span>Launch Threat Scanner</span>
                  <ArrowRight size={17} />
                </Link>
                <Link href={user ? workspacePath : "/login"} className={secondaryButtonClassName}>
                  <span>{user ? "Go to Workspace" : "Sign in to Console"}</span>
                </Link>
              </div>
            </div>

            <div className="grid gap-3 rounded-[26px] border border-white/10 bg-white/4 p-5">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-[0.16em] text-vt-accent">
                <GlobeLock size={15} />
                Surveillance Capabilities
              </div>
              {[
                "Live DNS, TLS, RDAP domain age & victim feed checks",
                "Magic-byte spoofing, Shannon entropy & download cradle detection",
                "OTP-verified registration, Google OAuth & role-based governance",
                "Executive AI Copilot reports & CVE correlation",
              ].map((line) => (
                <div
                  key={line}
                  className="rounded-2xl border border-white/8 bg-[rgba(4,9,20,0.65)] px-4 py-3 text-sm text-[#dce7ff]"
                >
                  {line}
                </div>
              ))}
            </div>
          </div>
        </section>

        <section className="grid gap-5">
          <div>
            <div className="text-xs font-bold uppercase tracking-[0.18em] text-vt-accent">Platform Suite</div>
            <h2 className="mt-1.5 text-2xl font-semibold tracking-[-0.03em] text-white sm:text-3xl">
              Every module built for security surveillance
            </h2>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {FEATURES.map((feature) => {
              const Icon = feature.icon;
              return (
                <Link
                  key={feature.href}
                  href={feature.href}
                  className="group flex flex-col justify-between gap-4 rounded-[26px] border border-vt-line bg-white/4 p-6 transition duration-200 hover:-translate-y-0.5 hover:border-[rgba(115,240,207,0.34)] hover:bg-white/6"
                >
                  <div className="grid gap-3">
                    <div className="flex items-center justify-between gap-3">
                      <span className="grid h-11 w-11 place-items-center rounded-2xl bg-[rgba(115,240,207,0.12)] text-vt-accent">
                        <Icon size={20} />
                      </span>
                      <span className="text-[0.7rem] font-bold uppercase tracking-[0.16em] text-[#9fb4ff]">
                        {feature.eyebrow}
                      </span>
                    </div>
                    <h3 className="text-lg font-semibold text-white">{feature.title}</h3>
                    <p className="text-sm leading-6 text-vt-muted">{feature.description}</p>
                  </div>
                  <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-vt-accent">
                    <span>Open module</span>
                    <ArrowRight size={14} className="transition group-hover:translate-x-0.5" />
                  </div>
                </Link>
              );
            })}
          </div>
        </section>
      </main>

      <SiteFooter />
    </div>
  );
}

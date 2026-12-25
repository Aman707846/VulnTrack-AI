"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { motion } from "framer-motion";
import {
  Building2,
  ChevronRight,
  History,
  Home,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UploadCloud,
  X,
} from "lucide-react";

import BrandLogo from "@/app/components/brand-logo";
import SiteFooter from "@/app/components/site-footer";
import { secondaryButtonClassName } from "@/app/components/ui";
import { logoutUser } from "@/lib/api";
import { clearUser } from "@/lib/session";

const ALL_FEATURE_LINKS = [
  { href: "/", label: "Home", icon: Home },
  { href: "/scan-upload", label: "File & URL Scan", icon: UploadCloud },
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/history", label: "Scan History", icon: History },
  { href: "/malware-intelligence", label: "Malware Intel", icon: ShieldAlert },
  { href: "/threat-intelligence", label: "Threat Intel", icon: Radar },
  { href: "/ai-dashboard", label: "AI Copilot", icon: Sparkles },
  { href: "/surveillance", label: "Watchlist & API", icon: ShieldCheck },
  { href: "/organization", label: "Organization", icon: Building2 },
  { href: "/roles", label: "Roles & RBAC", icon: ShieldCheck },
];

function cx(...values) {
  return values.filter(Boolean).join(" ");
}

export default function WorkspaceShell({ user, config, children }) {
  const router = useRouter();
  const [loggingOut, setLoggingOut] = useState(false);
  const [compactMenuOpen, setCompactMenuOpen] = useState(false);

  async function handleLogout() {
    if (loggingOut) {
      return;
    }

    setLoggingOut(true);
    try {
      await logoutUser();
    } catch {
      // Local cleanup still happens if the backend session was already revoked.
    } finally {
      clearUser();
      router.replace("/login");
      setLoggingOut(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col overflow-x-hidden">
      <div className="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[420px] bg-[radial-gradient(circle_at_top,rgba(96,165,250,0.18),transparent_48%),radial-gradient(circle_at_80%_20%,rgba(168,85,247,0.15),transparent_42%)]" />
      <div className={cx("pointer-events-none absolute inset-x-0 top-0 -z-20 h-[420px] bg-gradient-to-b", config.accentClass)} />

      <div className="mx-auto grid w-[min(1600px,100%)] flex-1 gap-4 p-4 lg:grid-cols-[300px_minmax(0,1fr)] lg:p-6">
        <motion.aside
          initial={{ opacity: 0, x: -18 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.4, ease: "easeOut" }}
          className="sticky top-0 z-40 flex flex-col gap-3 rounded-[24px] border border-white/10 bg-[linear-gradient(180deg,rgba(14,20,40,0.96),rgba(7,10,22,0.96))] p-3.5 shadow-[0_28px_90px_rgba(0,0,0,0.35)] backdrop-blur-[26px] sm:p-4 lg:top-4 lg:max-h-[calc(100vh-2rem)] lg:overflow-y-auto lg:rounded-[28px] lg:p-5"
        >
          <div className="flex items-center justify-between gap-2">
            <Link
              href="/"
              className="min-w-0 flex-1 rounded-[20px] border border-white/8 bg-white/5 px-3 py-2 transition hover:border-white/16"
            >
              <BrandLogo size={36} subtitle={config.eyebrow} />
            </Link>
            <button
              type="button"
              aria-label="Toggle 3-line compact feature menu"
              aria-expanded={compactMenuOpen}
              onClick={() => setCompactMenuOpen((prev) => !prev)}
              className="grid h-11 w-11 shrink-0 place-items-center rounded-2xl border border-white/12 bg-white/6 text-white transition hover:bg-white/12"
              title="All Features Menu"
            >
              {compactMenuOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
          </div>

          {compactMenuOpen ? (
            <div className="grid max-h-[65vh] gap-1.5 overflow-y-auto rounded-[20px] border border-[rgba(115,240,207,0.22)] bg-[rgba(7,14,29,0.95)] p-3">
              <div className="px-1 text-[0.68rem] font-bold uppercase tracking-[0.18em] text-vt-accent">
                All Platform Features
              </div>
              {ALL_FEATURE_LINKS.map((item) => {
                const Icon = item.icon;
                return (
                  <Link
                    key={`ws-feat-${item.href}`}
                    href={item.href}
                    onClick={() => setCompactMenuOpen(false)}
                    className="flex items-center gap-2.5 rounded-xl border border-transparent px-3 py-2 text-xs font-medium text-[#dce7ff] transition hover:border-white/10 hover:bg-white/6 hover:text-white"
                  >
                    <Icon size={15} className="shrink-0 text-vt-accent" />
                    <span className="truncate">{item.label}</span>
                  </Link>
                );
              })}
              <button
                type="button"
                onClick={handleLogout}
                disabled={loggingOut}
                className="mt-1 flex items-center gap-2.5 rounded-xl border border-white/10 bg-white/5 px-3 py-2 text-xs font-semibold text-[#ffdce2] transition hover:bg-white/10 lg:hidden"
              >
                <LogOut size={15} className="shrink-0" />
                <span>{loggingOut ? "Signing out..." : "Logout"}</span>
              </button>
            </div>
          ) : null}

          <div className="hidden gap-2 rounded-[20px] border border-white/8 bg-white/5 p-3.5 lg:grid">
            <div className="text-[0.68rem] font-bold uppercase tracking-[0.18em] text-[#9fb4ff]">
              Session
            </div>
            <div className="grid gap-1 text-xs leading-5 text-[#d9e3ff]">
              <div className="truncate">
                <span className="text-[#95a6c9]">User:</span> {user?.email || "Loading"}
              </div>
              <div className="truncate">
                <span className="text-[#95a6c9]">Role:</span> {user?.role?.name || user?.role?.code || "Unknown"}
              </div>
              <div className="truncate">
                <span className="text-[#95a6c9]">Organization:</span> {user?.organization?.name || "Unknown"}
              </div>
              {user?.department ? (
                <div className="truncate">
                  <span className="text-[#95a6c9]">Department:</span> {user.department}
                </div>
              ) : null}
            </div>
          </div>

          <nav className="hidden gap-1.5 lg:grid">
            {config.sidebar.map((item) => (
              <Link
                key={`${config.path}-${item.href}`}
                href={`${config.path}${item.href}`}
                className="flex items-center justify-between rounded-[16px] border border-white/8 bg-white/4 px-3.5 py-2.5 text-sm text-[#dbe6ff] transition duration-200 hover:-translate-y-0.5 hover:border-[rgba(128,156,255,0.24)] hover:bg-white/6"
              >
                <span className="truncate">{item.label}</span>
                <ChevronRight size={15} className="shrink-0 text-[#8ea3d6]" />
              </Link>
            ))}
          </nav>

          <div className="mt-auto hidden gap-2 lg:grid">
            <button
              type="button"
              className={secondaryButtonClassName}
              onClick={handleLogout}
              disabled={loggingOut}
            >
              <LogOut size={16} />
              <span>{loggingOut ? "Signing out..." : "Logout"}</span>
            </button>
          </div>
        </motion.aside>

        <main className="min-w-0 pb-4 lg:py-0">
          <motion.div
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4, ease: "easeOut" }}
            className="rounded-[30px] border border-white/10 bg-[linear-gradient(180deg,rgba(14,20,40,0.84),rgba(8,12,24,0.9))] p-5 shadow-[0_28px_90px_rgba(0,0,0,0.38)] backdrop-blur-[26px] lg:p-8"
          >
            {children}
          </motion.div>
        </main>
      </div>

      <SiteFooter />
    </div>
  );
}

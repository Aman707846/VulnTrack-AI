"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useState } from "react";
import {
  Building2,
  History,
  Home,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ShieldCheck,
  ShieldAlert,
  Sparkles,
  UploadCloud,
  X,
} from "lucide-react";
import { motion } from "framer-motion";

import BrandLogo from "@/app/components/brand-logo";
import SiteFooter from "@/app/components/site-footer";
import { primaryButtonClassName, secondaryButtonClassName } from "@/app/components/ui";
import { logoutUser } from "@/lib/api";
import { clearUser } from "@/lib/session";
import { getWorkspacePathForRole } from "@/lib/workspaces";

const NAV_ITEMS = [
  {
    id: "nav-home",
    href: "/",
    label: "Home",
    icon: Home,
    match: (pathname) => pathname === "/",
  },
  {
    id: "nav-file-scan",
    href: "/scan-upload",
    label: "File & URL Scan",
    icon: UploadCloud,
    match: (pathname) => pathname === "/scan-upload",
  },
  {
    id: "nav-dashboard",
    href: "/dashboard",
    label: "Dashboard",
    icon: LayoutDashboard,
    match: (pathname) => pathname === "/dashboard",
  },
  {
    id: "nav-history",
    href: "/history",
    label: "Scan History",
    icon: History,
    match: (pathname) => pathname === "/history",
  },
  {
    id: "nav-organization",
    href: "/organization",
    label: "Organization",
    icon: Building2,
    match: (pathname) => pathname === "/organization",
  },
  {
    id: "nav-roles",
    href: "/roles",
    label: "Roles & Governance",
    icon: ShieldCheck,
    match: (pathname) => pathname === "/roles",
  },
  {
    id: "nav-malware-intelligence",
    href: "/malware-intelligence",
    label: "Malware Intel",
    icon: ShieldAlert,
    match: (pathname) => pathname === "/malware-intelligence",
  },
  {
    id: "nav-threat-intelligence",
    href: "/threat-intelligence",
    label: "Threat Intel",
    icon: Radar,
    match: (pathname) => pathname === "/threat-intelligence",
  },
  {
    id: "nav-ai-dashboard",
    href: "/ai-dashboard",
    label: "AI Intel & Copilot",
    icon: Sparkles,
    match: (pathname) => pathname === "/ai-dashboard",
  },
  {
    id: "nav-surveillance",
    href: "/surveillance",
    label: "Watchlist & API",
    icon: ShieldCheck,
    match: (pathname) => pathname === "/surveillance",
  },
];

function cx(...values) {
  return values.filter(Boolean).join(" ");
}

export default function AppShell({ user, eyebrow, title, subtitle, status, actions, children }) {
  const pathname = usePathname();
  const router = useRouter();
  const [loggingOut, setLoggingOut] = useState(false);
  const [compactMenuOpen, setCompactMenuOpen] = useState(false);

  const workspacePath = getWorkspacePathForRole(user?.role?.code);
  const allNavItems = [
    ...NAV_ITEMS,
    ...(user?.role?.code
      ? [
          {
            id: "nav-workspace",
            href: workspacePath,
            label: "Role Workspace",
            icon: ShieldCheck,
            match: (p) => p === workspacePath,
          },
        ]
      : []),
  ];

  async function handleLogout() {
    if (loggingOut) {
      return;
    }

    setLoggingOut(true);
    try {
      await logoutUser();
    } catch {
      // Clear the local cache even if the backend session is already invalid.
    } finally {
      clearUser();
      router.push("/login");
      setLoggingOut(false);
    }
  }

  return (
    <div className="relative flex min-h-screen flex-col overflow-x-hidden">
      <motion.div
        className="pointer-events-none fixed -left-20 -top-28 -z-10 h-[420px] w-[420px] rounded-full bg-[radial-gradient(circle,rgba(115,240,207,0.22),transparent_70%)] blur-[48px]"
        animate={{ x: [0, 18, 0], y: [0, 12, 0] }}
        transition={{ duration: 16, repeat: Infinity, ease: "easeInOut" }}
      />
      <motion.div
        className="pointer-events-none fixed -bottom-36 -right-28 -z-10 h-[520px] w-[520px] rounded-full bg-[radial-gradient(circle,rgba(121,168,255,0.18),transparent_68%)] blur-[56px]"
        animate={{ x: [0, -22, 0], y: [0, -10, 0] }}
        transition={{ duration: 18, repeat: Infinity, ease: "easeInOut" }}
      />

      <div className="grid flex-1 lg:grid-cols-[276px_minmax(0,1fr)]">
        <aside className="sticky top-0 z-40 border-b border-vt-line bg-[linear-gradient(180deg,rgba(7,16,31,0.96),rgba(8,17,34,0.92))] p-3.5 backdrop-blur-[26px] sm:p-4 lg:h-screen lg:overflow-y-auto lg:border-b-0 lg:border-r lg:p-5">
          <div className="flex flex-col gap-3.5">
            <div className="flex items-center justify-between gap-2">
              <Link
                className="min-w-0 flex-1 rounded-[20px] border border-white/6 bg-white/3 px-3 py-2 transition hover:border-white/15"
                href="/"
              >
                <BrandLogo size={38} subtitle="Surveillance Console" />
              </Link>
              <button
                type="button"
                aria-label="Open 3-line compact feature menu"
                aria-expanded={compactMenuOpen}
                onClick={() => setCompactMenuOpen((prev) => !prev)}
                className="grid h-11 w-11 shrink-0 place-items-center rounded-2xl border border-vt-line bg-white/6 text-white transition hover:bg-white/12"
                title="All Features Menu"
              >
                {compactMenuOpen ? <X size={18} /> : <Menu size={18} />}
              </button>
            </div>

            <nav className={cx("gap-1.5 lg:grid", compactMenuOpen ? "grid max-h-[70vh] overflow-y-auto pr-1" : "hidden")}>
              {allNavItems.map((item) => {
                const Icon = item.icon;
                const active = item.match(pathname);

                return (
                  <Link
                    key={item.id}
                    href={item.href}
                    onClick={() => setCompactMenuOpen(false)}
                    className={cx(
                      "flex items-center gap-3 rounded-[16px] border px-3.5 py-2.5 text-sm text-[#dce7ff] transition duration-200 hover:translate-x-0.5",
                      active
                        ? "border-[rgba(121,242,192,0.22)] bg-[linear-gradient(135deg,rgba(121,242,192,0.16),rgba(64,106,255,0.14))] font-semibold text-white"
                        : "border-transparent hover:border-[rgba(121,242,192,0.14)] hover:bg-white/5",
                    )}
                  >
                    <Icon size={17} className={active ? "text-vt-accent" : "text-[#9fb4ff]"} />
                    <span className="truncate">{item.label}</span>
                  </Link>
                );
              })}
            </nav>
          </div>
        </aside>

        <div className="flex min-w-0 flex-col">
          {compactMenuOpen ? (
            <div className="sticky top-0 z-30 hidden border-b border-vt-line bg-[rgba(7,15,30,0.96)] px-6 py-4 backdrop-blur-xl lg:block">
              <div className="mb-2 text-[0.7rem] font-bold uppercase tracking-[0.18em] text-vt-accent">
                Quick Feature Switcher
              </div>
              <div className="grid grid-cols-2 gap-2 xl:grid-cols-5">
                {allNavItems.map((item) => {
                  const Icon = item.icon;
                  return (
                    <Link
                      key={`compact-${item.id}`}
                      href={item.href}
                      onClick={() => setCompactMenuOpen(false)}
                      className="flex items-center gap-2.5 rounded-2xl border border-white/10 bg-white/4 px-3.5 py-2.5 text-xs font-medium text-white transition hover:border-vt-accent/40 hover:bg-white/8"
                    >
                      <Icon size={15} className="shrink-0 text-vt-accent" />
                      <span className="truncate">{item.label}</span>
                    </Link>
                  );
                })}
              </div>
            </div>
          ) : null}

          <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-7">
            <header className="mb-6 flex flex-col gap-5 border-b border-white/8 pb-6 xl:flex-row xl:items-start xl:justify-between">
              <div className="min-w-0">
                <div className="text-[0.72rem] font-bold uppercase tracking-[0.18em] text-vt-accent">{eyebrow}</div>
                <h1 className="mt-2 break-words text-[clamp(1.75rem,3vw,3rem)] font-semibold leading-[1.05] tracking-[-0.04em]">
                  {title}
                </h1>
                <p className="mt-3 max-w-[64ch] text-sm leading-7 text-vt-muted sm:text-base">{subtitle}</p>
              </div>

              <div className="flex flex-col gap-3 xl:items-end">
                <div className="flex flex-wrap items-center gap-2.5">
                  <Link className={primaryButtonClassName} href="/scan-upload">
                    <UploadCloud size={16} />
                    <span>File Scan</span>
                  </Link>
                  {status ? (
                    <div className="rounded-full bg-[rgba(121,242,192,0.08)] px-3.5 py-2 text-xs font-medium text-[#dff8ed] shadow-[inset_0_0_0_1px_rgba(121,242,192,0.18)] sm:text-sm">
                      {status}
                    </div>
                  ) : null}
                  {actions}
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

                <div className="grid gap-2.5 sm:grid-cols-3">
                  <div className="min-w-0 rounded-2xl border border-vt-line bg-white/5 px-3.5 py-2.5">
                    <div className="text-[0.65rem] font-bold uppercase tracking-[0.16em] text-vt-accent">User</div>
                    <div className="mt-0.5 truncate text-xs font-medium text-vt-text sm:text-sm">
                      {user?.email || "Loading..."}
                    </div>
                  </div>
                  <div className="min-w-0 rounded-2xl border border-vt-line bg-white/5 px-3.5 py-2.5">
                    <div className="text-[0.65rem] font-bold uppercase tracking-[0.16em] text-vt-accent">Role</div>
                    <div className="mt-0.5 truncate text-xs font-medium text-vt-text sm:text-sm">
                      {user?.role?.name || user?.role?.code || "Loading..."}
                    </div>
                  </div>
                  <div className="min-w-0 rounded-2xl border border-vt-line bg-white/5 px-3.5 py-2.5">
                    <div className="text-[0.65rem] font-bold uppercase tracking-[0.16em] text-vt-accent">
                      Organization
                    </div>
                    <div className="mt-0.5 truncate text-xs font-medium text-vt-text sm:text-sm">
                      {user?.organization?.name || "Loading..."}
                    </div>
                  </div>
                </div>
              </div>
            </header>

            <div className="grid gap-[18px]">{children}</div>
          </main>

          <SiteFooter />
        </div>
      </div>
    </div>
  );
}

"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { motion } from "framer-motion";
import {
  ArrowRight,
  Building2,
  CheckCircle2,
  Copy,
  Download,
  FileUp,
  Fingerprint,
  Globe,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
} from "lucide-react";

import WorkspaceShell from "@/app/components/workspace-shell";
import {
  MetricCard,
  Panel,
  RiskBadge,
  SectionHeading,
  primaryButtonClassName,
  secondaryButtonClassName,
} from "@/app/components/ui";
import { fetchScans } from "@/lib/api";
import { buildOverviewStats, normalizeScan } from "@/lib/scan-model";
import { EXISTING_ROUTE_LINKS, getWorkspaceConfig, getWorkspacePathForRole, normalizeRoleCode } from "@/lib/workspaces";
import { restoreSession } from "@/lib/session";
import { useMounted } from "@/lib/use-mounted";

function toneForRole(code) {
  switch (normalizeRoleCode(code)) {
    case "SUPER_ADMIN":
      return "danger";
    case "ORGANIZATION_OWNER":
      return "warning";
    case "MANAGER":
      return "accent";
    case "ANALYST":
      return "safe";
    default:
      return "neutral";
  }
}

const DEFAULT_POLICIES = {
  autoQuarantineMalicious: true,
  liveOsintUrlChecks: true,
  blockDoubleExtensions: true,
  strictSessionRotation: true,
};

export default function WorkspacePage({ roleCode }) {
  const router = useRouter();
  const mounted = useMounted();
  const [user, setUser] = useState(null);
  const [scans, setScans] = useState([]);
  const [quickUrl, setQuickUrl] = useState("");
  const [shaResult, setShaResult] = useState(null);
  const [copiedHash, setCopiedHash] = useState(false);
  const [policies, setPolicies] = useState(DEFAULT_POLICIES);

  const config = useMemo(() => getWorkspaceConfig(roleCode), [roleCode]);

  useEffect(() => {
    let active = true;

    async function hydrateSession() {
      const sessionUser = await restoreSession();
      if (!active) {
        return;
      }

      if (!sessionUser) {
        router.replace("/login");
        return;
      }

      const userWorkspacePath = getWorkspacePathForRole(sessionUser?.role?.code);
      if (userWorkspacePath !== config.path) {
        router.replace(userWorkspacePath);
        return;
      }

      setUser(sessionUser);
      try {
        const storedPolicies = window.localStorage.getItem(`vt-policies-${sessionUser.organization?.id || "default"}`);
        if (storedPolicies) {
          setPolicies({ ...DEFAULT_POLICIES, ...JSON.parse(storedPolicies) });
        }
      } catch {
        // Ignore storage errors
      }

      try {
        const response = await fetchScans(sessionUser.id);
        const list = Array.isArray(response?.scans) ? response.scans : Array.isArray(response) ? response : [];
        if (active) {
          setScans(list.map(normalizeScan));
        }
      } catch {
        // Non-blocking stats fetch
      }
    }

    hydrateSession();

    return () => {
      active = false;
    };
  }, [config.path, router]);

  const liveStats = useMemo(() => buildOverviewStats(scans), [scans]);

  function togglePolicy(key) {
    setPolicies((prev) => {
      const next = { ...prev, [key]: !prev[key] };
      try {
        window.localStorage.setItem(`vt-policies-${user?.organization?.id || "default"}`, JSON.stringify(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }

  async function handleComputeLocalHash(event) {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    const buffer = await file.arrayBuffer();
    const digest = await window.crypto.subtle.digest("SHA-256", buffer);
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    setShaResult({ name: file.name, size: file.size, sha256: hex });
    setCopiedHash(false);
  }

  function handleExportAuditPacket() {
    const packet = {
      exported_at: new Date().toISOString(),
      workspace: config.title,
      organization: user?.organization || null,
      user: { email: user?.email, role: user?.role?.code },
      surveillance_policies: policies,
      scan_summary: liveStats,
      recent_scans: scans.slice(0, 20).map((s) => ({
        target: s.targetValue,
        type: s.targetType,
        risk_level: s.risk?.key,
        score: s.score,
        created_at: s.createdAt,
      })),
    };
    const blob = new Blob([JSON.stringify(packet, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `vulntrack-audit-${(user?.organization?.slug || "workspace")}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  if (!mounted || !user) {
    return <main className="grid min-h-screen place-items-center text-vt-muted">Loading workspace...</main>;
  }

  return (
    <WorkspaceShell user={user} config={config}>
      <div className="grid gap-6">
        <section id="overview" className="grid gap-5">
          <div className="flex flex-col gap-5 lg:flex-row lg:items-end lg:justify-between">
            <div className="min-w-0">
              <div className="text-[0.72rem] font-bold uppercase tracking-[0.2em] text-[#9fb4ff]">
                {config.eyebrow}
              </div>
              <h1 className="mt-2 break-words text-[clamp(1.85rem,4vw,3.4rem)] font-semibold leading-[1.02] tracking-[-0.04em] text-white">
                {config.title}
              </h1>
              <p className="mt-3 max-w-3xl text-sm leading-7 text-[#a8b6d8] sm:text-base">{config.description}</p>
            </div>

            <div className="flex flex-wrap gap-2">
              <RiskBadge label={normalizeRoleCode(user?.role?.code) || "UNKNOWN"} tone={toneForRole(user?.role?.code)} />
              <span className="rounded-full border border-white/10 bg-white/5 px-4 py-2 text-xs text-[#dbe6ff] sm:text-sm">
                {user?.organization?.name || "Unknown organization"}
              </span>
              {user?.department ? (
                <span className="rounded-full border border-white/10 bg-white/5 px-4 py-2 text-xs text-[#dbe6ff] sm:text-sm">
                  {user.department}
                </span>
              ) : null}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <MetricCard
              label="Total Scans"
              value={liveStats.total}
              helper="Assets inspected in your account"
              tone="accent"
            />
            <MetricCard
              label="Threats Flagged"
              value={liveStats.malicious + liveStats.suspicious}
              helper="Malicious or suspicious detections"
              tone={liveStats.malicious > 0 ? "danger" : "warning"}
            />
            <MetricCard
              label="Verified Safe"
              value={liveStats.safe}
              helper="Clean assets cleared by OSINT & heuristics"
              tone="safe"
            />
          </div>
        </section>

        <section id="actions">
          <Panel>
            <SectionHeading
              eyebrow="Primary Surveillance"
              title="Launch threat inspection & intelligence modules"
              description="Every security module in VulnTrack AI is directly accessible from your workspace."
            />

            <div className="grid gap-4 lg:grid-cols-[1.1fr_0.9fr]">
              <Link
                href="/scan-upload"
                className="group relative flex flex-col justify-between gap-4 overflow-hidden rounded-[26px] border border-[rgba(115,240,207,0.24)] bg-[linear-gradient(180deg,rgba(115,240,207,0.14),rgba(255,255,255,0.04))] p-5 transition duration-200 hover:-translate-y-0.5 hover:border-[rgba(115,240,207,0.4)]"
              >
                <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                  <div className="flex items-start gap-4">
                    <span className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-[rgba(115,240,207,0.16)] text-[#dcfff4]">
                      <FileUp size={22} />
                    </span>
                    <div>
                      <div className="text-[0.72rem] font-bold uppercase tracking-[0.18em] text-vt-accent">
                        File &amp; URL Scanner
                      </div>
                      <strong className="mt-1.5 block text-lg font-semibold text-white sm:text-xl">
                        Inspect suspicious files &amp; links
                      </strong>
                      <p className="mt-1.5 max-w-[46ch] text-sm leading-6 text-[#bdd0f1]">
                        Run live OSINT, magic-byte integrity checks, entropy packing analysis, and community victim-risk
                        scoring.
                      </p>
                    </div>
                  </div>
                  <span className="inline-flex w-fit shrink-0 items-center gap-2 rounded-full border border-white/15 bg-white/8 px-4 py-2 text-xs font-semibold text-white sm:text-sm">
                    Scan now <ArrowRight size={15} />
                  </span>
                </div>
              </Link>

              <div className="grid gap-2 rounded-[26px] border border-white/8 bg-white/4 p-4">
                <div className="text-[0.7rem] font-bold uppercase tracking-[0.18em] text-[#9fb4ff]">
                  Intelligence Modules
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  {EXISTING_ROUTE_LINKS.map((item) => (
                    <Link
                      key={item.id}
                      href={item.href}
                      className="rounded-[16px] border border-white/8 bg-[rgba(6,10,22,0.62)] px-3.5 py-2.5 transition duration-200 hover:-translate-y-0.5 hover:border-[rgba(120,158,255,0.28)]"
                    >
                      <div className="text-[0.65rem] font-bold uppercase tracking-[0.16em] text-[#9fb4ff]">
                        {item.group}
                      </div>
                      <strong className="mt-0.5 block text-sm font-semibold text-white">{item.label}</strong>
                      <p className="mt-0.5 text-xs leading-5 text-[#96a8cb]">{item.description}</p>
                    </Link>
                  ))}
                </div>
              </div>
            </div>
          </Panel>
        </section>

        <section id="modules">
          <Panel>
            <SectionHeading
              eyebrow="Governance & Guardrails"
              title="Security Governance & Active Controls"
              description="Enforce surveillance policies, manage role-based access, and review organization-wide compliance."
              aside={
                <div className="flex flex-wrap gap-2">
                  <Link href="/roles" className={secondaryButtonClassName}>
                    Manage Roles
                  </Link>
                  <Link href="/organization" className={secondaryButtonClassName}>
                    Manage Org
                  </Link>
                </div>
              }
            />

            <div className="grid gap-3 md:grid-cols-2">
              {[
                {
                  key: "autoQuarantineMalicious",
                  title: "Auto-Quarantine Malicious Verdicts",
                  desc: "Flag high-risk executables, download cradles, and URLhaus-listed links as immediate quarantine.",
                },
                {
                  key: "liveOsintUrlChecks",
                  title: "Live OSINT & Victim Feed Correlation",
                  desc: "Query DNS, TLS, RDAP domain age, URLhaus, and MalwareBazaar on every scan.",
                },
                {
                  key: "blockDoubleExtensions",
                  title: "Magic-Byte & Extension Spoof Blocking",
                  desc: "Detect disguised executables (e.g. .pdf with MZ PE header) and double extensions.",
                },
                {
                  key: "strictSessionRotation",
                  title: "JWT Refresh Rotation & Replay Guard",
                  desc: "Rotate refresh tokens on every use and revoke compromised session families.",
                },
              ].map((policy) => {
                const enabled = Boolean(policies[policy.key]);
                return (
                  <div
                    key={policy.key}
                    className="flex items-start justify-between gap-4 rounded-[22px] border border-white/10 bg-white/4 p-4"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <ShieldCheck size={17} className={enabled ? "text-vt-accent" : "text-vt-muted"} />
                        <strong className="text-sm font-semibold text-white sm:text-base">{policy.title}</strong>
                      </div>
                      <p className="mt-1.5 text-xs leading-6 text-[#a8b6d8] sm:text-sm">{policy.desc}</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => togglePolicy(policy.key)}
                      className={
                        enabled
                          ? "shrink-0 rounded-full border border-[rgba(82,224,162,0.35)] bg-[rgba(82,224,162,0.16)] px-3.5 py-1.5 text-xs font-bold text-[#d8fff0]"
                          : "shrink-0 rounded-full border border-white/15 bg-white/5 px-3.5 py-1.5 text-xs font-semibold text-vt-muted"
                      }
                    >
                      {enabled ? "Enforced" : "Paused"}
                    </button>
                  </div>
                );
              })}
            </div>
          </Panel>
        </section>

        <section id="construction">
          <Panel>
            <SectionHeading
              eyebrow="Surveillance Toolkit"
              title="Interactive Security Tools"
              description="Run rapid URL triage, compute local SHA-256 fingerprints without uploading, and export audit packets."
            />

            <div className="grid gap-4 lg:grid-cols-2">
              <div className="grid gap-3 rounded-[24px] border border-white/10 bg-white/4 p-5">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Globe size={18} className="text-vt-accent" />
                  <span>Quick URL Threat Triage</span>
                </div>
                <p className="text-xs leading-6 text-vt-muted">
                  Paste a suspicious link to launch a full OSINT, TLS, RDAP, and community reputation scan.
                </p>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input
                    type="url"
                    value={quickUrl}
                    onChange={(e) => setQuickUrl(e.target.value)}
                    placeholder="https://suspicious-domain.example/login"
                    className="min-w-0 flex-1 rounded-2xl border border-white/12 bg-[rgba(5,10,22,0.75)] px-4 py-2.5 text-sm text-white outline-none placeholder:text-slate-500 focus:border-vt-accent"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      const target = quickUrl.trim();
                      router.push(target ? `/scan-upload?url=${encodeURIComponent(target)}` : "/scan-upload");
                    }}
                    className={primaryButtonClassName}
                  >
                    Inspect URL
                  </button>
                </div>
              </div>

              <div className="grid gap-3 rounded-[24px] border border-white/10 bg-white/4 p-5">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Fingerprint size={18} className="text-vt-accent" />
                  <span>Local SHA-256 File Fingerprint</span>
                </div>
                <p className="text-xs leading-6 text-vt-muted">
                  Compute a file&apos;s SHA-256 hash directly in your browser before uploading or checking threat feeds.
                </p>
                <label className="inline-flex w-fit cursor-pointer items-center gap-2 rounded-2xl border border-vt-line bg-white/6 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-white/10">
                  <Sparkles size={15} className="text-vt-accent" />
                  <span>Choose file to hash</span>
                  <input type="file" className="hidden" onChange={handleComputeLocalHash} />
                </label>
                {shaResult ? (
                  <div className="grid gap-1.5 rounded-2xl border border-white/10 bg-black/25 p-3 text-xs">
                    <div className="font-semibold text-white">{shaResult.name}</div>
                    <div className="break-all font-mono text-[#a8c5ff]">{shaResult.sha256}</div>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(shaResult.sha256);
                        setCopiedHash(true);
                      }}
                      className="inline-flex w-fit items-center gap-1.5 text-vt-accent hover:underline"
                    >
                      {copiedHash ? <CheckCircle2 size={13} /> : <Copy size={13} />}
                      <span>{copiedHash ? "Copied SHA-256" : "Copy SHA-256"}</span>
                    </button>
                  </div>
                ) : null}
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-[22px] border border-[rgba(115,240,207,0.2)] bg-[rgba(115,240,207,0.06)] p-4">
              <div>
                <strong className="block text-sm font-semibold text-white">Security Audit Packet Export</strong>
                <span className="text-xs text-vt-muted">
                  Download a structured JSON snapshot of your tenant posture, policies, and recent scan verdicts.
                </span>
              </div>
              <button type="button" onClick={handleExportAuditPacket} className={secondaryButtonClassName}>
                <Download size={16} />
                <span>Export Audit JSON</span>
              </button>
            </div>
          </Panel>
        </section>

        <section id="session">
          <Panel>
            <SectionHeading
              eyebrow="Tenant Settings"
              title="Tenant & Session Configuration"
              description="Active organization identity, role permissions, and session security boundaries."
              aside={
                <Link href="/organization" className={secondaryButtonClassName}>
                  <SlidersHorizontal size={15} />
                  <span>Edit Tenant Settings</span>
                </Link>
              }
            />

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-[20px] border border-white/8 bg-[rgba(6,10,22,0.72)] p-4">
                <div className="text-[0.7rem] font-bold uppercase tracking-[0.16em] text-[#9fb4ff]">Account Email</div>
                <div className="mt-2 break-all text-sm font-medium text-white">{user.email}</div>
              </div>
              <div className="rounded-[20px] border border-white/8 bg-[rgba(6,10,22,0.72)] p-4">
                <div className="text-[0.7rem] font-bold uppercase tracking-[0.16em] text-[#9fb4ff]">Active Role</div>
                <div className="mt-2 text-sm font-medium text-white">{user.role?.name || user.role?.code}</div>
              </div>
              <div className="rounded-[20px] border border-white/8 bg-[rgba(6,10,22,0.72)] p-4">
                <div className="text-[0.7rem] font-bold uppercase tracking-[0.16em] text-[#9fb4ff]">Organization</div>
                <div className="mt-2 flex items-center gap-2 text-sm font-medium text-white">
                  <Building2 size={15} className="shrink-0 text-[#9fb4ff]" />
                  <span className="truncate">{user.organization?.name || "Default Organization"}</span>
                </div>
              </div>
              <div className="rounded-[20px] border border-white/8 bg-[rgba(6,10,22,0.72)] p-4">
                <div className="text-[0.7rem] font-bold uppercase tracking-[0.16em] text-[#9fb4ff]">
                  Tenant Slug / Status
                </div>
                <div className="mt-2 truncate text-sm font-medium text-white">
                  {user.organization?.slug || "default"} • {user.organization?.status || "active"}
                </div>
              </div>
            </div>
          </Panel>
        </section>
      </div>
    </WorkspaceShell>
  );
}

"use client";

import Link from "next/link";
import { Mail, ShieldCheck } from "lucide-react";

import BrandLogo from "@/app/components/brand-logo";

const FOOTER_LINKS = [
  { href: "/", label: "Home" },
  { href: "/scan-upload", label: "File & URL Scanner" },
  { href: "/dashboard", label: "Dashboard" },
  { href: "/malware-intelligence", label: "Malware Intel" },
  { href: "/threat-intelligence", label: "Threat Intel" },
  { href: "/ai-dashboard", label: "AI Copilot" },
  { href: "/organization", label: "Organization" },
  { href: "/roles", label: "Governance & Roles" },
];

export default function SiteFooter() {
  const year = new Date().getFullYear();

  return (
    <footer className="mt-10 border-t border-vt-line bg-[linear-gradient(180deg,rgba(7,14,28,0.65),rgba(4,9,19,0.92))] px-4 py-8 text-sm text-vt-muted sm:px-6 lg:px-8">
      <div className="mx-auto grid w-full max-w-[1440px] gap-8 md:grid-cols-[1.2fr_1fr_0.9fr]">
        <div className="grid gap-3">
          <BrandLogo size={38} subtitle="Autonomous Threat Surveillance" />
          <p className="max-w-md text-xs leading-6 text-[#9db0d4]">
            VulnTrack AI continuously inspects URLs, executables, scripts, and CVE telemetry using multi-feed OSINT,
            heuristic behavior analysis, and AI risk correlation to protect users before threats execute.
          </p>
          <div className="inline-flex w-fit items-center gap-2 rounded-full border border-[rgba(82,224,162,0.25)] bg-[rgba(82,224,162,0.08)] px-3 py-1 text-xs font-medium text-[#d8fff0]">
            <ShieldCheck size={14} />
            24/7 Surveillance Engine Active
          </div>
        </div>

        <div className="grid gap-3">
          <div className="text-[0.72rem] font-bold uppercase tracking-[0.18em] text-vt-accent">
            Platform Modules
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            {FOOTER_LINKS.map((item) => (
              <Link
                key={item.href}
                href={item.href}
                className="text-[#c5d4f4] transition hover:text-vt-accent"
              >
                {item.label}
              </Link>
            ))}
          </div>
        </div>

        <div className="grid gap-3">
          <div className="text-[0.72rem] font-bold uppercase tracking-[0.18em] text-vt-accent">
            Contact &amp; Support
          </div>
          <div className="grid gap-2 text-xs text-[#c5d4f4]">
            <a
              href="mailto:security@vulntrack.ai"
              className="inline-flex items-center gap-2 transition hover:text-vt-accent"
            >
              <Mail size={14} />
              <span>security@vulntrack.ai</span>
            </a>
            <p className="leading-5 text-[#9db0d4]">
              Need enterprise onboarding, incident triage, or API integration support? Reach our security engineering
              team anytime.
            </p>
          </div>
        </div>
      </div>

      <div className="mx-auto mt-8 flex w-full max-w-[1440px] flex-col gap-2 border-t border-white/8 pt-5 text-xs text-[#8ea2c8] sm:flex-row sm:items-center sm:justify-between">
        <span>&copy; {year} VulnTrack AI. All rights reserved.</span>
        <span>Built for real-time cyber surveillance, zero-trust verification &amp; threat intelligence.</span>
      </div>
    </footer>
  );
}

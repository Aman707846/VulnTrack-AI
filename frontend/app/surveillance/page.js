"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { CheckCircle2, Copy, Globe, KeyRound, Plus, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";

import AppShell from "@/app/components/app-shell";
import {
  EmptyState,
  MetricCard,
  Panel,
  RiskBadge,
  SectionHeading,
  primaryButtonClassName,
  secondaryButtonClassName,
} from "@/app/components/ui";
import {
  addWatchlistDomain,
  createApiKey,
  deleteWatchlistDomain,
  fetchApiKeys,
  fetchWatchlist,
  recheckWatchlistDomain,
  revokeApiKey,
} from "@/lib/api";
import { formatDateTime, mapRisk } from "@/lib/scan-model";
import { restoreSession } from "@/lib/session";
import { useMounted } from "@/lib/use-mounted";

export default function SurveillancePage() {
  const router = useRouter();
  const mounted = useMounted();
  const [user, setUser] = useState(null);
  const [watchlist, setWatchlist] = useState([]);
  const [apiKeys, setApiKeys] = useState([]);
  const [domainInput, setDomainInput] = useState("");
  const [keyNameInput, setKeyNameInput] = useState("");
  const [newRawKey, setNewRawKey] = useState("");
  const [copiedKey, setCopiedKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    async function loadData() {
      const sessionUser = await restoreSession();
      if (!sessionUser) {
        router.replace("/login");
        return;
      }
      setUser(sessionUser);
      try {
        const [wl, keys] = await Promise.all([fetchWatchlist(), fetchApiKeys()]);
        setWatchlist(Array.isArray(wl) ? wl : []);
        setApiKeys(Array.isArray(keys) ? keys : []);
      } catch (err) {
        setError(err.message);
      }
    }
    loadData();
  }, [router]);

  if (!mounted) {
    return <main className="grid min-h-screen place-items-center text-vt-muted">Loading surveillance hub...</main>;
  }

  async function handleAddDomain(e) {
    e.preventDefault();
    if (!domainInput.trim()) return;
    setBusy(true);
    setError("");
    try {
      const created = await addWatchlistDomain(domainInput.trim());
      setWatchlist((prev) => [created, ...prev]);
      setDomainInput("");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRecheck(id) {
    setBusy(true);
    setError("");
    try {
      const updated = await recheckWatchlistDomain(id);
      setWatchlist((prev) => prev.map((item) => (item.id === id ? updated : item)));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteDomain(id) {
    setBusy(true);
    try {
      await deleteWatchlistDomain(id);
      setWatchlist((prev) => prev.filter((item) => item.id !== id));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateKey(e) {
    e.preventDefault();
    if (!keyNameInput.trim()) return;
    setBusy(true);
    setError("");
    setNewRawKey("");
    setCopiedKey(false);
    try {
      const created = await createApiKey(keyNameInput.trim());
      setNewRawKey(created.raw_key);
      setApiKeys((prev) => [created, ...prev]);
      setKeyNameInput("");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeKey(id) {
    setBusy(true);
    try {
      await revokeApiKey(id);
      setApiKeys((prev) => prev.filter((k) => k.id !== id));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const flaggedCount = watchlist.filter((item) => ["malicious", "suspicious"].includes(item.last_status)).length;

  return (
    <AppShell
      user={user}
      eyebrow="Automation & Integration"
      title="Watchlist & API Keys"
      subtitle="Continuously monitor client domains with live OSINT and integrate VulnTrack AI into external apps via REST API keys."
    >
      {error ? (
        <div className="rounded-2xl border border-[rgba(255,93,118,0.28)] bg-[rgba(255,93,118,0.12)] px-4 py-3 text-sm text-[#ffdce2]">
          {error}
        </div>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-3">
        <MetricCard label="Monitored Domains" value={watchlist.length} helper="Active domains under surveillance" tone="accent" />
        <MetricCard label="Flagged Domains" value={flaggedCount} helper="Domains with risk warnings" tone={flaggedCount ? "danger" : "safe"} />
        <MetricCard label="Active API Keys" value={apiKeys.length} helper="Keys authorized for POST /v1/scan" tone="default" />
      </div>

      <Panel>
        <SectionHeading
          eyebrow="Domain Surveillance"
          title="Automated Domain Watchlist"
          description="Add any domain to immediately inspect DNS, TLS, RDAP age, URLhaus, and ThreatFox IOC status."
        />

        <form onSubmit={handleAddDomain} className="mb-5 flex flex-col gap-3 sm:flex-row">
          <input
            type="text"
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
            placeholder="example.com"
            className="min-w-0 flex-1 rounded-2xl border border-vt-line bg-[rgba(3,10,21,0.58)] px-4 py-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-vt-accent"
          />
          <button type="submit" disabled={busy} className={primaryButtonClassName}>
            <Plus size={16} />
            <span>Add &amp; Scan Domain</span>
          </button>
        </form>

        {watchlist.length ? (
          <div className="grid gap-3">
            {watchlist.map((item) => {
              const risk = mapRisk(item.last_status);
              return (
                <div
                  key={item.id}
                  className="flex flex-col justify-between gap-4 rounded-2xl border border-white/10 bg-white/4 p-4 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 grid gap-1">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <Globe size={16} className="text-vt-accent" />
                      <strong className="break-all text-base font-semibold text-white">{item.domain}</strong>
                      <RiskBadge label={risk.label} tone={risk.tone} />
                      <span className="text-xs text-vt-muted">Score: {item.last_score}</span>
                    </div>
                    <p className="text-xs leading-6 text-[#b8c8e8]">{item.last_summary || "No issues detected."}</p>
                    <span className="text-[0.72rem] text-vt-muted">Last checked: {formatDateTime(item.last_checked_at)}</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleRecheck(item.id)}
                      className={secondaryButtonClassName}
                    >
                      <RefreshCw size={14} />
                      <span>Re-check</span>
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => handleDeleteDomain(item.id)}
                      className="grid h-11 w-11 place-items-center rounded-2xl border border-white/10 bg-white/5 text-[#ffdce2] hover:bg-[rgba(255,93,118,0.16)]"
                      aria-label={`Remove ${item.domain}`}
                    >
                      <Trash2 size={15} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <EmptyState
            title="No domains in watchlist"
            description="Add your company or client domains above to monitor TLS validity, domain age, and threat-feed exposure."
          />
        )}
      </Panel>

      <Panel>
        <SectionHeading
          eyebrow="External Integrations"
          title="REST API Keys (POST /v1/scan)"
          description="Generate an API key to scan URLs programmatically from your own backend, CI/CD, or security automations."
        />

        <form onSubmit={handleCreateKey} className="mb-5 flex flex-col gap-3 sm:flex-row">
          <input
            type="text"
            value={keyNameInput}
            onChange={(e) => setKeyNameInput(e.target.value)}
            placeholder="Production Webhook / CI Pipeline"
            className="min-w-0 flex-1 rounded-2xl border border-vt-line bg-[rgba(3,10,21,0.58)] px-4 py-3 text-sm text-white outline-none placeholder:text-slate-500 focus:border-vt-accent"
          />
          <button type="submit" disabled={busy} className={primaryButtonClassName}>
            <KeyRound size={16} />
            <span>Generate API Key</span>
          </button>
        </form>

        {newRawKey ? (
          <div className="mb-5 grid gap-2 rounded-2xl border border-[rgba(82,224,162,0.3)] bg-[rgba(82,224,162,0.08)] p-4 text-xs">
            <div className="font-semibold text-[#d8fff0]">Copy your new API key now (shown once):</div>
            <div className="break-all font-mono text-sm text-white">{newRawKey}</div>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard?.writeText(newRawKey);
                setCopiedKey(true);
              }}
              className="inline-flex w-fit items-center gap-1.5 text-vt-accent hover:underline"
            >
              {copiedKey ? <CheckCircle2 size={14} /> : <Copy size={14} />}
              <span>{copiedKey ? "Copied to clipboard" : "Copy API key"}</span>
            </button>
          </div>
        ) : null}

        {apiKeys.length ? (
          <div className="grid gap-2.5">
            {apiKeys.map((keyItem) => (
              <div
                key={keyItem.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-white/10 bg-white/4 px-4 py-3 text-sm"
              >
                <div className="min-w-0">
                  <div className="font-semibold text-white">{keyItem.name}</div>
                  <div className="text-xs text-vt-muted">
                    Prefix: <span className="font-mono text-[#c9d9ff]">{keyItem.key_prefix}...</span> • Created{" "}
                    {formatDateTime(keyItem.created_at)}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleRevokeKey(keyItem.id)}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-[rgba(255,93,118,0.28)] bg-[rgba(255,93,118,0.1)] px-3 py-1.5 text-xs font-semibold text-[#ffdce2] hover:bg-[rgba(255,93,118,0.2)]"
                >
                  <ShieldAlert size={13} />
                  <span>Revoke</span>
                </button>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState
            title="No API keys yet"
            description="Generate an API key above and send POST /v1/scan with header X-API-Key: vtk_... and body { url }."
          />
        )}
      </Panel>
    </AppShell>
  );
}

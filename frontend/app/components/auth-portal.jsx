"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { motion } from "framer-motion";
import { ArrowRight, Eye, EyeOff, KeyRound, Lock, MailCheck, Sparkles, UserPlus } from "lucide-react";

import BrandLogo from "@/app/components/brand-logo";
import SiteFooter from "@/app/components/site-footer";

import { primaryButtonClassName, secondaryButtonClassName } from "@/app/components/ui";
import {
  getGoogleLoginUrl,
  loginUser,
  requestPasswordResetOtp,
  requestRegisterOtp,
  resetPasswordWithOtp,
  verifyRegisterOtp,
} from "@/lib/api";
import {
  getRegistrationRoleConfig,
  getWorkspacePathForRole,
  REGISTRATION_ROLE_OPTIONS,
} from "@/lib/workspaces";
import { restoreSession, saveUser } from "@/lib/session";
import { useMounted } from "@/lib/use-mounted";

function cx(...values) {
  return values.filter(Boolean).join(" ");
}

const initialForm = {
  email: "",
  password: "",
  otp_code: "",
  new_password: "",
  role_code: "USER",
  organization_name: "",
  department: "",
  industry: "",
  company_size: "",
};

const loginHighlights = [
  {
    title: "Long-lived session",
    description: "Refresh cookies keep you signed in between visits without re-entering credentials every time.",
  },
  {
    title: "Role-aware routing",
    description: "Users land in the correct workspace immediately after login.",
  },
  {
    title: "Glassmorphism UI",
    description: "Blue and purple neon surfaces give the portal a cleaner security-console feel.",
  },
];

const registerHighlights = [
  {
    title: "Dynamic registration",
    description: "Fields change based on the selected role so the form stays focused.",
  },
  {
    title: "Workspace metadata",
    description: "Organization owner onboarding captures tenant context up front.",
  },
  {
    title: "Fast handoff",
    description: "Successful registration routes the user straight to the sign-in screen.",
  },
];

export default function AuthPortal({ mode = "login" }) {
  const router = useRouter();
  const searchParams = useSearchParams();
  const mounted = useMounted();
  const [form, setForm] = useState(initialForm);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [otpStage, setOtpStage] = useState(false);

  const selectedRole = useMemo(
    () => getRegistrationRoleConfig(form.role_code),
    [form.role_code],
  );

  useEffect(() => {
    if (!mounted) {
      return;
    }

    let active = true;

    async function hydrateSession() {
      const sessionUser = await restoreSession();
      if (!active) {
        return;
      }

      if (sessionUser) {
        router.replace(getWorkspacePathForRole(sessionUser?.role?.code));
      }
    }

    hydrateSession();

    return () => {
      active = false;
    };
  }, [mounted, router]);

  useEffect(() => {
    if (mode !== "login") {
      return;
    }

    const registered = searchParams.get("registered");
    if (registered === "1") {
      setNotice("Email verified and registration complete. Sign in with your new credentials.");
    }
    const reset = searchParams.get("reset");
    if (reset === "1") {
      setNotice("Password updated successfully. Sign in with your new password.");
    }
  }, [mode, searchParams]);

  if (!mounted) {
    return <main className="grid min-h-screen place-items-center text-vt-muted">Loading secure portal...</main>;
  }

  const copy = mode === "login" ? loginHighlights : registerHighlights;
  const title =
    mode === "login"
      ? "Secure login"
      : mode === "reset"
        ? "Reset your password"
        : "Create a role-aware SaaS account";
  const subtitle =
    mode === "login"
      ? "Sign in with email and password only. Sessions persist through a long-lived refresh token, and the backend routes you to the correct workspace."
      : mode === "reset"
        ? "Enter your registered email or Gmail to receive a 6-digit OTP verification code, then set a new password."
        : "Choose a role, verify your real email with a 6-digit OTP, and provision your workspace.";

  function updateField(name, value) {
    setForm((current) => ({ ...current, [name]: value }));
  }

  function buildRegistrationPayload() {
    const payload = {
      email: form.email,
      password: form.password,
      role_code: form.role_code,
    };
    for (const field of selectedRole.fields) {
      const rawValue = String(form[field.name] ?? "").trim();
      if (rawValue) {
        payload[field.name] = rawValue;
      }
    }
    return payload;
  }

  async function handleResendOtp() {
    setLoading(true);
    setError("");
    setNotice("");
    try {
      if (mode === "reset") {
        const res = await requestPasswordResetOtp({ email: form.email });
        setNotice(res.message);
      } else {
        const res = await requestRegisterOtp(buildRegistrationPayload());
        setNotice(res.message);
      }
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setLoading(true);
    setError("");
    setNotice("");

    try {
      if (mode === "login") {
        const response = await loginUser({
          email: form.email,
          password: form.password,
        });
        saveUser(response.user);
        router.replace(getWorkspacePathForRole(response.user?.role?.code));
        return;
      }

      if (mode === "reset") {
        if (!otpStage) {
          const res = await requestPasswordResetOtp({ email: form.email });
          setOtpStage(true);
          setNotice(res.message);
          return;
        }
        await resetPasswordWithOtp({
          email: form.email,
          otp_code: form.otp_code.trim(),
          new_password: form.new_password,
        });
        router.replace("/login?reset=1");
        return;
      }

      if (!otpStage) {
        const res = await requestRegisterOtp(buildRegistrationPayload());
        setOtpStage(true);
        setNotice(res.message);
        return;
      }

      const user = await verifyRegisterOtp({
        email: form.email,
        otp_code: form.otp_code.trim(),
      });
      setNotice(`Account verified for ${user.email}. Redirecting to login...`);
      router.replace("/login?registered=1");
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen flex-col">
      <main className="relative flex-1 overflow-x-hidden">
        <div className="pointer-events-none absolute -left-24 -top-28 -z-10 h-[420px] w-[420px] rounded-full bg-[radial-gradient(circle,rgba(99,102,241,0.28),transparent_70%)] blur-[70px]" />
        <div className="pointer-events-none absolute right-[-120px] top-16 -z-10 h-[380px] w-[380px] rounded-full bg-[radial-gradient(circle,rgba(168,85,247,0.24),transparent_70%)] blur-[70px]" />
        <div className="pointer-events-none absolute bottom-[-120px] left-[14%] -z-10 h-[360px] w-[360px] rounded-full bg-[radial-gradient(circle,rgba(59,130,246,0.18),transparent_70%)] blur-[72px]" />

        <div className="mx-auto grid w-[min(1280px,calc(100%-24px))] items-center gap-6 py-6 lg:grid-cols-[1.08fr_0.92fr] lg:py-10">
          <motion.section
            initial={{ opacity: 0, y: 18 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.45, ease: "easeOut" }}
            className="order-2 relative overflow-hidden rounded-[30px] border border-white/10 bg-[linear-gradient(150deg,rgba(19,27,55,0.88),rgba(5,10,22,0.92))] p-6 shadow-[0_30px_100px_rgba(0,0,0,0.45)] backdrop-blur-[28px] sm:p-8 lg:order-1 lg:p-10"
          >
            <div className="pointer-events-none absolute inset-x-12 top-0 h-px bg-gradient-to-r from-transparent via-white/70 to-transparent" />
            <div className="pointer-events-none absolute right-[-40px] top-[-24px] h-52 w-52 rounded-full bg-[radial-gradient(circle,rgba(99,102,241,0.22),transparent_70%)] blur-[26px]" />

            <div className="grid gap-6 xl:grid-cols-[1.15fr_0.85fr]">
              <div className="flex min-w-0 flex-col justify-between gap-6">
                <div className="grid gap-4">
                  <Link href="/" className="w-fit rounded-2xl border border-white/10 bg-white/5 px-3.5 py-2 transition hover:border-white/20">
                    <BrandLogo size={34} subtitle="Threat Surveillance" />
                  </Link>
                  <div>
                    <div className="text-[0.74rem] font-bold uppercase tracking-[0.22em] text-[#9fb4ff]">
                      {mode === "login" ? "Authentication Portal" : "Workspace Provisioning"}
                    </div>
                    <h1 className="mt-3 text-[clamp(2.1rem,4.5vw,4.2rem)] font-semibold leading-[0.98] tracking-[-0.05em] text-white">
                      {title}
                    </h1>
                    <p className="mt-4 max-w-2xl text-sm leading-7 text-[#aebde0] sm:text-base">{subtitle}</p>
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-1 xl:grid-cols-3">
                  {copy.map((item, index) => (
                    <motion.article
                      key={`${item.title}-${index}`}
                      initial={{ opacity: 0, y: 10 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.35, delay: 0.05 * index }}
                      className="min-w-0 rounded-[22px] border border-white/8 bg-white/5 p-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.05)]"
                    >
                      <div className="flex items-center gap-2 text-[0.75rem] font-semibold uppercase tracking-[0.14em] text-[#c9d5ff]">
                        <Sparkles size={14} className="shrink-0" />
                        {index + 1}
                      </div>
                      <strong className="mt-2.5 block break-words text-sm font-semibold text-white sm:text-base">
                        {item.title}
                      </strong>
                      <p className="mt-1.5 text-xs leading-6 text-[#a8b6d8] sm:text-sm">{item.description}</p>
                    </motion.article>
                  ))}
                </div>
              </div>

            <div className="grid gap-4">
              <div className="rounded-[26px] border border-white/10 bg-[linear-gradient(180deg,rgba(255,255,255,0.08),rgba(255,255,255,0.03))] p-5 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]">
                <div className="flex items-center gap-3">
                  <span className="grid h-12 w-12 place-items-center rounded-2xl bg-[linear-gradient(135deg,rgba(96,165,250,0.3),rgba(168,85,247,0.34))] text-white">
                    {mode === "login" ? <Lock size={20} /> : <UserPlus size={20} />}
                  </span>
                  <div>
                    <div className="text-[0.72rem] font-bold uppercase tracking-[0.18em] text-[#9fb4ff]">
                      {mode === "login" ? "Session Access" : "Role Selection"}
                    </div>
                    <strong className="mt-1 block text-lg font-semibold text-white">
                      {mode === "login"
                        ? "Email and password only"
                        : selectedRole.label}
                    </strong>
                  </div>
                </div>

                <div className="mt-5 grid gap-3">
                  {mode === "login" ? (
                    <div className="rounded-[20px] border border-white/8 bg-white/5 p-4 text-sm leading-7 text-[#c8d3ef]">
                      Login does not ask for a role. The JWT session is decoded after authentication and the app
                      sends the user directly to the correct workspace. The refresh token keeps the session alive
                      for future visits.
                    </div>
                  ) : (
                    <div className="rounded-[20px] border border-white/8 bg-white/5 p-4 text-sm leading-7 text-[#c8d3ef]">
                      Select a role first. The registration fields below will change to match the workspace you are
                      provisioning. Super admin is available for the initial platform bootstrap.
                    </div>
                  )}

                  <div className="grid gap-2">
                    <div className="text-[0.72rem] font-bold uppercase tracking-[0.18em] text-[#9fb4ff]">
                      Supported roles
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {REGISTRATION_ROLE_OPTIONS.map((role) => (
                        <span
                          key={role.code}
                          className={cx(
                            "rounded-full border px-3 py-1.5 text-[0.78rem] font-semibold uppercase tracking-[0.12em]",
                            form.role_code === role.code
                              ? "border-[rgba(144,191,255,0.35)] bg-[rgba(99,102,241,0.18)] text-white"
                              : "border-white/10 bg-white/5 text-[#c5d4f4]",
                          )}
                        >
                          {role.label}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              </div>

              <div className="rounded-[26px] border border-white/10 bg-white/5 p-5">
                <div className="text-[0.72rem] font-bold uppercase tracking-[0.18em] text-[#9fb4ff]">
                  {mode === "login" ? "Status" : "Registration Notes"}
                </div>
                {notice ? (
                  <div className="mt-3 rounded-2xl border border-[rgba(96,165,250,0.24)] bg-[rgba(59,130,246,0.12)] px-4 py-3 text-sm leading-6 text-[#e5eeff]">
                    {notice}
                  </div>
                ) : (
                  <div className="mt-3 text-sm leading-7 text-[#a8b6d8]">
                    {mode === "login"
                      ? "When a valid session exists, the portal will skip this screen and open the correct workspace."
                      : "Managers provide a department, owners provide organization metadata, and analysts/users only need their organization link."}
                  </div>
                )}
              </div>
            </div>
          </div>
        </motion.section>

        <motion.section
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45, delay: 0.08, ease: "easeOut" }}
          className="order-1 relative overflow-hidden rounded-[30px] border border-white/10 bg-[linear-gradient(180deg,rgba(16,22,45,0.96),rgba(8,13,28,0.98))] p-6 shadow-[0_30px_100px_rgba(0,0,0,0.44)] backdrop-blur-[28px] lg:order-2 lg:p-8"
        >
          <div className="pointer-events-none absolute inset-x-10 top-0 h-px bg-gradient-to-r from-transparent via-white/60 to-transparent" />
          <div className="mb-6">
            <div className="text-[0.72rem] font-bold uppercase tracking-[0.22em] text-[#9fb4ff]">
              {mode === "login" ? "Access Session" : mode === "reset" ? "Account Recovery" : "Provision Account"}
            </div>
            <h2 className="mt-2 text-[clamp(1.9rem,3vw,2.7rem)] font-semibold tracking-[-0.04em] text-white">
              {mode === "login" ? "Sign in" : mode === "reset" ? "Reset password" : "Register"}
            </h2>
            <p className="mt-3 max-w-[58ch] text-sm leading-7 text-[#a9b8da]">
              {mode === "login"
                ? "Use the email and password registered to your account. Workspace access is derived from the JWT session."
                : mode === "reset"
                  ? "Only registered accounts can request a password reset OTP."
                  : "Enter a valid email or Gmail. You will verify it with a 6-digit OTP before your account is activated."}
            </p>
          </div>

          <form className="grid gap-4" onSubmit={handleSubmit}>
            {mode === "register" && !otpStage ? (
              <div className="grid gap-2">
                <label htmlFor="role_code" className="text-[0.78rem] font-bold uppercase tracking-[0.18em] text-[#cfd9ff]">
                  Role
                </label>
                <div className="grid gap-2 sm:grid-cols-2">
                  {REGISTRATION_ROLE_OPTIONS.map((role) => (
                    <button
                      key={role.code}
                      type="button"
                      className={cx(
                        "rounded-[22px] border p-4 text-left transition duration-200",
                        form.role_code === role.code
                          ? "border-[rgba(120,158,255,0.35)] bg-[linear-gradient(180deg,rgba(80,105,212,0.3),rgba(255,255,255,0.04))] shadow-[0_18px_40px_rgba(79,70,229,0.18)]"
                          : "border-white/8 bg-white/4 hover:border-[rgba(120,158,255,0.22)] hover:bg-white/6",
                      )}
                      onClick={() => updateField("role_code", role.code)}
                    >
                      <div className="flex items-center justify-between gap-3">
                        <strong className="text-sm font-semibold text-white">{role.label}</strong>
                        <ArrowRight size={15} className="text-[#9fb4ff]" />
                      </div>
                      <p className="mt-2 text-sm leading-6 text-[#a9b8da]">{role.description}</p>
                    </button>
                  ))}
                </div>
              </div>
            ) : null}

            <div className="grid gap-2">
              <label htmlFor="email" className="text-[0.78rem] font-bold uppercase tracking-[0.18em] text-[#cfd9ff]">
                Email / Gmail
              </label>
              <input
                id="email"
                name="email"
                type="email"
                required
                disabled={otpStage}
                autoComplete="email"
                placeholder="yourname@gmail.com"
                className="w-full rounded-2xl border border-white/10 bg-[rgba(7,11,22,0.72)] px-4 py-3.5 text-white outline-none transition duration-200 placeholder:text-slate-500 focus:border-[rgba(120,158,255,0.45)] focus:shadow-[0_0_0_4px_rgba(120,158,255,0.14)] disabled:opacity-65"
                value={form.email}
                onChange={(event) => updateField("email", event.target.value)}
              />
            </div>

            {mode !== "reset" && !otpStage ? (
              <div className="grid gap-2">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="password" className="text-[0.78rem] font-bold uppercase tracking-[0.18em] text-[#cfd9ff]">
                    Password
                  </label>
                  {mode === "login" ? (
                    <button
                      type="button"
                      onClick={() => router.push("/forgot-password")}
                      className="text-xs font-medium text-[#9fb4ff] hover:text-white"
                    >
                      Forgot password?
                    </button>
                  ) : null}
                </div>
                <div className="relative">
                  <input
                    id="password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    required
                    minLength={mode === "register" ? 8 : undefined}
                    autoComplete={mode === "login" ? "current-password" : "new-password"}
                    placeholder={mode === "login" ? "Enter your password" : "Create a strong password (min 8 chars)"}
                    className="w-full rounded-2xl border border-white/10 bg-[rgba(7,11,22,0.72)] px-4 py-3.5 pr-12 text-white outline-none transition duration-200 placeholder:text-slate-500 focus:border-[rgba(120,158,255,0.45)] focus:shadow-[0_0_0_4px_rgba(120,158,255,0.14)]"
                    value={form.password}
                    onChange={(event) => updateField("password", event.target.value)}
                  />
                  <button
                    type="button"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 rounded-lg p-1.5 text-[#9fb4ff] hover:bg-white/10 hover:text-white"
                  >
                    {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                  </button>
                </div>
              </div>
            ) : null}

            {mode === "register" && !otpStage
              ? selectedRole.fields.map((field) => (
                  <div key={field.name} className="grid gap-2">
                    <label
                      htmlFor={field.name}
                      className="text-[0.78rem] font-bold uppercase tracking-[0.18em] text-[#cfd9ff]"
                    >
                      {field.label}
                    </label>
                    <input
                      id={field.name}
                      name={field.name}
                      type="text"
                      required={Boolean(field.required)}
                      placeholder={field.placeholder}
                      className="w-full rounded-2xl border border-white/10 bg-[rgba(7,11,22,0.72)] px-4 py-3.5 text-white outline-none transition duration-200 placeholder:text-slate-500 focus:border-[rgba(120,158,255,0.45)] focus:shadow-[0_0_0_4px_rgba(120,158,255,0.14)]"
                      value={form[field.name]}
                      onChange={(event) => updateField(field.name, event.target.value)}
                    />
                    <p className="text-xs leading-6 text-[#91a5cb]">{field.helper}</p>
                  </div>
                ))
              : null}

            {otpStage && (mode === "register" || mode === "reset") ? (
              <div className="grid gap-4 rounded-2xl border border-[rgba(120,158,255,0.22)] bg-white/4 p-4">
                <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.16em] text-[#9fb4ff]">
                  {mode === "reset" ? <KeyRound size={15} /> : <MailCheck size={15} />}
                  Enter 6-digit OTP sent to {form.email}
                </div>
                <div className="grid gap-2">
                  <label htmlFor="otp_code" className="text-[0.78rem] font-bold uppercase tracking-[0.18em] text-[#cfd9ff]">
                    OTP Code
                  </label>
                  <input
                    id="otp_code"
                    name="otp_code"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    placeholder="123456"
                    className="w-full rounded-2xl border border-white/10 bg-[rgba(7,11,22,0.72)] px-4 py-3.5 text-center text-lg font-semibold tracking-[0.35em] text-white outline-none transition duration-200 placeholder:tracking-normal placeholder:text-slate-500 focus:border-[rgba(120,158,255,0.45)]"
                    value={form.otp_code}
                    onChange={(event) => updateField("otp_code", event.target.value.replace(/\D/g, "").slice(0, 6))}
                  />
                </div>

                {mode === "reset" ? (
                  <div className="grid gap-2">
                    <label htmlFor="new_password" className="text-[0.78rem] font-bold uppercase tracking-[0.18em] text-[#cfd9ff]">
                      New Password
                    </label>
                    <div className="relative">
                      <input
                        id="new_password"
                        name="new_password"
                        type={showPassword ? "text" : "password"}
                        required
                        minLength={8}
                        autoComplete="new-password"
                        placeholder="Enter new password (min 8 chars)"
                        className="w-full rounded-2xl border border-white/10 bg-[rgba(7,11,22,0.72)] px-4 py-3.5 pr-12 text-white outline-none transition duration-200 placeholder:text-slate-500 focus:border-[rgba(120,158,255,0.45)]"
                        value={form.new_password}
                        onChange={(event) => updateField("new_password", event.target.value)}
                      />
                      <button
                        type="button"
                        aria-label={showPassword ? "Hide password" : "Show password"}
                        onClick={() => setShowPassword((prev) => !prev)}
                        className="absolute right-3 top-1/2 -translate-y-1/2 rounded-lg p-1.5 text-[#9fb4ff] hover:bg-white/10 hover:text-white"
                      >
                        {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                      </button>
                    </div>
                  </div>
                ) : null}

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <button
                    type="button"
                    disabled={loading}
                    onClick={handleResendOtp}
                    className="font-semibold text-[#9fb4ff] hover:text-white disabled:opacity-50"
                  >
                    Resend OTP
                  </button>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => {
                      setOtpStage(false);
                      updateField("otp_code", "");
                      setError("");
                      setNotice("");
                    }}
                    className="text-vt-muted hover:text-white"
                  >
                    Change email
                  </button>
                </div>
              </div>
            ) : null}

            {error ? (
              <div className="rounded-2xl border border-[rgba(248,113,113,0.28)] bg-[rgba(248,113,113,0.12)] px-4 py-3 text-sm leading-7 text-[#ffe4e6]">
                {error}
              </div>
            ) : null}

            {notice && mode !== "login" ? (
              <div className="rounded-2xl border border-[rgba(96,165,250,0.24)] bg-[rgba(59,130,246,0.12)] px-4 py-3 text-sm leading-7 text-[#e5eeff]">
                {notice}
              </div>
            ) : null}

            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button className={primaryButtonClassName} type="submit" disabled={loading}>
                {loading
                  ? "Working..."
                  : mode === "login"
                    ? "Enter workspace"
                    : mode === "reset"
                      ? otpStage
                        ? "Reset password"
                        : "Send reset OTP"
                      : otpStage
                        ? "Verify OTP & create account"
                        : "Send verification OTP"}
              </button>
              <button
                className={secondaryButtonClassName}
                type="button"
                onClick={() => router.push(mode === "login" ? "/register" : "/login")}
              >
                {mode === "login" ? "Go to register" : "Back to login"}
              </button>
            </div>

            {mode !== "reset" && !otpStage ? (
              <div className="pt-2">
                <div className="mb-3 flex items-center gap-3">
                  <div className="h-px flex-1 bg-white/10" />
                  <span className="text-[0.7rem] font-bold uppercase tracking-[0.18em] text-[#9fb4ff]">or</span>
                  <div className="h-px flex-1 bg-white/10" />
                </div>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => {
                    window.location.href = getGoogleLoginUrl();
                  }}
                  className="flex w-full items-center justify-center gap-3 rounded-2xl border border-white/15 bg-white/6 px-4 py-3.5 text-sm font-semibold text-white transition hover:border-white/30 hover:bg-white/10 disabled:opacity-60"
                >
                  <svg className="h-5 w-5" viewBox="0 0 24 24" aria-hidden="true">
                    <path
                      fill="#EA4335"
                      d="M12 10.2v3.9h5.4c-.2 1.3-1.5 3.9-5.4 3.9-3.2 0-5.9-2.7-5.9-6s2.7-6 5.9-6c1.8 0 3.1.8 3.8 1.5l2.6-2.5C16.7 3.4 14.5 2.5 12 2.5 6.8 2.5 2.5 6.8 2.5 12s4.3 9.5 9.5 9.5c5.5 0 9.1-3.9 9.1-9.3 0-.6-.1-1.1-.2-1.6H12z"
                    />
                  </svg>
                  <span>Continue with Google</span>
                </button>
              </div>
            ) : null}
          </form>
        </motion.section>
      </div>
    </main>
    <SiteFooter />
    </div>
  );
}

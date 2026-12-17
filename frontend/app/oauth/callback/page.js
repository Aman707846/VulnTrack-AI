"use client";

import { Suspense, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";

import { exchangeGoogleOAuthCode } from "@/lib/api";
import { saveUser } from "@/lib/session";
import { getWorkspacePathForRole } from "@/lib/workspaces";

function OAuthCallbackInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function completeGoogleLogin() {
      const oauthError = searchParams.get("error");
      if (oauthError) {
        if (active) {
          setError(oauthError);
        }
        return;
      }

      const code = searchParams.get("code");
      if (!code) {
        if (active) {
          setError("Missing Google OAuth authorization code.");
        }
        return;
      }

      try {
        const response = await exchangeGoogleOAuthCode(code);
        if (!active) {
          return;
        }
        saveUser(response.user);
        router.replace(getWorkspacePathForRole(response.user?.role?.code));
      } catch (err) {
        if (active) {
          setError(err.message || "Google sign-in failed.");
        }
      }
    }

    completeGoogleLogin();
    return () => {
      active = false;
    };
  }, [router, searchParams]);

  return (
    <main className="grid min-h-screen place-items-center px-4 text-white">
      <div className="w-full max-w-md rounded-3xl border border-white/10 bg-[rgba(10,16,34,0.92)] p-6 text-center shadow-2xl">
        {error ? (
          <div className="grid gap-4">
            <h1 className="text-xl font-semibold text-[#ffe4e6]">Google Sign-In Failed</h1>
            <p className="text-sm text-[#cbd5f5]">{error}</p>
            <button
              type="button"
              onClick={() => router.replace("/login")}
              className="rounded-2xl border border-white/15 bg-white/10 px-4 py-2.5 text-sm font-semibold text-white hover:bg-white/15"
            >
              Back to login
            </button>
          </div>
        ) : (
          <div className="grid gap-2">
            <h1 className="text-xl font-semibold">Completing Google sign-in...</h1>
            <p className="text-sm text-vt-muted">Verifying your Google account and opening your workspace.</p>
          </div>
        )}
      </div>
    </main>
  );
}

export default function OAuthCallbackPage() {
  return (
    <Suspense fallback={<main className="grid min-h-screen place-items-center text-vt-muted">Completing sign-in...</main>}>
      <OAuthCallbackInner />
    </Suspense>
  );
}

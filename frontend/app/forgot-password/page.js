import { Suspense } from "react";

import AuthPortal from "@/app/components/auth-portal";

export default function ForgotPasswordPage() {
  return (
    <Suspense fallback={<main className="grid min-h-screen place-items-center text-vt-muted">Loading password recovery...</main>}>
      <AuthPortal mode="reset" />
    </Suspense>
  );
}

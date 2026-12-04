import type { NextRequest } from "next/server";
import { backendHeaders, backendUrl, MASTER_COOKIE } from "@/lib/master-backend";
import { isAdminOrigin, noStoreJson } from "@/lib/http-security";

export async function POST(request: NextRequest) {
  if (!isAdminOrigin(request)) return noStoreJson({ detail: "Origem não autorizada." }, 403);

  let revoked = !request.cookies.get(MASTER_COOKIE)?.value;
  if (!revoked) {
    try {
      const response = await fetch(backendUrl("api/v1/master/logout"), {
        method: "POST", headers: backendHeaders(request), redirect: "error",
        cache: "no-store", signal: AbortSignal.timeout(10_000),
      });
      // 401 means this token is already invalid or revoked at the backend.
      revoked = response.ok || response.status === 401;
      void response.body?.cancel().catch(() => {});
    } catch {
      // Clear the browser cookie even where revocation could not be verified.
    }
  }
  const response = noStoreJson(revoked
    ? { authenticated: false, revoked: true }
    : { authenticated: false, revoked: false, detail: "Sessão encerrada neste navegador. O servidor não confirmou a revogação." },
    revoked ? 200 : 503);
  response.cookies.set(MASTER_COOKIE, "", { httpOnly: true, secure: true, sameSite: "strict", path: "/", maxAge: 0 });
  return response;
}

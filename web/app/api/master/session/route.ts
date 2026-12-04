import type { NextRequest } from "next/server";
import { backendHeaders, backendUrl, MASTER_COOKIE } from "@/lib/master-backend";
import { noStoreJson } from "@/lib/http-security";

export async function GET(request: NextRequest) {
  if (!request.cookies.get(MASTER_COOKIE)?.value) return noStoreJson({ authenticated: false }, 401);
  try {
    const response = await fetch(backendUrl("api/v1/master/session"), {
      headers: backendHeaders(request), redirect: "error", cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    void response.body?.cancel().catch(() => {});
    if (!response.ok) return noStoreJson({ authenticated: false }, [401, 403].includes(response.status) ? 401 : 503);
    return noStoreJson({ authenticated: true });
  } catch {
    return noStoreJson({ authenticated: false }, 503);
  }
}

import type { NextRequest } from "next/server";
import { backendHeaders, backendUrl, MASTER_COOKIE } from "@/lib/master-backend";
import { isAdminOrigin, noStoreJson, safeBackendResponse } from "@/lib/http-security";

export async function DELETE(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  if (!request.cookies.get(MASTER_COOKIE)?.value) return noStoreJson({ detail: "Não autorizado." }, 401);
  if (!isAdminOrigin(request)) return noStoreJson({ detail: "Origem não autorizada." }, 403);
  const { id } = await context.params;
  if (!/^\d{1,15}$/.test(id)) return noStoreJson({ detail: "Identificador inválido." }, 400);
  try {
    const response = await fetch(backendUrl(`api/v1/master/domains/${id}`), {
      method: "DELETE", headers: backendHeaders(request), redirect: "error",
      cache: "no-store", signal: AbortSignal.timeout(15_000),
    });
    return safeBackendResponse(response);
  } catch {
    return noStoreJson({ detail: "Serviço administrativo indisponível." }, 503);
  }
}

import type { NextRequest } from "next/server";
import { backendHeaders, backendUrl, MASTER_COOKIE } from "@/lib/master-backend";
import { isAdminOrigin, noStoreJson, safeBackendResponse } from "@/lib/http-security";
import { BodyTooLarge, JSON_LIMIT, readLimitedBody, UPLOAD_LIMIT, BodyReadTimeout } from "@/lib/request-body";

export const runtime = "nodejs";
export const maxDuration = 60;
const readPaths = new Set(["summary", "dataset", "feedbacks", "domains", "logs", "backup"]);
const writePaths = new Set(["domains", "media-authenticity"]);

async function proxy(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  if (!request.cookies.get(MASTER_COOKIE)?.value) return noStoreJson({ detail: "Não autorizado." }, 401);
  const { path } = await context.params;
  const resource = path[0];
  const isRead = request.method === "GET";
  if (path.length !== 1 || !(isRead ? readPaths : writePaths).has(resource)) {
    return noStoreJson({ detail: "Rota não permitida." }, 404);
  }
  if (!isRead && !isAdminOrigin(request)) return noStoreJson({ detail: "Origem não autorizada." }, 403);
  const headers = backendHeaders(request);
  const isUpload = resource === "media-authenticity";
  try {
    let body: ArrayBuffer | undefined;
    if (!isRead) {
      const type = request.headers.get("content-type") ?? "";
      const mime = type.split(";", 1)[0].trim().toLowerCase();
      if (mime !== (isUpload ? "multipart/form-data" : "application/json")) {
        return noStoreJson({ detail: "Formato inválido." }, 415);
      }
      headers.set("content-type", type);
      body = await readLimitedBody(request, isUpload ? UPLOAD_LIMIT : JSON_LIMIT);
    }

    const target = new URL(backendUrl(`api/v1/master/${resource}`));
    const allowedQuery: Record<string, string[]> = { dataset: ["page", "limit"], feedbacks: ["page", "limit"], domains: ["list_type"] };
    for (const key of allowedQuery[resource] ?? []) {
      const value = request.nextUrl.searchParams.get(key);
      if (value !== null) target.searchParams.set(key, value);
    }
    const response = await fetch(target, {
      method: request.method, headers, body, redirect: "error", cache: "no-store",
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(58_000)]),
    });
    return safeBackendResponse(response, resource === "backup");
  } catch (error) {
    if (error instanceof BodyReadTimeout) return noStoreJson({ detail: "Tempo limite do envio excedido." }, 408);
    if (error instanceof BodyTooLarge) return noStoreJson({ detail: "O envio excede o limite permitido." }, 413);
    return noStoreJson({ detail: "Serviço administrativo indisponível." }, 503);
  }
}

export const GET = proxy;
export const POST = proxy;

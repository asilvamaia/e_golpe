import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

export const NO_STORE = "private, no-store, max-age=0";
export function isAdminOrigin(request: NextRequest): boolean {
  const origin = request.headers.get("origin");
  if (!origin || request.headers.get("sec-fetch-site") === "cross-site") return false;
  let normalized: string;
  try {
    normalized = new URL(origin).origin;
  } catch {
    return false;
  }
  if (normalized !== origin) return false;
  const configuredOrigin = process.env.ADMIN_WEB_ORIGIN ??
    (process.env.NODE_ENV === "production" ? "https://fraude.servicos.ia.br" : request.nextUrl.origin);
  return normalized === configuredOrigin;
}

export function noStoreJson(body: unknown, status = 200): NextResponse {
  return NextResponse.json(body, { status, headers: { "cache-control": NO_STORE } });
}

export async function safeBackendResponse(response: Response, allowZip = false): Promise<NextResponse> {
  const mime = response.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
  if (response.status === 204) {
    return new NextResponse(null, { status: 204, headers: { "cache-control": NO_STORE } });
  }
  if (response.status >= 300 && response.status < 400) {
    void response.body?.cancel().catch(() => {});
    return noStoreJson({ detail: "Resposta inesperada do serviço de análise." }, 502);
  }
  if (mime !== "application/json" && !(allowZip && response.ok && mime === "application/zip")) {
    void response.body?.cancel().catch(() => {});
    return noStoreJson({ detail: "Resposta inesperada do serviço de análise." }, 502);
  }
  const headers = new Headers({ "content-type": mime, "cache-control": NO_STORE, "x-content-type-options": "nosniff" });
  if (mime === "application/zip") headers.set("content-disposition", 'attachment; filename="egolpe-backup.zip"');
  return new NextResponse(response.body, { status: response.status, headers });
}

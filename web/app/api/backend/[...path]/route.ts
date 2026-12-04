import type { NextRequest } from "next/server";
import { backendHeaders, backendUrl } from "@/lib/master-backend";
import { noStoreJson, safeBackendResponse } from "@/lib/http-security";
import { BodyTooLarge, JSON_LIMIT, UPLOAD_LIMIT, readJson, readLimitedBody, BodyReadTimeout } from "@/lib/request-body";

export const runtime = "nodejs";
export const maxDuration = 60;

const readPaths = new Set(["api/v1/stats", "health"]);
const writePaths = new Set(["api/v1/analyze", "api/v1/analyze-text", "api/v1/analyze-file", "api/v1/check-password", "api/v1/feedback"]);

async function proxy(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const { path } = await context.params;
  const joinedPath = path.join("/");
  const isRead = request.method === "GET";
  if (!(isRead ? readPaths : writePaths).has(joinedPath)) {
    return noStoreJson({ detail: "Rota não permitida." }, 404);
  }

  const headers = backendHeaders();
  const isUpload = joinedPath === "api/v1/analyze-file";
  const isPasswordCheck = joinedPath === "api/v1/check-password";
  try {
    let body: ArrayBuffer | string | undefined;
    if (!isRead) {
      const type = request.headers.get("content-type") ?? "";
      const mime = type.split(";", 1)[0].trim().toLowerCase();
      if (mime !== (isUpload ? "multipart/form-data" : "application/json")) {
        return noStoreJson({ detail: "Formato inválido." }, 415);
      }
      headers.set("content-type", type);
      body = await readLimitedBody(request, isUpload ? UPLOAD_LIMIT : isPasswordCheck ? 128 : JSON_LIMIT);
      if (isPasswordCheck) {
        let parsed: unknown;
        try {
          parsed = readJson(body);
        } catch {
          return noStoreJson({ detail: "Consulta de senha inválida." }, 400);
        }
        if (!parsed || typeof parsed !== "object" || !("prefix" in parsed) ||
          Object.keys(parsed).length !== 1 || typeof parsed.prefix !== "string" ||
          !/^[0-9A-F]{5}$/.test(parsed.prefix)) {
          return noStoreJson({ detail: "Envie somente o prefixo do hash, nunca a senha." }, 400);
        }
        body = JSON.stringify({ prefix: parsed.prefix });
      }
    }

    const target = new URL(backendUrl(joinedPath));
    if (isUpload) target.searchParams.set("source", "web_next");
    const response = await fetch(target, {
      method: request.method, headers, body, redirect: "error", cache: "no-store",
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(58_000)]),
    });
    return safeBackendResponse(response);
  } catch (error) {
    if (error instanceof BodyReadTimeout) return noStoreJson({ detail: "Tempo limite do envio excedido." }, 408);
    if (error instanceof BodyTooLarge) {
      return noStoreJson({ detail: "O envio excede o tamanho permitido." }, 413);
    }
    return noStoreJson({ detail: "Serviço de análise temporariamente indisponível. Tente novamente em instantes." }, 502);
  }
}

export const GET = proxy;
export const POST = proxy;

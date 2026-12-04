import type { NextRequest } from "next/server";
import { backendHeaders, backendUrl, MASTER_COOKIE } from "@/lib/master-backend";
import { isAdminOrigin, noStoreJson } from "@/lib/http-security";
import { BodyTooLarge, readJson, readLimitedBody, BodyReadTimeout } from "@/lib/request-body";

export const runtime = "nodejs";

export async function POST(request: NextRequest) {
  if (!isAdminOrigin(request)) return noStoreJson({ detail: "Origem não autorizada." }, 403);
  if (request.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") {
    return noStoreJson({ detail: "Formato inválido." }, 415);
  }
  let body: unknown;
  try {
    body = readJson(await readLimitedBody(request, 4096));
  } catch (error) {
    if (error instanceof BodyReadTimeout) return noStoreJson({ detail: "Tempo limite do envio excedido." }, 408);
    return error instanceof BodyTooLarge
      ? noStoreJson({ detail: "O envio excede o limite permitido." }, 413)
      : noStoreJson({ detail: "Formato inválido." }, 400);
  }
  if (!body || typeof body !== "object" || !("password" in body) || typeof body.password !== "string" ||
    !body.password || body.password.length > 256) {
    return noStoreJson({ detail: "Senha inválida." }, 400);
  }
  try {
    const response = await fetch(backendUrl("api/v1/master/login"), {
      method: "POST",
      headers: new Headers({ ...Object.fromEntries(backendHeaders()), "content-type": "application/json" }),
      body: JSON.stringify({ password: body.password }),
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      if ([401, 403].includes(response.status)) return noStoreJson({ detail: "Credenciais inválidas." }, response.status);
      if (response.status === 429) return noStoreJson({ detail: "Muitas tentativas. Aguarde antes de tentar novamente." }, 429);
      return noStoreJson({ detail: "Serviço administrativo indisponível." }, 503);
    }
    const data = await response.json();
    if (typeof data.token !== "string" || !/^[A-Za-z0-9_.~-]{20,2048}$/.test(data.token)) {
      return noStoreJson({ detail: "Não foi possível validar o acesso." }, 503);
    }
    const result = noStoreJson({ authenticated: true });
    const ttl = Number.isInteger(data.expires_in) && data.expires_in > 0 ? Math.min(data.expires_in, 8 * 60 * 60) : 8 * 60 * 60;
    result.cookies.set(MASTER_COOKIE, data.token, { httpOnly: true, secure: true, sameSite: "strict", path: "/", maxAge: ttl });
    return result;
  } catch {
    return noStoreJson({ detail: "Não foi possível validar o acesso." }, 503);
  }
}

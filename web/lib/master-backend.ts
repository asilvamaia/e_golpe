import type { NextRequest } from "next/server";

export const MASTER_COOKIE = "eg_master_session";

export function backendUrl(path: string) {
  const base = new URL(process.env.API_BASE_URL ?? "https://api-fraude.servicos.ia.br");
  if (base.username || base.password || base.search || base.hash || base.pathname !== "/" ||
    (base.protocol !== "https:" && !(process.env.NODE_ENV !== "production" &&
      base.protocol === "http:" && ["127.0.0.1", "localhost", "[::1]"].includes(base.hostname)))) {
    throw new Error("API_BASE_URL deve ser a origem HTTPS do backend.");
  }
  return new URL(path.replace(/^\/+/, ""), base).toString();
}

export function backendHeaders(request?: NextRequest) {
  const headers = new Headers({ accept: "application/json" });
  if (process.env.API_KEY_SECRET) headers.set("x-api-key", process.env.API_KEY_SECRET);
  const session = request?.cookies.get(MASTER_COOKIE)?.value;
  if (session) headers.set("x-master-session", session);
  return headers;
}

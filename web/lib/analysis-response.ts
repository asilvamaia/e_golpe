const MAX_ANALYSIS_RESPONSE = 256 * 1024;

export const SERVICE_UNAVAILABLE = "O serviço de análise está temporariamente indisponível. Nenhum resultado foi confirmado. Tente novamente em instantes.";

type FailureCode = "busy" | "upstream_unavailable" | "rejected" | "invalid_response" | "transport" | "timeout";
export type AnalysisFailure = { ok: false; code: FailureCode; status: number; detail: string };

export function analysisFailure(code: FailureCode, upstreamStatus?: number): AnalysisFailure {
  if (code === "busy") {
    return { ok: false, code, status: 429, detail: "O serviço está com muitas consultas. Aguarde um pouco antes de tentar novamente." };
  }
  if (code === "rejected") {
    const errors: Record<number, string> = {
      400: "Confira os dados informados e tente novamente.",
      413: "O envio excede o tamanho permitido.",
      415: "O formato do envio não é aceito.",
      422: "Confira os dados informados e tente novamente.",
    };
    if (upstreamStatus && errors[upstreamStatus]) {
      return { ok: false, code, status: upstreamStatus, detail: errors[upstreamStatus] };
    }
  }
  return { ok: false, code, status: code === "timeout" ? 504 : code === "invalid_response" ? 502 : 503,
    detail: SERVICE_UNAVAILABLE };
}

async function readResponseBody(response: Response): Promise<unknown> {
  if (!response.body) throw new Error("Empty analysis");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let done = false;
  let data = "";
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) { done = true; break; }
      size += next.value.byteLength;
      if (size > MAX_ANALYSIS_RESPONSE) throw new Error("Large analysis");
      data += decoder.decode(next.value, { stream: true });
    }
    return JSON.parse(data + decoder.decode());
  } finally {
    if (!done) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function normalizeAnalysisResponse(response: Response) {
  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    if (response.status === 429) return analysisFailure("busy");
    if ([400, 413, 415, 422].includes(response.status)) return analysisFailure("rejected", response.status);
    if ([408, 504].includes(response.status)) return analysisFailure("timeout");
    return analysisFailure(response.status >= 500 ? "upstream_unavailable" : "invalid_response");
  }
  const mime = response.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  // A proxy may label a JSON response as text/plain. Accept it only after
  // bounded parsing and validating the analysis envelope. Never relay HTML.
  if (mime && mime !== "application/json" && mime !== "text/plain" && !/^application\/[a-z\d.+-]+\+json$/.test(mime)) {
    void response.body?.cancel().catch(() => {});
    return analysisFailure("invalid_response");
  }
  try {
    const data = await readResponseBody(response);
    if (!data || typeof data !== "object" || Array.isArray(data) || !("analysis" in data) ||
      typeof data.analysis !== "string" || !data.analysis.trim() ||
      !("status" in data) || data.status !== "success") {
      return analysisFailure("invalid_response");
    }
    return { ok: true as const, data };
  } catch {
    return analysisFailure("invalid_response");
  }
}

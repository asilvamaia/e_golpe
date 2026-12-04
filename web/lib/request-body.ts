export const JSON_LIMIT = 64 * 1024;
export const UPLOAD_LIMIT = 4 * 1024 * 1024 + 64 * 1024;
export class BodyTooLarge extends Error {}
export class BodyReadTimeout extends Error {}

export async function readLimitedBody(request: Request, maxBytes: number, timeoutMs = 25_000): Promise<ArrayBuffer> {
  if (Number(request.headers.get("content-length")) > maxBytes) {
    void request.body?.cancel().catch(() => {});
    throw new BodyTooLarge();
  }
  if (!request.body) return new ArrayBuffer(0);
  const reader = request.body.getReader();
  let data = new Uint8Array(0);
  let total = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new BodyReadTimeout()), timeoutMs);
  });
  async function consume() {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value.byteLength) continue;
      const required = total + value.byteLength;
      if (required > maxBytes) throw new BodyTooLarge();
      if (required > data.byteLength) {
        const resized = new Uint8Array(Math.min(maxBytes, Math.max(data.byteLength * 2, required, 1024)));
        resized.set(data);
        data = resized;
      }
      data.set(value, total);
      total = required;
    }
  }
  try {
    await Promise.race([consume(), deadline]);
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally {
    clearTimeout(timer);
    reader.releaseLock();
  }
  return data.buffer.slice(0, total);
}

export function readJson(buffer: ArrayBuffer): unknown {
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(buffer));
}

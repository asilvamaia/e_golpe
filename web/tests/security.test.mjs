import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { comparePasswordSuffix, localPasswordHash } from "../lib/pwned-passwords.ts";
import { BodyReadTimeout, BodyTooLarge, readLimitedBody } from "../lib/request-body.ts";

function streamRequest(stream) {
  return new Request("https://example.test/", { method: "POST", duplex: "half", body: stream });
}

test("reads normal small input without changing its bytes", async () => {
  const request = new Request("https://example.test/", { method: "POST", body: "olá" });
  const parsed = await readLimitedBody(request, 4);
  assert.equal(new TextDecoder().decode(parsed), "olá");
});

test("enforces the byte limit during incremental reads", async () => {
  let cancelled = false;
  const request = streamRequest(new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array([1, 2]));
      controller.enqueue(new Uint8Array([3, 4]));
    },
    cancel() { cancelled = true; },
  }));
  await assert.rejects(readLimitedBody(request, 3), BodyTooLarge);
  assert.equal(cancelled, true);
});

test("cancels a request body that never completes", async () => {
  let cancelled = false;
  const request = streamRequest(new ReadableStream({ cancel() { cancelled = true; } }));
  await assert.rejects(readLimitedBody(request, 100, 20), BodyReadTimeout);
  assert.equal(cancelled, true);
});

test("derives the documented range-protocol digest locally", async () => {
  const sample = "value used only in unit tests";
  const expected = createHash("sha1").update(sample, "utf8").digest("hex").toUpperCase();
  assert.equal(await localPasswordHash(sample), expected);
});

test("zero-count padding is not a match; service failure is not a safe result", () => {
  const suffix = "AB".repeat(17) + "A";
  assert.equal(comparePasswordSuffix({ status: "success", suffixes: `${suffix}:0\n` }, suffix), false);
  assert.equal(comparePasswordSuffix({ status: "success", suffixes: `${suffix}:17\r\n` }, suffix), true);
  assert.throws(() => comparePasswordSuffix({ status: "unavailable" }, suffix));
  assert.throws(() => comparePasswordSuffix({ status: "success", suffixes: "" }, suffix));
});

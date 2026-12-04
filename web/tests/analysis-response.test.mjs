import test from "node:test";
import assert from "node:assert/strict";
import { normalizeAnalysisResponse, analysisFailure } from "../lib/analysis-response.ts";

const analysis = { status: "success", analysis: "Análise sintética", verdict: "INCONCLUSIVO" };
test("accepts JSON and tolerates an incorrect plain-text MIME only for a valid analysis", async () => {
  for (const mime of ["application/json", "application/vnd.egolpe+json", "text/plain"]) {
    const result = await normalizeAnalysisResponse(new Response(JSON.stringify(analysis), { headers: {"content-type": mime} }));
    assert.deepEqual(result, {ok:true, data:analysis});
  }
});
test("unavailable HTML never reaches the UI as source markup", async () => {
  const result = await normalizeAnalysisResponse(new Response("<html>Maintenance</html>", {status:503,headers:{"content-type":"text/html"}}));
  assert.equal(result.ok, false);
  assert.equal(result.code,"upstream_unavailable");
  assert.equal(result.status,503);
  assert.doesNotMatch(result.detail,/Maintenance|<html>/);
});
test("non-analysis successes and redirects are never rendered as successful analyses", async () => {
  for (const response of [Response.json({status:"success"}), new Response("<html>Maintenance</html>"),
    new Response(null,{status:302,headers:{location:"https://example.org/"}})]) {
    assert.equal((await normalizeAnalysisResponse(response)).code,"invalid_response");
  }
});
test("preserves actionable status codes without copying upstream details", async () => {
  for (const status of [413, 415, 422, 429, 504]) {
    const result = await normalizeAnalysisResponse(Response.json({detail:"Internal diagnostic"}, {status}));
    assert.equal(result.status,status);
    assert.doesNotMatch(result.detail,/Internal diagnostic/);
  }
  assert.equal(analysisFailure("transport").status, 503);
});
test("limits even plain JSON response streaming", async () => {
  const result = await normalizeAnalysisResponse(Response.json({...analysis,analysis:"a".repeat(262144)}));
  assert.equal(result.code,"invalid_response");
});

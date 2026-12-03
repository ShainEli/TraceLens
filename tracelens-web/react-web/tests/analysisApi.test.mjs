import assert from "node:assert/strict";
import test from "node:test";
import { createApi } from "../src/api.js";

test("analysis coverage is batch-scoped and report requests carry their mode", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async () => Response.json({}));
  const api = createApi("token");
  const { signal } = new AbortController();

  await api.analysisCoverage("batch", signal);
  await api.analysisHistory("batch", "single", signal);
  await api.analysisHistory("batch", "fusion", signal);
  await api.analysisReport("batch", "report", "fusion", signal);

  assert.deepEqual(fetch.mock.calls.map(({ arguments: [path] }) => path), [
    "/api/windows/analysis/coverage?batchId=batch",
    "/api/windows/analysis/history?batchId=batch&mode=single",
    "/api/windows/analysis/history?batchId=batch&mode=fusion",
    "/api/windows/analysis/history/report?batchId=batch&mode=fusion",
  ]);
  for (const { arguments: [, options] } of fetch.mock.calls) {
    assert.equal(options.signal, signal);
    assert.equal(options.headers.Authorization, "Bearer token");
  }
});

test("Linux models, runs, and history use the Linux single-batch routes", async (context) => {
  const fetch = context.mock.method(globalThis, "fetch", async (path, { method }) => {
    if (method === "POST" && path.endsWith("/runs")) {
      return new Response('event: done\ndata: {"markdown":"Linux report"}\n\n', {
        headers: { "Content-Type": "text/event-stream" },
      });
    }
    return Response.json({});
  });
  const api = createApi("token", undefined, "linux");
  const { signal } = new AbortController();
  const run = { batchId: "linux batch", runId: "run/id", platformId: 1, mode: "single" };

  await api.analysisModels(signal);
  await api.analysisHistory(run.batchId, "single", signal);
  await api.analysisReport(run.batchId, "report/id", "single", signal);
  let ready = false;
  const result = await api.startAnalysis(run, { signal, onReady: () => { ready = true; }, onDelta: () => {} });
  await api.stopAnalysis(run.batchId, run.runId, signal);

  assert.equal(ready, true);
  assert.deepEqual(result, { status: "done", report: { markdown: "Linux report" } });
  assert.deepEqual(fetch.mock.calls.map(({ arguments: [path, { method }] }) => [method, path]), [
    ["GET", "/api/linux/analysis/models"],
    ["GET", "/api/linux/analysis/history?batchId=linux+batch"],
    ["GET", "/api/linux/analysis/history/report%2Fid?batchId=linux+batch"],
    ["POST", "/api/linux/analysis/runs"],
    ["DELETE", "/api/linux/analysis/runs/run%2Fid?batchId=linux+batch"],
  ]);
  assert.deepEqual(JSON.parse(fetch.mock.calls[3].arguments[1].body), run);
  for (const { arguments: [, options] } of fetch.mock.calls) {
    assert.equal(options.signal, signal);
    assert.equal(options.headers.Authorization, "Bearer token");
  }
});

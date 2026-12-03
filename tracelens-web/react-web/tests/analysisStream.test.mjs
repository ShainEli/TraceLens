import assert from "node:assert/strict";
import test from "node:test";
import { readAnalysisStream } from "../src/analysisStream.mjs";

function response(events) {
  const bytes = new TextEncoder().encode(events);
  return new Response(new ReadableStream({
    start(controller) {
      for (let offset = 0; offset < bytes.length; offset++) {
        controller.enqueue(bytes.subarray(offset, offset + 1));
      }
      controller.close();
    },
  }));
}

test("analysis stream preserves fragmented UTF-8 and returns the saved report", async () => {
  const chunks = [];
  const stream = response(': keep-alive\r\n\r\nevent: delta\r\ndata: {"text":"可疑登录"}\r\n\r\nevent: delta\ndata: {\n' +
    'data: "text":"\\n"}\n\nevent: done\ndata: {"id":"report","markdown":"研判完成"}\n\n');

  const outcome = await readAnalysisStream(stream, (chunk) => chunks.push(chunk));

  assert.deepEqual(chunks, ["可疑登录", "\n"]);
  assert.deepEqual(outcome, { status: "done", report: { id: "report", markdown: "研判完成" } });
});

test("analysis stream handles a cancelled run without publishing a report", async () => {
  assert.deepEqual(await readAnalysisStream(response("event: cancelled\ndata: {}\n\n"), assert.fail),
    { status: "cancelled" });
});

test("a model failure returns local EDR evidence separately from model output", async () => {
  const chunks = [];
  const stream = response('event: delta\ndata: {"text":"未完成的模型输出"}\n\n' +
    'event: local_fallback\ndata: {"markdown":"本地证据结论"}\n\n');
  assert.deepEqual(await readAnalysisStream(stream, (chunk) => chunks.push(chunk)),
    { status: "local_fallback", markdown: "本地证据结论" });
  assert.deepEqual(chunks, ["未完成的模型输出"]);
});

test("analysis stream reports terminal errors and unexpected disconnects", async () => {
  await assert.rejects(readAnalysisStream(response('event: error\ndata: {"message":"模型不可用"}\n\n'), assert.fail), /模型不可用/);
  await assert.rejects(readAnalysisStream(response(": keep-alive\n\n"), assert.fail), /连接中断/);
});

const terminalEvents = ["delta", "done", "error", "cancelled", "local_fallback"];
const telemetryEvents = ["metrics", "started", "ready", "phase", "progress", "turn"];

export async function readAnalysisStream(response, onDelta, onEvent) {
  if (!response.body) throw new Error("服务未返回研判流");
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += value;
      let boundary;
      while ((boundary = /\r?\n\r?\n/.exec(buffer))) {
        const lines = buffer.slice(0, boundary.index).split(/\r?\n/);
        buffer = buffer.slice(boundary.index + boundary[0].length);
        const event = lines.find((line) => line.startsWith("event:"))?.slice(6).trim();
        if (!terminalEvents.includes(event) && !(onEvent && telemetryEvents.includes(event))) continue;
        const data = lines.filter((line) => line.startsWith("data:"))
          .map((line) => line.slice(5).replace(/^ /, "")).join("\n");
        const payload = JSON.parse(data);
        onEvent?.(event, payload);
        if (event === "delta" && typeof payload.text === "string") onDelta(payload.text);
        if (event === "done") return { status: "done", report: payload };
        if (event === "local_fallback") {
          if (typeof payload.markdown !== "string") throw new Error("服务未返回本地研判结论");
          return { status: "local_fallback", markdown: payload.markdown };
        }
        if (event === "cancelled") return { status: "cancelled" };
        if (event === "error") {
          throw Object.assign(new Error(payload.message || "研判失败"), { terminal: true, code: payload.code });
        }
      }
    }
    throw new Error("研判连接中断，请刷新历史核对结果");
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

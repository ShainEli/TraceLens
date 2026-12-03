"""Minimal local Unified analysis provider: one OpenAI-compatible SSE endpoint.

Serves /v1/chat/completions with a fixed streamed Markdown report so the unified stack can
exercise the analysis run pipeline (SSE relay, history persistence, cancellation) without any
external model. Authorization header is accepted but not validated; requests are logged to
provider.jsonl next to this script.
"""

import http.server
import json
from pathlib import Path
import time

PORT = 26785
LOG = Path(__file__).resolve().parent / "provider.jsonl"
REPORT = """## 本机研判结论（受控夹具）

### 结论
- 测试批次的受控证据流已完整走通：证据装配 → 模型流式输出 → 历史落库。
- 本报告由本地 mock provider 生成，仅用于统一实例管线验证。

### 时间线
1. 受控时间点 T1：上传完成（夹具）。
2. 受控时间点 T2：研判发起。

### 局限
- 无真实威胁研判语义；不作为安全结论使用。
"""


class Provider(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        with LOG.open("a") as log:
            log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                  "model": body.get("model"), "messages": len(body.get("messages", []))}) + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        chunk = REPORT.encode()
        for index in range(0, len(chunk), 512):
            piece = chunk[index:index + 512].decode()
            event = {"choices": [{"delta": {"content": piece}}]}
            self.wfile.write(b"data: " + json.dumps(event, ensure_ascii=False).encode() + b"\n\n")
            self.wfile.flush()
            time.sleep(0.01)
        self.wfile.write(b"data: " + json.dumps({"choices": [{"delta": {}, "finish_reason": "stop"}]},
                                                 ensure_ascii=False).encode() + b"\n\n")
        self.wfile.write(b"data: [DONE]\n\n")


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Provider).serve_forever()

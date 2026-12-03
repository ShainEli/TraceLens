"""Controlled OpenAI-compatible SSE fixture for deployment verification (never a real model).

Container counterpart of deploy/local_provider.py, self-contained and bound to all interfaces so
the compose network can reach it. Every chat request streams the same fixed Markdown report and
is appended to stdout; the Authorization header is accepted but not validated.
"""

import http.server
import json
import time

PORT = 26785
REPORT = """## 受控研判结论（部署验证夹具）

### 结论
- 批次证据装配 → 模型流式输出 → 历史落库链路已走通。
- 本报告由容器内 mock provider 生成，仅用于部署验证，不构成任何安全结论。

### 证据覆盖与局限
- 覆盖范围以调用方实际传入的证据为准，本夹具不读取也不理解证据内容。
- 无真实威胁研判语义，不得据此做出任何处置决定。

### 时间线
1. 受控时间点 T0：部署验证开始。
2. 受控时间点 T1：上传任务完成。
3. 受控时间点 T2：研判流建立并逐段到达客户端。

### 待核查项
- 逐段到达的时间差是否大于代理缓冲的判定阈值。
- 取消、历史落库与权限撤销行为需由对应检查项另行验证。

### 防御性处置建议
- 仅用于验证部署链路；生产环境请在设置页配置真实模型平台并移除验证叠加文件。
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
        print(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                          "model": body.get("model"), "messages": len(body.get("messages", []))}),
              flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        # Paced on purpose (about two seconds in total): a proxy that buffers would deliver
        # nothing until the very end, which verify_flow.py detects. Pieces are cut on
        # character boundaries so multi-byte text is never split.
        time.sleep(0.5)
        for index in range(0, len(REPORT), 32):
            event = {"choices": [{"delta": {"content": REPORT[index:index + 32]}}]}
            self.wfile.write(b"data: " + json.dumps(event, ensure_ascii=False).encode() + b"\n\n")
            self.wfile.flush()
            time.sleep(0.15)
        self.wfile.write(b"data: " + json.dumps({"choices": [{"delta": {}, "finish_reason": "stop"}]},
                                                 ensure_ascii=False).encode() + b"\n\n")
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Provider).serve_forever()

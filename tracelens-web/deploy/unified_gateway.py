"""Unified unified-entrance gateway: React statics + full /api allowlist to one Spring.

Unlike the per-pilot gateways this entrance exposes every migrated surface: auth, admin,
uploads and task SSE for all five modules, the whole /api/cmd command set, cross-module and
collaboration commands, per-module Analysis analysis streams and the customer multi-host
session. The mode file (candidate|compatibility|maintenance) selects the upstream replica;
the maintenance mode fails closed exactly like the Analysis gateways.

Uploads are streamed to the upstream in chunks so a 2 GB archive never sits in gateway memory.
"""

import http.client
import http.server
import json
import mimetypes
from pathlib import Path
import re
import select
import socket
import sys
import threading
from urllib.parse import unquote, urlsplit

MODULES = ("windows", "linux", "middleware", "database", "edr")
UUID = r"[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}"
ANALYSIS = "/api/(" + "|".join(MODULES) + "|customer)/analysis"
MAX_BODY = 2 * 1024 * 1024 * 1024
CHUNK = 8 * 1024 * 1024
MAX_REPLY = 512 * 1024 * 1024
HEADERS = {"content-type", "content-disposition", "x-tracelens-backend",
           "x-tracelens-workbench", "x-tracelens-cross-profile", "x-tracelens-collab-profile",
           "x-tracelens-analysis-profile", "x-tracelens-analysis-replica", "x-tracelens-analysis-fusion",
           "x-tracelens-analysis-tiered", "x-tracelens-analysis-customer", "x-tracelens-sha256",
           "retry-after"}
REQUEST_HEADERS = ("Content-Type", "Authorization", "Accept", "Last-Event-ID", "Idempotency-Key")

COMMANDS = set()
for module in MODULES:
    COMMANDS |= {f"{module}_get_file_list", f"{module}_get_log", f"{module}_fuzzy_search"}
COMMANDS |= {
    "windows_get_event_detail", "middleware_get_errors", "edr_get_tables",
    "windows_stats", "windows_host_summary", "windows_get_artifact", "windows_get_process_tree",
    "linux_stats", "linux_host_summary", "linux_get_process_tree",
    "middleware_dashboard_stats", "middleware_time_range_analysis", "middleware_sessions",
    "database_stats", "edr_dns_records", "edr_net_connections", "edr_get_process_tree",
    "evidence_get_reference", "middleware_compile_template", "middleware_list_rules",
    "middleware_save_rule", "middleware_toggle_rule", "windows_get_ransom_notes",
    "linux_get_ransom_notes", "file_first_seen", "windows_diff_batches", "linux_diff_batches",
    "batch_health", "batch_set_remark", "risk_rescan", "batch_governance_restore",
    "windows_delete_batch", "linux_delete_batch", "middleware_delete_batch",
    "database_delete_batch", "edr_delete_batch", "batch_export_create", "batch_assign_customer",
    "global_search", "unified_timeline", "cross_evidence_open", "entity_profile", "trace_analyze",
    "customer_list", "customer_create", "customer_update", "customer_delete", "customer_batches",
    "customer_assignable", "batch_assign_customer_bulk", "get_notes", "get_notes_by_time",
    "get_note_count", "add_note", "update_note", "delete_note", "movement_graph",
    "view_list", "view_get", "view_save", "view_update", "view_delete",
    "analyze_ioc", "analyze_ioc_batch", "get_ioc_history", "get_ioc_history_detail",
    "delete_ioc_history", "clear_ioc_history", "ioc_progress", "export_incident_report",
    "list_export_files", "collab_audit_log", "admin_list_users", "admin_audit_log",
    "admin_create_user", "admin_disable_user", "admin_set_role", "admin_assign_customer",
    "admin_unassign_customer",
    "settings_models_list", "settings_model_save", "settings_model_delete", "settings_model_default",
    "settings_ti_get", "settings_ti_save", "settings_risk_get", "settings_risk_save",
    "settings_trace_list", "settings_trace_save", "settings_trace_toggle", "settings_trace_delete",
    "settings_trace_validate", "settings_rules_export", "settings_rules_import",
    "middleware_update_rule", "middleware_delete_rule", "middleware_validate_rule",
}
SCOPED = re.compile(ANALYSIS + rf"/(?:history|runs)/{UUID}$")


class Gateway(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "TraceLens-Unified-Gateway"
    root = Path(".")
    mode = Path("/proc/self/cmdline").parent / "nonexistent"
    upstream = {}

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.dispatch()

    def do_HEAD(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def do_PUT(self):
        self.dispatch()

    def do_DELETE(self):
        self.dispatch()

    def allowed(self, path):
        method = self.command
        if method in ("GET", "HEAD") and path == "/api/healthz":
            return True
        if method == "POST" and (path in ("/api/auth/login", "/api/auth/refresh", "/api/batches")
                                 or path == "/api/exports/restore"
                                 or path.startswith("/api/cmd/") and path.removeprefix("/api/cmd/") in COMMANDS):
            return True
        if method in ("GET", "HEAD") and (path == "/api/tasks"
                                          or re.fullmatch(r"/api/tasks/[^/]+(?:/events)?", path)
                                          or re.fullmatch(r"/api/(?:reports|exports)/[^/]+", path)):
            return True
        prefix = "/".join(path.split("/")[:4]) if path.startswith("/api/") and path.count("/") >= 3 else ""
        if prefix.endswith("/analysis"):
            if method in ("GET", "HEAD") and (path in (prefix + "/models", prefix + "/history", prefix + "/config",
                                                       prefix + "/customers", prefix + "/session", prefix + "/coverage")
                                              or SCOPED.fullmatch(path)):
                return True
            return ((method == "PUT" and path == prefix + "/config")
                    or (method == "POST" and path in (prefix + "/runs",))
                    or (method == "DELETE" and SCOPED.fullmatch(path)))
        return False

    def dispatch(self):
        try:
            url = urlsplit(self.path)
            path = unquote(url.path, errors="strict")
            if (url.scheme or url.netloc or not path.startswith("/") or path.startswith("//") or "\\" in path
                    or any(value in (".", "..") for value in path.split("/")) or any(ord(char) < 32 for char in path)):
                self.respond(400, b"")
                return
            if self.mode.read_text().strip() not in ("candidate", "compatibility"):
                self.respond(503, b"")
                return
            if path.startswith("/api/"):
                if path != url.path or not self.allowed(path):
                    self.respond(404, b"")
                else:
                    self.forward(path, url.query)
                return
            if self.command not in ("GET", "HEAD"):
                self.respond(404, b"")
                return
            if path == "/react" or path.startswith("/react/"):
                target = path.removeprefix("/react") or "/"
                self.respond(302, b"", {"Location": target + ("?" + url.query if url.query else "")})
                return
            file = (self.root / path.removeprefix("/")).resolve()
            if not file.is_relative_to(self.root.resolve()):
                self.respond(404, b"")
                return
            if file.is_dir():
                file = file / "index.html"
            if not file.is_file() and not Path(path).suffix:
                file = self.root / "index.html"
            if not file.is_file() or file.stat().st_size > MAX_REPLY:
                self.respond(404, b"")
            else:
                self.respond(200, file.read_bytes(),
                             {"Content-Type": mimetypes.guess_type(file.name)[0] or "application/octet-stream"})
        except (ValueError, OSError, http.client.HTTPException):
            try:
                self.respond(502, b"")
            except OSError:
                pass

    def respond(self, status, body, headers=None):
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        if self.command != "HEAD":
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def forward(self, path, query):
        profile = self.mode.read_text().strip()
        length = int(self.headers.get("Content-Length", "0") or 0)
        if self.headers.get("Transfer-Encoding") or length > MAX_BODY:
            self.respond(413, b"")
            return
        back = http.client.HTTPConnection("127.0.0.1", self.upstream[profile], timeout=600)
        try:
            headers = {key: self.headers[key] for key in REQUEST_HEADERS if key in self.headers}
            if length:
                headers["Content-Length"] = str(length)
            back.putrequest(self.command, path + ("?" + query if query else ""))
            for key, value in headers.items():
                back.putheader(key, value)
            back.endheaders()
            remaining = length
            while remaining > 0:
                block = self.rfile.read(min(CHUNK, remaining))
                if not block:
                    raise OSError("client upload truncated")
                back.send(block)
                remaining -= len(block)
            answer = back.getresponse()
            selected = {key: value for key, value in answer.getheaders() if key.lower() in HEADERS}
            streaming = answer.getheader("Content-Type", "").lower().startswith("text/event-stream")
            if answer.status == 200 and streaming:
                self.close_connection = True
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Accel-Buffering", "no")
                for key, value in selected.items():
                    self.send_header(key, value)
                self.end_headers()
                while raw := answer.read1(8192):
                    self.wfile.write(raw)
                    self.wfile.flush()
                return
            body = answer.read(MAX_REPLY + 1)
            if len(body) > MAX_REPLY:
                self.respond(502, b"")
                return
            self.respond(answer.status, body, selected)
        finally:
            back.close()


def main():
    args = sys.argv[1:]
    settings = dict(zip(args[::2], args[1::2]))
    Gateway.root = Path(settings.get("--root", ".")).resolve()
    Gateway.mode = Path(settings.get("--mode", str(Gateway.root.parent / "mode"))).resolve()
    Gateway.upstream = {"candidate": int(settings.get("--upstream-a", 27682)),
                        "compatibility": int(settings.get("--upstream-compat", 27683))}
    http.server.ThreadingHTTPServer(("127.0.0.1", int(settings.get("--port", 27680))), Gateway).serve_forever()


if __name__ == "__main__":
    main()

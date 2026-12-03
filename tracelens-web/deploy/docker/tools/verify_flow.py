"""Authenticated verification flow for a running TraceLens Web deployment.

  sign in -> list batches -> upload a package and wait for its import task
  -> run one analysis stream and check that it arrives incrementally.

Standard library only. The account secret is read from the TL_VERIFY_SECRET environment
variable so that it never appears in a process argument. Exits non-zero on any failed check.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

# A system proxy must never stand between the check and the entrance.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
# Task states before the terminal done / failed.
ACTIVE_TASKS = {"receiving", "pending", "running", "queued", "ready"}
# The verification fixture paces its stream over more than one second; a proxy that buffers
# would deliver the whole body at once.
MIN_STREAM_SPAN_SECONDS = 1.0

failures = 0


def check(name, ok, detail=""):
    global failures
    print(("PASS  " if ok else "FAIL  ") + name + (("  " + detail) if detail else ""))
    if not ok:
        failures += 1


def call(args, method, path, token=None, body=None, raw=None, content_type="application/json",
         headers=None, timeout=120):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    request = urllib.request.Request(args.base + path, method=method, data=data)
    request.add_header("Content-Type", content_type)
    if token:
        request.add_header("Authorization", "Bearer " + token)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with OPENER.open(request, timeout=timeout) as response:
            return response.status, response.read(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read(), error.headers


def sign_in(args):
    status, data, _ = call(args, "POST", "/api/auth/login",
                           body={"username": args.user, "password": os.environ["TL_VERIFY_SECRET"]})
    check("sign in as " + args.user, status == 200, "HTTP %s" % status)
    return json.loads(data).get("accessToken") if status == 200 else None


def upload(args, token):
    boundary = "----TraceLensVerify" + uuid.uuid4().hex
    head = ("--%s\r\nContent-Disposition: form-data; name=\"module\"\r\n\r\n%s\r\n"
            "--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n"
            % (boundary, args.module, boundary, os.path.basename(args.upload))).encode()
    with open(args.upload, "rb") as source:
        size = os.fstat(source.fileno()).st_size
        payload = source.read()
    body = head + payload + ("\r\n--%s--\r\n" % boundary).encode()
    key = uuid.uuid4().hex + uuid.uuid4().hex
    started = time.monotonic()
    status, data, _ = call(args, "POST", "/api/batches", token, raw=body,
                           content_type="multipart/form-data; boundary=" + boundary,
                           headers={"Idempotency-Key": key}, timeout=args.upload_timeout)
    elapsed = time.monotonic() - started
    check("upload %s (%d bytes) as %s" % (os.path.basename(args.upload), size, args.module),
          status == 202, "HTTP %s in %.1fs" % (status, elapsed))
    if status != 202:
        return None, None
    return json.loads(data).get("taskId"), size


def wait_for_task(args, token, task_id):
    deadline = time.monotonic() + args.task_timeout
    task = {}
    while time.monotonic() < deadline:
        status, data, _ = call(args, "GET", "/api/tasks/" + str(task_id), token)
        if status != 200:
            check("read import task", False, "HTTP %s" % status)
            return None
        task = json.loads(data)
        if task.get("status") not in ACTIVE_TASKS:
            break
        time.sleep(1.5)
    check("import task reaches a terminal state", bool(task) and task.get("status") not in ACTIVE_TASKS,
          "status=%s" % task.get("status"))
    check("import task done", task.get("status") == "done",
          "%s %s" % (task.get("status"), (task.get("error") or task.get("message") or "")[:200]))
    result = task.get("result") if isinstance(task.get("result"), dict) else {}
    print("      result: " + json.dumps(result, ensure_ascii=False)[:400])
    for key in ("batchId", "batch_id", "id"):
        if result.get(key):
            return result[key]
    return None


def ensure_model(args, token):
    """Create or refresh the verification model entry; needs an administrator account.

    The verification fixture accepts any key, so a random placeholder stands in for one.
    """
    status, data, _ = call(args, "POST", "/api/cmd/settings_models_list", token, body={})
    if status != 200:
        print("      models not readable (HTTP %s); skipping model setup" % status)
        return False
    existing = [item for item in json.loads(data).get("platforms", []) if item.get("id") == args.platform_id]
    placeholder = os.environ.get("TL_VERIFY_MODEL_KEY") or uuid.uuid4().hex
    body = {"id": args.platform_id, "name": "部署验证夹具", "model": "mock",
            "expectedRevision": existing[0]["revision"] if existing else 0,
            "baseUrl": args.model_url, "apiKey": placeholder if args.model_url else "",
            "enabled": True, "isDefault": True}
    status, data, _ = call(args, "POST", "/api/cmd/settings_model_save", token, body=body)
    if status not in (200, 409):
        print("      model setup failed (HTTP %s): %s" % (status, data[:200]))
    return status == 200


def analysis_stream(args, token, batch_id):
    run_id = str(uuid.uuid4())
    request = urllib.request.Request(
        "%s/api/%s/analysis/runs" % (args.base, args.module), method="POST",
        data=json.dumps({"runId": run_id, "batchId": batch_id, "platformId": args.platform_id,
                         "mode": "single"}).encode())
    request.add_header("Content-Type", "application/json")
    request.add_header("Authorization", "Bearer " + token)
    started = time.monotonic()
    first = last = None
    events = []
    names = {}
    content_type = ""
    try:
        with OPENER.open(request, timeout=600) as response:
            content_type = response.headers.get("Content-Type", "")
            for line in response:
                if not line.strip():
                    continue
                now = time.monotonic() - started
                first = now if first is None else first
                last = now
                text = line.decode("utf-8", "replace").strip()
                if text.startswith("event:"):
                    names[text[6:].strip()] = names.get(text[6:].strip(), 0) + 1
                if len(events) < 8:
                    events.append("%.2fs %s" % (now, text[:110]))
    except urllib.error.HTTPError as error:
        check("analysis stream opens", False, "HTTP %s %s" % (error.code, error.read()[:200]))
        return
    check("analysis stream is event-stream", content_type.startswith("text/event-stream"), content_type)
    span = (last - first) if first is not None else 0.0
    check("analysis stream arrives incrementally", span >= MIN_STREAM_SPAN_SECONDS,
          "first %.2fs, last %.2fs, span %.2fs, events %s" % (first or 0, last or 0, span, names))
    # The application closes a failed model call with an `error` event instead of hanging;
    # incremental delivery of such a stream is not a pass.
    check("analysis stream completes without a model error", names.get("error", 0) == 0,
          "error events: %s" % names.get("error", 0))
    for line in events:
        print("      " + line)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--module", default="windows")
    parser.add_argument("--upload")
    parser.add_argument("--analysis", action="store_true")
    parser.add_argument("--platform-id", default="verify-mock")
    parser.add_argument("--model-url", default="")
    parser.add_argument("--task-timeout", type=int, default=1800)
    parser.add_argument("--upload-timeout", type=int, default=7200)
    args = parser.parse_args()
    if "TL_VERIFY_SECRET" not in os.environ:
        sys.exit("TL_VERIFY_SECRET is not set")
    args.base = args.base.rstrip("/")

    token = sign_in(args)
    if not token:
        return failures
    status, data, _ = call(args, "POST", "/api/cmd/%s_get_file_list" % args.module, token, body={})
    check("list %s batches" % args.module, status == 200, "HTTP %s, %d bytes" % (status, len(data)))

    batch_id = None
    if args.upload:
        task_id, _ = upload(args, token)
        if task_id:
            batch_id = wait_for_task(args, token, task_id)
    if args.analysis:
        if not batch_id:
            check("analysis stream", False, "no batch id from the upload")
        elif ensure_model(args, token):
            analysis_stream(args, token, batch_id)
    return failures


if __name__ == "__main__":
    sys.exit(1 if main() else 0)

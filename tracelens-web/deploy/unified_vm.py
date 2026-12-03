"""Unified-instance VM orchestration (isolated trial root, ports +900).

One Spring process serves every migrated surface at once: identity, five-module uploads,
workbench, write governance, exports, supplements, cross-module, collaboration, all Analysis
analyses (single/fusion/tiered per module view) and the customer multi-host session. The unified
flag set below is the single source of truth for TL_UNIFIED deployments; legacy pilot
environments stay untouched and are expected to remain frozen and healthy throughout.

Trial layout mirrors the Analysis pilots (ROOT under $HOME, podman --network host, own PG/MinIO
for the acceptance trial; the classic tl20 stack and every earlier pilot stay exact). Field
iteration happens live in Round 1 — this script is the Round 0 candidate.

Usage (phases): stage | baseline | start | measure | rollback | reenter | reentry | verify-final
"""

from pathlib import Path
import json
import os
import secrets
import sys
import time

# Frozen acceptance-helper contract: the archived harness keeps its original key and directory.
os.environ.setdefault("TL_STAGE5_VM_MODULE", "windows")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "stage5"))
import windows_vm as runtime  # noqa: E402  (infra helpers only; its own trial env stays inert)
from windows_vm import (  # noqa: E402
    HOME, docker, env_read, env_write, digest, http, memory_state, read, replace, require, sha,
)

DAY = time.strftime("%Y%m%d")
TRIAL = "unified"
ROOT = HOME / f"tl-{TRIAL}-{DAY}"
NAME = f"tl20-{TRIAL}"
USER = "tlunified"
PORTS = {"ingress": 27680, "A": 27682, "compatibility": 27683, "B": 27684,
         "provider": 27685, "pg": 27632, "s3": 27600, "console": 27601}
MODULES = "windows,linux,middleware,database,edr"
JVM_MEMORY = "320m"

# Every migrated stage in one process. Authorization stays per request (identity scope,
# governance visibility, pinned customer members); the dedicated-pilot invariants are lifted
# only because TL_UNIFIED is set (validated by Mode/CustomerMode/PilotController).
UNIFIED_FLAGS = {
    "TL_PILOT_ENABLED": "true",
    "TL_UPLOAD_ENABLED": "true",
    "TL_IMPORT_WORKER_ENABLED": "true",
    "TL_IMPORT_MODULE": "windows",
    "TL_UNIFIED": "true",
    "TL_UNIFIED_MODULES": MODULES,
    "TL_WORKBENCH_ENABLED": "true",
    "TL_GOVERNANCE": "write",
    "TL_GOVERNANCE_DELETE_ENABLED": "true",
    "TL_EXPORTS": "write",
    "TL_SUPPLEMENTS_ENABLED": "true",
    "TL_CROSS_PHASE": "evidence",
    "TL_CROSS_PROFILE": "candidate",
    "TL_COLLAB_PHASE": "reports",
    "TL_COLLAB_PROFILE": "candidate",
    "TL_ANALYSIS_ENABLED": "true",
    "TL_WINDOWS_FUSION": "true",
    "TL_WINDOWS_TIERED": "true",
    "TL_CUSTOMER_ANALYSIS_ENABLED": "true",
}


def ensure_dirs():
    for name in ("conf", "release", "work/db", "work-cache", "exports", "pilot", "evidence"):
        (ROOT / name).mkdir(parents=True, exist_ok=True)
    note = ROOT / "pilot/db/note.db"
    if not note.is_file():
        # The collaboration store reuses the classic note database; the acceptance trial starts
        # from a prepared copy so the classic instance keeps its authoritative file.
        replace(note, b"")


def pg_ready():
    require(docker("exec", f"{NAME}-pg", "pg_isready", "-U", USER).returncode == 0, "unified PG not ready")


def env_for(role):
    profile = "compatibility" if role == "compatibility" else "candidate"
    signing = ROOT / "conf/signing.key"
    if not signing.is_file():
        replace(signing, secrets.token_hex(32))
    settings_key = ROOT / "conf/settings.key"
    if not settings_key.is_file():
        replace(settings_key, secrets.token_hex(32))
    pg_cfg = env_read(ROOT / "conf/pg.env")
    object_cfg = env_read(ROOT / "conf/object.env")
    provider_key = ROOT / "conf/provider-key"
    if not provider_key.is_file():
        replace(provider_key, secrets.token_hex(24))
    config = dict(UNIFIED_FLAGS)
    config.update(
        SERVER_ADDRESS="127.0.0.1", SERVER_PORT=str(PORTS[role]),
        SPRING_DATASOURCE_URL=f"jdbc:postgresql://127.0.0.1:{PORTS['pg']}/{USER}",
        SPRING_DATASOURCE_USERNAME=USER, SPRING_DATASOURCE_PASSWORD=pg_cfg["POSTGRES_PASSWORD"],
        TL_IMPORT_TOKEN=signing.read_text().strip(), TL_PILOT_JWT_SECRET=signing.read_text().strip(),
        TL_SETTINGS_KEY=settings_key.read_text().strip(),
        TL_PILOT_DATA=str(ROOT / "pilot"), TL_ROOT_DIR=str(ROOT / "work"),
        TL_IMPORT_REPLICA=role, TL_IMPORT_WORKERS="2",
        TL_S3_ENDPOINT=f"http://127.0.0.1:{PORTS['s3']}",
        TL_S3_ACCESS_KEY=object_cfg["MINIO_ROOT_USER"],
        TL_S3_SECRET_KEY=object_cfg["MINIO_ROOT_PASSWORD"],
        TL_S3_BATCH_BUCKET="tl-batch", TL_S3_RAW_BUCKET="tl-raw",
        TL_IMPORT_TEMP=str(ROOT / "work-cache"),
        TL_PARSER_BIN="/release/tracelens-parser",
        TL_EXPORT_DATA=str(ROOT / "exports"), TL_WORKBENCH_CACHE=str(ROOT / "work-cache/workbench"),
        TL_ANALYSIS_PROFILE=profile, TL_ANALYSIS_REPLICA=role,
        TL_ANALYSIS_MODEL_URL=f"http://127.0.0.1:{PORTS['provider']}/v1/chat/completions",
        TL_ANALYSIS_MODEL_SECRET=provider_key.read_text().strip(),
        TL_CUSTOMER_ANALYSIS_PROFILE=profile, TL_CUSTOMER_ANALYSIS_REPLICA=role,
        TL_CUSTOMER_ANALYSIS_MODEL_URL=f"http://127.0.0.1:{PORTS['provider']}/v1/chat/completions",
        TL_CUSTOMER_ANALYSIS_MODEL_SECRET=provider_key.read_text().strip(),
        JAVA_TOOL_OPTIONS="-XX:ActiveProcessorCount=3 -Xms24m -Xmx256m -XX:MaxDirectMemorySize=32m "
                          "-XX:ReservedCodeCacheSize=48m -Xss512k",
    )
    path = ROOT / "conf" / (role + ".env")
    env_write(path, config)
    return path


def state(role):
    result = docker("inspect", "-f", "{{.State.Status}}", f"{NAME}-{role}", check=False)
    return result.stdout.strip() if result.returncode == 0 else "missing"


def unified_health(role):
    code, headers, body = http(PORTS[role], "/api/healthz")
    require(code == 200, f"unified process {role} not healthy")
    data = json.loads(body)
    require(data.get("unified") is True, "healthz does not report the unified deployment")
    require(set(data.get("analysisModules", [])) == set(MODULES.split(",")), "healthz module set differs")
    require(data.get("customerAnalysis") is True and data.get("crossStage") == "evidence"
            and data.get("collabStage") == "reports" and data.get("governance") == "write",
            "healthz is missing a migrated surface")
    return {"status": code, "replica": role, "profile": data.get("analysisProfile")}


def start_jvm(role):
    if state(role) != "missing":
        require(state(role) == "exited", f"unified process {role} is already active")
        docker("rm", f"{NAME}-{role}")
    env = env_for(role)
    image = read(ROOT / "images.json")["jre"]
    docker("run", "-d", "--pull", "never", "--memory", JVM_MEMORY, "--name", f"{NAME}-{role}",
           "--network", "host", "--env-file", str(env), "--workdir", "/work",
           "--mount", f"type=bind,source={ROOT / 'release'},target=/release,readonly",
           "--mount", f"type=bind,source={ROOT / 'work'},target=/work",
           "--mount", f"type=bind,source={ROOT / 'pilot'},target=/pilot",
           "--mount", f"type=bind,source={ROOT / 'work-cache'},target=/work-cache",
           "--entrypoint", "java", image, "-jar", "/release/tracelens-import.jar")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if http(PORTS[role], "/api/healthz")[0] == 200:
            return unified_health(role)
        time.sleep(1)
    raise SystemExit(f"unified process {role} failed to become healthy")


def stop_jvm(role, abrupt=False):
    if state(role) == "running":
        docker("kill", "--signal", "KILL", f"{NAME}-{role}") if abrupt else docker(
            "stop", "--time", "8", f"{NAME}-{role}")
    require(state(role) != "running", f"unified process {role} still serves")


def start_helper(filename, label, port, route, status):
    script = Path(__file__).resolve().parent / filename
    log = (ROOT / f"{label}.log").open("ab")
    docker("rm", "-f", f"{NAME}-{label}", check=False)
    docker("run", "-d", "--name", f"{NAME}-{label}", "--network", "host",
           "--mount", f"type=bind,source={script},target=/srv/{filename},readonly",
           "--entrypoint", "python3", read(ROOT / "images.json")["tools"],
           "/srv/" + filename, "--port", str(port), "--root", str(ROOT / "release/react"),
           stdout=log, stderr=log)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if http(port, route)[0] == status:
            return
        time.sleep(0.5)
    raise SystemExit(f"{label} helper failed to report {status} on {route}")


def stage(jar, react, parser, images):
    ensure_dirs()
    release = ROOT / "release"
    (release / "tracelens-import.jar").write_bytes(Path(jar).read_bytes())
    (release / "tracelens-parser").write_bytes(Path(parser).read_bytes())
    import shutil
    shutil.rmtree(release / "react", ignore_errors=True)
    shutil.copytree(react, release / "react")
    replace(ROOT / "images.json", json.dumps(images, indent=2))
    files = sorted(p for p in (release / "react").rglob("*") if p.is_file())
    static = {"bytes": sum(p.stat().st_size for p in files), "files": len(files),
              "entrypoints": {str(p.relative_to(release / "react")): sha(p)
                              for p in files if p.name == "index.html"}}
    replace(ROOT / "staged.json", json.dumps(static, indent=2))
    if not (ROOT / "conf/pg.env").is_file():
        env_write(ROOT / "conf/pg.env", {"POSTGRES_USER": USER, "POSTGRES_DB": USER,
                  "POSTGRES_PASSWORD": secrets.token_hex(24), "PGPORT": str(PORTS["pg"])})
    if not (ROOT / "conf/object.env").is_file():
        env_write(ROOT / "conf/object.env", {"MINIO_ROOT_USER": "unified", "MINIO_ROOT_PASSWORD": secrets.token_hex(24)})
    return static


def resources(seconds=60):
    samples = []
    began = time.monotonic()
    while time.monotonic() - began < seconds:
        samples.append(memory_state())
        time.sleep(0.25)
    available = min(item["availableMiB"] for item in samples)
    result = {"seconds": round(time.monotonic() - began, 3), "samples": len(samples),
              "availableMin": available, "resourcesPassed": available >= 2048}
    replace(ROOT / "evidence" / "resource-window.json", json.dumps(result, indent=2))
    require(result["resourcesPassed"], "unified resource window below the acceptance floor")
    return result


def main():
    require(len(sys.argv) >= 2, "phase required: stage | start | stop | resources | health")
    phase = sys.argv[1]
    if phase == "stage":
        stage(*sys.argv[2:5])
    elif phase == "start":
        print(json.dumps(start_jvm(sys.argv[2])))
    elif phase == "stop":
        stop_jvm(sys.argv[2], abrupt=len(sys.argv) > 3)
    elif phase == "health":
        print(json.dumps(unified_health(sys.argv[2])))
    elif phase == "gateway":
        start_helper("unified_gateway.py", "gateway", PORTS["ingress"], "/api/healthz", 503)
    elif phase == "provider":
        start_helper("../stage5/customer_provider.py", "provider", PORTS["provider"], "/healthz", 200)
    elif phase == "resources":
        print(json.dumps(resources(int(sys.argv[2]) if len(sys.argv) > 2 else 60)))
    else:
        raise SystemExit(f"unknown phase {phase}")


if __name__ == "__main__":
    main()

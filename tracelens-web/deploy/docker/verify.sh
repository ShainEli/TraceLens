#!/usr/bin/env bash
# Verify a running deployment from outside, through the Web entrance only.
#
#   verify.sh [--base URL] [--user USER] [--upload FILE --module M] [--analysis]
#
#   --base      entrance URL (default: http://127.0.0.1:<TL_WEB_PORT from .env>)
#   --user      also sign in and run the authenticated checks; the secret is read from
#               TL_VERIFY_SECRET or asked for
#   --upload    upload this package as module M and wait for its import task
#   --analysis  with --upload and the verification overlay (docker-compose.test.yml): run one
#               analysis stream and check that it reaches the client incrementally
#
# Exit status is non-zero when any check fails.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

BASE="" USER_NAME="" UPLOAD="" MODULE=windows ANALYSIS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --base) BASE="$2"; shift 2 ;;
    --user) USER_NAME="$2"; shift 2 ;;
    --upload) UPLOAD="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"; shift 2 ;;
    --module) MODULE="$2"; shift 2 ;;
    --analysis) ANALYSIS=1; shift ;;
    -h | --help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"
PORT="$(env_get TL_WEB_PORT)"
BASE="${BASE:-http://127.0.0.1:${PORT:-8080}}"
CURL=(curl -s --noproxy '*')

PASS=0; FAIL=0
check() {
  local name="$1" expected="$2" actual="$3"
  if [ "$actual" = "$expected" ]; then
    echo "PASS  $name"; PASS=$((PASS + 1))
  else
    echo "FAIL  $name  (expected: $expected, got: $actual)"; FAIL=$((FAIL + 1))
  fi
}
json() { python3 -c 'import json,sys
value = json.load(sys.stdin)
for key in sys.argv[1].split("."):
    value = value[int(key)] if isinstance(value, list) else value.get(key)
print(json.dumps(value) if isinstance(value, (dict, list)) else value)' "$1"; }
count() { python3 -c 'import json,sys; print(len(json.load(sys.stdin).get(sys.argv[1], [])))' "$1"; }

echo "-- anonymous checks against $BASE"
health="$("${CURL[@]}" -fsS "$BASE/api/healthz" 2>/dev/null || true)"
check "healthz answers" "ok" "$([ -n "$health" ] && echo ok || echo missing)"
check "healthz reports the unified instance" "True" "$(printf '%s' "$health" | json unified 2>/dev/null)"
check "healthz lists five analysis modules" "5" "$(printf '%s' "$health" | count analysisModules 2>/dev/null)"
check "entrance page is served" "200" "$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$BASE/")"
check "legacy /react/ deep link redirects" "302 $BASE/windows/?a=1" \
  "$("${CURL[@]}" -o /dev/null -w '%{http_code} %{redirect_url}' "$BASE/react/windows/?a=1")"
check "internal import endpoints are not exposed" "404" \
  "$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$BASE/internal/windows/batches")"
check "commands require a session" "401" \
  "$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/api/cmd/get_notes")"

if [ -n "$USER_NAME" ]; then
  [ -z "$UPLOAD" ] || [ -f "$UPLOAD" ] || die "upload file not found: $UPLOAD"
  if [ -z "${TL_VERIFY_SECRET:-}" ]; then
    read -rs -p "Secret for $USER_NAME: " TL_VERIFY_SECRET >&2; echo >&2
    export TL_VERIFY_SECRET
  fi
  echo "-- authenticated checks as $USER_NAME"
  FLOW=(python3 "$DIR/tools/verify_flow.py" --base "$BASE" --user "$USER_NAME" --module "$MODULE")
  [ -n "$UPLOAD" ] && FLOW+=(--upload "$UPLOAD")
  [ "$ANALYSIS" = 1 ] && FLOW+=(--analysis)
  "${FLOW[@]}" || FAIL=$((FAIL + 1))
fi

echo
if [ "$FAIL" = 0 ]; then
  echo "all checks passed"
else
  echo "$FAIL check(s) failed"
  exit 1
fi

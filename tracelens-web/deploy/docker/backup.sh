#!/usr/bin/env bash
# Back up the whole instance: PostgreSQL, application data and the deployment configuration.
#
#   backup.sh [--full] [--stop-app] [--out DIR]
#
#   --full      also archive work/ and work-cache/ when present (evidence and caches; can be large)
#   --stop-app  stop web and app during the backup for a guaranteed-consistent copy, then
#               restart them (recommended before an upgrade)
#   --out       output directory (default: backups/)
#
# A backup directory holds postgres.dump, app-data.tgz, env.bak (all credentials!), MANIFEST
# and SHA256SUMS. A failed backup leaves no directory behind. Restore with restore.sh.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

FULL=0 STOP_APP=0 OUT="$DIR/backups"
while [ $# -gt 0 ]; do
  case "$1" in
    --full) FULL=1; shift ;;
    --stop-app) STOP_APP=1; shift ;;
    --out) OUT="$(cd "$2" 2>/dev/null && pwd || (mkdir -p "$2" && cd "$2" && pwd))"; shift 2 ;;
    -h | --help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

ensure_env
require_env POSTGRES_USER POSTGRES_DB
PG_USER="$(env_get POSTGRES_USER)"; PG_DB="$(env_get POSTGRES_DB)"
[ "$(compose ps --status running -q postgres | wc -l | tr -d ' ')" = 1 ] || die "postgres is not running; ./deploy.sh up first"

DEST="$OUT/$(date +%Y%m%d-%H%M%S)"
(umask 077; mkdir -p "$DEST")
STOPPED=0
finish() {
  local status=$?
  if [ "$status" != 0 ]; then
    rm -rf "$DEST"
    echo "error: backup failed; the incomplete backup directory was removed" >&2
  fi
  if [ "$STOPPED" = 1 ]; then
    info "restarting app and web"
    compose start app web >/dev/null
  fi
}
trap finish EXIT

if [ "$STOP_APP" = 1 ]; then
  info "stopping web and app for a consistent copy"
  compose stop web app
  STOPPED=1
fi

info "dumping PostgreSQL ($PG_DB)"
compose exec -T postgres pg_dump -U "$PG_USER" -d "$PG_DB" -Fc > "$DEST/postgres.dump"

# Only directories that exist are archived: the application creates work/ lazily.
WANTED="pilot exports"
if [ "$FULL" = 1 ]; then WANTED="$WANTED work work-cache"; fi
ITEMS="$(compose run --rm --no-deps -T --entrypoint sh app \
  -c "cd /data && for item in $WANTED; do [ -e \"\$item\" ] && printf '%s ' \"\$item\"; done")"
if [ -n "$ITEMS" ]; then
  info "archiving application data: $ITEMS"
  compose run --rm --no-deps -T --entrypoint tar app -C /data -czf - $ITEMS > "$DEST/app-data.tgz"
else
  info "no application data directories present yet; writing an empty archive"
  gzip -c < /dev/null > "$DEST/app-data.tgz"
fi

(umask 077; cp "$DIR/.env" "$DEST/env.bak")
{
  echo "tag=$(env_get TL_IMAGE_TAG)"
  echo "time=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "items=${ITEMS:-none}"
  echo "consistent=$STOP_APP"
} > "$DEST/MANIFEST"
( cd "$DEST" && sha256_file postgres.dump app-data.tgz env.bak > SHA256SUMS )

echo
info "backup written to $DEST ($(du -sh "$DEST" | cut -f1))"
echo "It contains every credential (env.bak); store it like a password."

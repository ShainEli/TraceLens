#!/usr/bin/env bash
# Restore a backup made by backup.sh. Destructive: replaces the database and the archived
# application data with the backup's content.
#
#   restore.sh BACKUP_DIR [--yes]
#
# The stack must be deployed (./deploy.sh up) because restore runs inside its containers.
# web and app are stopped during the restore and started again afterwards.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

BACKUP="${1:-}"; ASSUME_YES=0
shift $(( $# > 0 ? 1 : 0 ))
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) ASSUME_YES=1; shift ;;
    -h | --help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[ -n "$BACKUP" ] && [ -d "$BACKUP" ] || die "usage: restore.sh BACKUP_DIR [--yes]"
BACKUP="$(cd "$BACKUP" && pwd)"
for file in postgres.dump app-data.tgz SHA256SUMS; do
  [ -f "$BACKUP/$file" ] || die "$file is missing in the backup"
done
if command -v sha256sum >/dev/null 2>&1; then
  ( cd "$BACKUP" && sha256sum --ignore-missing -c SHA256SUMS ) || die "backup integrity check failed"
else
  ( cd "$BACKUP" && shasum -a 256 -c SHA256SUMS ) || die "backup integrity check failed"
fi

if [ "$ASSUME_YES" != 1 ]; then
  echo "This replaces the database and application data of this instance with:"
  echo "  $BACKUP"
  read -r -p "Type RESTORE to continue: " answer
  [ "$answer" = "RESTORE" ] || die "aborted"
fi

ensure_env
require_env POSTGRES_USER POSTGRES_DB
PG_USER="$(env_get POSTGRES_USER)"; PG_DB="$(env_get POSTGRES_DB)"
TAG="$(env_get TL_IMAGE_TAG)"; TAG="${TAG:-latest}"
engine image inspect "tracelens-web-app:$TAG" >/dev/null 2>&1 \
  || die "image tracelens-web-app:$TAG is not present; ./deploy.sh up first"

# Stored model and TI keys only decrypt with the settings key they were sealed with, and
# sessions are signed with the import token. Both are reported before anything is touched.
if [ -f "$BACKUP/env.bak" ]; then
  for key in TL_SETTINGS_KEY TL_IMPORT_TOKEN; do
    old="$(grep -E "^${key}=" "$BACKUP/env.bak" | head -n 1 | cut -d= -f2-)"
    now="$(env_get "$key")"
    if [ -n "$old" ] && [ "$old" != "$now" ]; then
      echo "warning: $key in .env differs from the backup." >&2
      [ "$key" = TL_SETTINGS_KEY ] && echo "  Model and TI keys from the backup will not decrypt." >&2
      echo "  To adopt the backup's secrets: copy them from $BACKUP/env.bak into .env, then ./deploy.sh up." >&2
    fi
  done
fi

info "stopping web and app"
compose stop web app >/dev/null

# The event tables use inheritance (per-batch children of ev_<module>), which pg_restore's
# --clean phase cannot dismantle. The database is therefore dropped and recreated as a whole,
# then the dump is loaded into the empty database with every error fatal. The name and owner
# travel as psql variables (read from standard input, where interpolation applies).
info "recreating the database from the backup"
printf '%s\n' 'DROP DATABASE IF EXISTS :"dbname" WITH (FORCE);' \
  'CREATE DATABASE :"dbname" OWNER :"dbowner";' \
  | compose exec -T postgres psql -v ON_ERROR_STOP=1 -v dbname="$PG_DB" -v dbowner="$PG_USER" \
      -U "$PG_USER" -d postgres \
  || die "could not recreate the database; web and app stay stopped"
if ! compose exec -T postgres pg_restore -U "$PG_USER" -d "$PG_DB" --no-owner --exit-on-error \
    < "$BACKUP/postgres.dump"; then
  echo "error: pg_restore failed; the database is incomplete. web and app stay stopped." >&2
  echo "Inspect the messages above, fix the cause and retry with ./restore.sh." >&2
  exit 1
fi

info "restoring application data"
# The archive is streamed over standard input: no bind mount of a host file, which container
# engines on virtualized hosts (podman machine, remote daemons) may not resolve.
dirs="$(tar -tzf "$BACKUP/app-data.tgz" | cut -d/ -f1 | sort -u)"
remove=""
for item in $dirs; do
  case "$item" in
    [A-Za-z0-9_-]*) ;;
    *) die "unexpected entry in app-data.tgz: $item" ;;
  esac
  remove="$remove /data/$item"
done
compose run --rm --no-deps -T --entrypoint sh app \
  -c "rm -rf$remove && mkdir -p /data && tar -C /data -xzf -" < "$BACKUP/app-data.tgz"

info "starting the stack"
compose up -d --wait --wait-timeout 300
info "restore complete: ./verify.sh --user <username>"

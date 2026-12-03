#!/usr/bin/env bash
# Manage accounts from the host: first administrator, password recovery, listing.
#
#   admin.sh create USER [ROLE]   create an account (default role admin); asks for the secret
#   admin.sh passwd USER          reset the secret of an account
#   admin.sh list                 list accounts
#
# Roles: admin | responder | viewer. The secret is read from the terminal twice and passed to
# the container over stdin; it never appears in a process argument or a log.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

TOOL_CP="/opt/tracelens/tools/classes:/opt/tracelens/tools/lib/*"
ACTION="${1:-}"

prompt_secret() {
  local first second
  read -rs -p "Secret (12-1024 printable characters): " first >&2; echo >&2
  read -rs -p "Repeat secret: " second >&2; echo >&2
  [ "$first" = "$second" ] || die "the two entries differ"
  [ -n "$first" ] || die "empty entry"
  printf '%s\n' "$first"
}

case "$ACTION" in
  create)
    USER_NAME="${2:-}"; ROLE="${3:-admin}"
    [ -n "$USER_NAME" ] || die "usage: admin.sh create USER [ROLE]"
    case "$ROLE" in admin | responder | viewer) ;; *) die "unknown role: $ROLE" ;; esac
    entered_secret="$(prompt_secret)"
    printf '%s\n' "$entered_secret" | compose exec -T app java -cp "$TOOL_CP" AdminTool \
      admin-create --user "$USER_NAME" --role "$ROLE"
    ;;
  passwd)
    USER_NAME="${2:-}"
    [ -n "$USER_NAME" ] || die "usage: admin.sh passwd USER"
    entered_secret="$(prompt_secret)"
    printf '%s\n' "$entered_secret" | compose exec -T app java -cp "$TOOL_CP" AdminTool \
      admin-passwd --user "$USER_NAME"
    ;;
  list)
    compose exec -T postgres psql -U "$(env_get POSTGRES_USER)" -d "$(env_get POSTGRES_DB)" -Atc \
      "SELECT username || '  ' || role || CASE WHEN disabled THEN '  (disabled)' ELSE '' END FROM users ORDER BY username"
    ;;
  -h | --help | "")
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
    ;;
  *)
    die "unknown action: $ACTION (see --help)"
    ;;
esac

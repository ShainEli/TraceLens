#!/usr/bin/env bash
# Start, stop and inspect the TraceLens Web stack.
#
#   deploy.sh up             start (or restart) every service and wait until healthy [default]
#   deploy.sh down           stop every service (data volumes are kept)
#   deploy.sh status         container status
#   deploy.sh logs [SERVICE] follow logs (default: app)
#   deploy.sh check          validate the configuration without starting anything
#
# On the first start .env is created from .env.example with random secrets. When images.tar
# sits next to this script (offline bundle) it is loaded first. Never removes volumes.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

ACTION="${1:-up}"

case "$ACTION" in
  up)
    ensure_env
    require_env POSTGRES_USER POSTGRES_DB POSTGRES_PASSWORD MINIO_ROOT_USER MINIO_ROOT_PASSWORD \
      TL_IMPORT_TOKEN TL_SETTINGS_KEY
    TAG="$(env_get TL_IMAGE_TAG)"
    TAG="${TAG:-latest}"
    if [ -f "$DIR/images.tar" ]; then
      info "loading images from images.tar"
      engine load -i "$DIR/images.tar"
    fi
    for image in "tracelens-web-app:$TAG" "tracelens-web-web:$TAG"; do
      engine image inspect "$image" >/dev/null 2>&1 \
        || die "image $image is not present; run build.sh or deploy from an offline bundle"
    done
    info "starting services (tag $TAG)"
    compose up -d --wait --wait-timeout 300
    compose ps
    echo
    echo "Web entrance : http://<this-host>:$(env_get TL_WEB_PORT)/"
    echo "First account: ./admin.sh create <username>        (default role admin)"
    echo "Verify       : ./verify.sh --user <username> --upload <package> --module windows"
    ;;
  down)
    info "stopping services (volumes are kept)"
    compose down
    ;;
  status)
    compose ps
    ;;
  logs)
    compose logs -f --tail 200 "${2:-app}"
    ;;
  check)
    [ -f "$DIR/.env" ] || die ".env does not exist yet; ./deploy.sh up creates it"
    compose --env-file "$DIR/.env" config -q && echo "configuration is valid"
    ;;
  -h | --help)
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
    ;;
  *)
    die "unknown action: $ACTION (see --help)"
    ;;
esac

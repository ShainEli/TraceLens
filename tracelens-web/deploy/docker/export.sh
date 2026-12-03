#!/usr/bin/env bash
# Package an offline deployment bundle for an isolated machine.
#
#   export.sh [--tag TAG] [--out DIR]
#
#   --tag  tag of the built images (default: TL_IMAGE_TAG from .env, else "latest")
#   --out  output directory (default: dist/)
#
# Result: <out>/tracelens-web-<tag>-<arch>.tar.gz containing
#   docker/            compose files, scripts, templates (everything deploy.sh needs)
#   docker/images.tar  application images plus every base image the stack runs
#   docker/SHA256SUMS  integrity of images.tar
# The bundle runs only on the platform it was built for (see BUNDLE inside).

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

TAG="" OUT="$DIR/dist"
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --out) OUT="$(cd "$2" 2>/dev/null && pwd || (mkdir -p "$2" && cd "$2" && pwd))"; shift 2 ;;
    -h | --help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

ensure_env
[ -n "$TAG" ] || TAG="$(env_get TL_IMAGE_TAG)"
TAG="${TAG:-latest}"
APP_IMAGE="tracelens-web-app:$TAG"
WEB_IMAGE="tracelens-web-web:$TAG"
PLATFORM="$(image_platform "$APP_IMAGE")"
[ -n "$PLATFORM" ] || die "$APP_IMAGE is not built; run build.sh --tag $TAG first"
engine image inspect "$WEB_IMAGE" >/dev/null 2>&1 || die "$WEB_IMAGE is not built; run build.sh --tag $TAG first"
ARCH="${PLATFORM#linux/}"

STAGE_ROOT="$(mktemp -d "$DIR/.build/bundle.XXXXXX")"
STAGE="$STAGE_ROOT/docker"
mkdir -p "$STAGE/tools"
trap 'rm -rf "$STAGE_ROOT"' EXIT

for file in docker-compose.yml docker-compose.test.yml .env.example nginx.conf.template \
    web-entrypoint.sh lib.sh deploy.sh admin.sh backup.sh restore.sh verify.sh; do
  cp "$DIR/$file" "$STAGE/"
  chmod 755 "$STAGE/${file##*/}"
done
mkdir -p "$STAGE/tools"
cp "$DIR/tools/mock_llm.py" "$DIR/tools/verify_flow.py" "$DIR/tools/make_sample.py" "$STAGE/tools/"
{
  echo "tag=$TAG"
  echo "platform=$PLATFORM"
  echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$STAGE/BUNDLE"

# Every image the stack may start, including the verification overlay's fixture.
# (Filled without mapfile so that the default bash 3.2 on macOS works too.)
IMAGES=()
while IFS= read -r image; do
  [ -n "$image" ] && IMAGES+=("$image")
done < <(compose -f "$DIR/docker-compose.yml" -f "$DIR/docker-compose.test.yml" config --images)
[ "${#IMAGES[@]}" -gt 0 ] || die "could not list the images of the stack"
BUILT=("$APP_IMAGE" "$WEB_IMAGE")
info "saving ${#IMAGES[@]} images: ${BUILT[*]} and the base images"
engine save -o "$STAGE/images.tar" "${BUILT[@]}" "${IMAGES[@]}"
( cd "$STAGE" && sha256_file images.tar > SHA256SUMS )

mkdir -p "$OUT"
BUNDLE="$OUT/tracelens-web-$TAG-$ARCH.tar.gz"
tar -czf "$BUNDLE" -C "$STAGE_ROOT" docker
echo
info "bundle: $BUNDLE"
sha256_file "$BUNDLE"

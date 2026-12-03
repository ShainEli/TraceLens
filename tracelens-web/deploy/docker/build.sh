#!/usr/bin/env bash
# Build the TraceLens Web images on a connected build machine.
#
#   build.sh [--tag TAG] [--platform linux/amd64|linux/arm64] [--single DIR]
#            [--parser FILE] [--skip-parser] [--no-cache]
#            [--cargo-mirror URL] [--npm-registry URL] [--maven-mirror URL]
#
#   --tag          image tag (default: TL_IMAGE_TAG from .env, else "latest")
#   --platform     target platform (default: this machine's architecture)
#   --single       tracelens-single checkout holding the parser sources
#                  (default: the sibling directory of tracelens-web)
#   --parser       ready-built Linux tracelens-parser binary; skips the Rust build
#   --skip-parser  keep release/tracelens-parser from an earlier build
#   --no-cache     do not reuse the layer cache
#   --cargo-mirror sparse crates.io mirror index, e.g. https://rsproxy.cn/index/
#   --npm-registry npm registry, e.g. https://registry.npmmirror.com
#   --maven-mirror Maven Central mirror, e.g. https://maven.aliyun.com/repository/public
#
# The three mirrors default to the official registries and can also be given through the
# environment (TL_CARGO_MIRROR, TL_NPM_REGISTRY, TL_MAVEN_MIRROR). Use them where crates.io,
# npm or Maven Central are too slow: a first build downloads every dependency.
#
# Produces tracelens-web-app:<tag> and tracelens-web-web:<tag>. Only sources are sent to the
# build: the context is staged under .build/ without node_modules, target and build outputs.

. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

TAG="" PLATFORM="" SINGLE="$REPO_ROOT/tracelens-single" PARSER="" SKIP_PARSER=0 NO_CACHE=""
CARGO_MIRROR="${TL_CARGO_MIRROR:-}" NPM_REGISTRY="${TL_NPM_REGISTRY:-}" MAVEN_MIRROR="${TL_MAVEN_MIRROR:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --platform) PLATFORM="$2"; shift 2 ;;
    --single) SINGLE="$(cd "$2" && pwd)"; shift 2 ;;
    --parser) PARSER="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"; shift 2 ;;
    --skip-parser) SKIP_PARSER=1; shift ;;
    --no-cache) NO_CACHE=1; shift ;;
    --cargo-mirror) CARGO_MIRROR="$2"; shift 2 ;;
    --npm-registry) NPM_REGISTRY="$2"; shift 2 ;;
    --maven-mirror) MAVEN_MIRROR="$2"; shift 2 ;;
    -h | --help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

command -v python3 >/dev/null 2>&1 || die "python3 is required"
[ -n "$TAG" ] || TAG="$(env_get TL_IMAGE_TAG)"
[ -n "$TAG" ] || TAG=latest
[ -n "$PLATFORM" ] || PLATFORM="$(native_platform)"
case "$PLATFORM" in
  linux/amd64 | linux/arm64) ;;
  *) die "unsupported platform: $PLATFORM" ;;
esac
APP_IMAGE="tracelens-web-app:$TAG"
WEB_IMAGE="tracelens-web-web:$TAG"
PARSER_IMAGE="tracelens-parser-build:$TAG"
mkdir -p "$DIR/.build" "$DIR/release"

# A parser binary is tied to one platform; refuse one built for another.
check_elf() {
  local file="$1" ident
  ident="$(od -An -tx1 -N20 "$file" | tr -d ' \n')"
  case "$ident" in
    7f454c46*) ;;
    *) die "not a Linux ELF binary: $file" ;;
  esac
  case "$PLATFORM:$ident" in
    linux/amd64:*3e00 | linux/arm64:*b700) ;;
    *) die "$file was not built for $PLATFORM" ;;
  esac
}

# 1. Parser CLI: take the given binary, keep the previous one, or build it from the single checkout.
if [ -n "$PARSER" ]; then
  [ -f "$PARSER" ] || die "parser binary not found: $PARSER"
  check_elf "$PARSER"
  cp "$PARSER" "$DIR/release/tracelens-parser"
  chmod 755 "$DIR/release/tracelens-parser"
  info "parser taken from $PARSER"
elif [ "$SKIP_PARSER" = 1 ]; then
  [ -f "$DIR/release/tracelens-parser" ] || die "release/tracelens-parser is missing; drop --skip-parser"
  check_elf "$DIR/release/tracelens-parser"
  info "reusing release/tracelens-parser"
else
  [ -d "$SINGLE/src-tauri/crates/tracelens-parser" ] && [ -d "$SINGLE/collector" ] \
    || die "parser sources not found under $SINGLE; pass --single DIR or --parser FILE"
  info "staging parser sources from $SINGLE"
  rm -rf "$DIR/.build/parser-ctx"
  mkdir -p "$DIR/.build/parser-ctx"
  (cd "$SINGLE" && tar -cf - --exclude=target --exclude=.mimosa \
      src-tauri/crates src-tauri/Cargo.lock collector) | tar -xf - -C "$DIR/.build/parser-ctx"
  mkdir -p "$DIR/.build/parser-ctx/parser"
  cp "$DIR/parser/Cargo.toml" "$DIR/.build/parser-ctx/parser/Cargo.toml"
  info "building parser for $PLATFORM (first run compiles every crate)"
  engine build -f "$DIR/Dockerfile.parser" --platform "$PLATFORM" \
    --build-arg "CARGO_REGISTRY=$CARGO_MIRROR" -t "$PARSER_IMAGE" "$DIR/.build/parser-ctx"
  container="$(engine create "$PARSER_IMAGE")"
  engine cp "$container:/tracelens-parser" "$DIR/release/tracelens-parser"
  engine rm "$container" >/dev/null
  # The builder image only served to export the binary; its layers stay in the build cache.
  engine rmi "$PARSER_IMAGE" >/dev/null 2>&1 || true
  check_elf "$DIR/release/tracelens-parser"
fi

# 2. Stage the application context (sources only).
info "staging application sources from $WEB_ROOT"
rm -rf "$DIR/.build/web-ctx"
mkdir -p "$DIR/.build/web-ctx/tools" "$DIR/.build/web-ctx/release"
(cd "$WEB_ROOT" && tar -cf - --exclude=node_modules --exclude=.cache --exclude=.mimosa --exclude=target \
    react-web spring-import) | tar -xf - -C "$DIR/.build/web-ctx"
cp "$DIR/Dockerfile" "$DIR/nginx.conf.template" "$DIR/web-entrypoint.sh" "$DIR/.build/web-ctx/"
cp "$DIR/tools/AdminTool.java" "$DIR/.build/web-ctx/tools/"
cp "$DIR/release/tracelens-parser" "$DIR/.build/web-ctx/release/tracelens-parser"

# 3. Two runtime targets from one multi-stage file; shared stages are cached.
build=(engine build --platform "$PLATFORM"
  --build-arg "NPM_REGISTRY=${NPM_REGISTRY:-https://registry.npmjs.org}"
  --build-arg "MAVEN_MIRROR=$MAVEN_MIRROR")
[ "$NO_CACHE" = 1 ] && build+=(--no-cache)
info "building $APP_IMAGE"
"${build[@]}" --target app -t "$APP_IMAGE" "$DIR/.build/web-ctx"
info "building $WEB_IMAGE"
"${build[@]}" --target web -t "$WEB_IMAGE" "$DIR/.build/web-ctx"

# Keep the deployment configuration pointing at what was just built (it is created on the
# first build with random secrets; export.sh never ships .env).
ensure_env
if [ "$(env_get TL_IMAGE_TAG)" != "$TAG" ]; then
  in_place_replace "TL_IMAGE_TAG" "$TAG"
  info ".env now uses TL_IMAGE_TAG=$TAG"
fi

info "built $APP_IMAGE and $WEB_IMAGE for $PLATFORM"
echo "next: ./deploy.sh up            start the stack on this machine"
echo "     ./export.sh --tag $TAG    package the offline bundle"

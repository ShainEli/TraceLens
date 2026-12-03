#!/usr/bin/env bash
# Shared helpers for the TraceLens Web deployment scripts. Source this file; do not run it.
#
#   DIR        this directory (holds docker-compose.yml, .env, .env.example)
#   WEB_ROOT   tracelens-web/
#   REPO_ROOT  repository root (parent of tracelens-web/ and tracelens-single/)

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_ROOT="$(cd "$DIR/../.." && pwd)"
REPO_ROOT="$(cd "$WEB_ROOT/.." && pwd)"

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }

# Docker or podman: one compose file, the same commands. A `docker` command that is only a
# shim in front of podman (common on macOS) is recognised and driven as podman directly.
CONTAINER_ENGINE=""
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  if docker --version 2>/dev/null | grep -q '^podman version' && command -v podman >/dev/null 2>&1; then
    CONTAINER_ENGINE=podman
  else
    CONTAINER_ENGINE=docker
  fi
elif command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
  CONTAINER_ENGINE=podman
else
  die "neither 'docker compose' nor 'podman compose' is available"
fi
export CONTAINER_ENGINE

engine() { "$CONTAINER_ENGINE" "$@"; }

compose() {
  if [ "$CONTAINER_ENGINE" = podman ]; then
    # podman prints a fixed banner about its external compose provider on every call and
    # offers no switch for it; drop that line so script output stays readable.
    "$CONTAINER_ENGINE" compose -f "$DIR/docker-compose.yml" --project-directory "$DIR" "$@" \
      2> >(grep -v 'Executing external compose provider' >&2 || true)
  else
    "$CONTAINER_ENGINE" compose -f "$DIR/docker-compose.yml" --project-directory "$DIR" "$@"
  fi
}

# Read one value from .env (empty when the key is absent).
env_get() {
  local key="$1"
  [ -f "$DIR/.env" ] || return 0
  local line
  line="$(grep -E "^${key}=" "$DIR/.env" | head -n 1 || true)"
  printf '%s' "${line#*=}"
}

random_hex() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

random_uuid() { python3 -c 'import uuid; print(uuid.uuid4())'; }

# Create .env from .env.example on first use and fill every __GENERATE__ marker with a
# random secret. Existing secrets are never touched.
ensure_env() {
  local created=0
  if [ ! -f "$DIR/.env" ]; then
    [ -f "$DIR/.env.example" ] || die ".env.example is missing next to this script"
    (umask 077; cp "$DIR/.env.example" "$DIR/.env")
    created=1
    info "created .env from .env.example"
    if [ -f "$DIR/BUNDLE" ]; then
      # Offline bundle: pin the shipped image tag in the fresh configuration.
      local bundle_tag
      bundle_tag="$(sed -n 's/^tag=//p' "$DIR/BUNDLE" | head -n 1)"
      if [ -n "$bundle_tag" ]; then
        in_place_replace "TL_IMAGE_TAG" "$bundle_tag"
      fi
    fi
  fi
  local tmp="$DIR/.env.tmp" line generated=0
  (umask 077; : > "$tmp")
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ "$line" == *=__GENERATE__ ]]; then
      printf '%s=%s\n' "${line%%=*}" "$(random_hex)" >> "$tmp"
      generated=1
    else
      printf '%s\n' "$line" >> "$tmp"
    fi
  done < "$DIR/.env"
  mv "$tmp" "$DIR/.env"
  if [ "$generated" = 1 ]; then
    info "generated random secrets in .env; keep this file private and back it up"
  fi
}

# Replace the value of one key in .env (appended when absent).
in_place_replace() {
  local key="$1" value="$2" tmp="$DIR/.env.tmp"
  [ -f "$DIR/.env" ] || die ".env does not exist"
  if grep -qE "^${key}=" "$DIR/.env"; then
    (umask 077; awk -v key="$key" -v value="$value" \
      'index($0, key "=") == 1 { print key "=" value; next } { print }' "$DIR/.env" > "$tmp")
  else
    (umask 077; { cat "$DIR/.env"; printf '%s=%s\n' "$key" "$value"; } > "$tmp")
  fi
  mv "$tmp" "$DIR/.env"
}

# Fail unless every listed key has a non-empty value in .env.
require_env() {
  local key value
  for key in "$@"; do
    value="$(env_get "$key")"
    [ -n "$value" ] || die "$key is empty in .env"
  done
}

# Target platform of the built images. Defaults to the build machine's own architecture;
# an offline bundle only runs on the platform it was exported for.
native_platform() {
  case "$(uname -m)" in
    x86_64 | amd64) echo linux/amd64 ;;
    aarch64 | arm64) echo linux/arm64 ;;
    *) die "unsupported build architecture: $(uname -m); pass --platform" ;;
  esac
}

image_platform() {
  # docker.io/library/postgres:16@sha256:... -> linux/amd64
  local reference="$1"
  engine image inspect --format '{{.Os}}/{{.Architecture}}' "$reference" 2>/dev/null
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi
}

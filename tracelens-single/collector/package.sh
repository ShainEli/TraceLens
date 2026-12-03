#!/usr/bin/env bash
# TL-Collector 发布打包：构建 + 汇集双端产物 → dist/zip
# 用法：cd collector && bash package.sh [win|linux]
#   win   ：本机（Windows + MSVC）构建 getlogs-win.exe → dist/tl-collector-win-x64-v<ver>.zip
#   linux ：需 Linux 主机或 Docker cross（musl 静态）→ dist/tl-collector-linux-amd64-v<ver>.tar.gz
set -euo pipefail
cd "$(dirname "$0")"

VER=$(grep -m1 '^version' Cargo.toml | sed 's/version = "\(.*\)"/\1/')
TARGET="${1:-win}"
mkdir -p dist

if [ "$TARGET" = "win" ]; then
    cargo build --release -p tl-win
    cp target/release/getlogs-win.exe dist/getlogs.exe
    (cd dist && powershell -NoProfile -Command "Compress-Archive -Force getlogs.exe, ../README.md tl-collector-win-x64-v$VER.zip" && rm getlogs.exe)
    echo "[产物] dist/tl-collector-win-x64-v$VER.zip"
elif [ "$TARGET" = "linux" ]; then
    # musl 静态：需 rustup target add x86_64-unknown-linux-musl（或 cross build --release --target x86_64-unknown-linux-musl -p tl-linux）
    cargo build --locked --release -p tl-linux --target x86_64-unknown-linux-musl
    cp README.md dist/
    cp "${CARGO_TARGET_DIR:-target}/x86_64-unknown-linux-musl/release/getlogs" dist/
    COPYFILE_DISABLE=1 tar -czf "dist/tl-collector-linux-amd64-v$VER.tar.gz" -C dist getlogs README.md
    rm dist/getlogs dist/README.md
    echo "[产物] dist/tl-collector-linux-amd64-v$VER.tar.gz"
else
    echo "未知目标：$TARGET（win|linux）"; exit 2
fi

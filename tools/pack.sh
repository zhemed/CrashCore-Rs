#!/bin/sh
# CrashCore-Rs 运行包打包脚本（不使用 CI）
#
# 产物：dist/CrashCore-linux-<arch>-musl.tar.gz
#   arch 用管理器（ShellCrash-Rs core_webget）认的名字：aarch64 → arm64、x86_64 → amd64。
#   包内只有一个文件 `CrashCore`（管理器 core_unzip 按文件名含 crashcore/sing 识别）。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

TARGET=${TARGET:-aarch64-unknown-linux-musl}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
ARCH=$(printf '%s' "$TARGET" | sed 's/-unknown-linux-musl//')
case "$ARCH" in
aarch64|arm64) ARCH=arm64 ;;
x86_64|amd64) ARCH=amd64 ;;
esac
NAME="CrashCore-linux-${ARCH}-musl"

if [ ! -f dist/crashcore ]; then
    echo "缺少 dist/crashcore，先运行 tools/build.sh" >&2
    exit 1
fi

rm -rf dist/pkg
mkdir -p dist/pkg
cp dist/crashcore dist/pkg/CrashCore
chmod 755 dist/pkg/CrashCore

tar -czf "dist/${NAME}.tar.gz" -C dist/pkg CrashCore

echo "打包完成：dist/${NAME}.tar.gz（内核版本 ${VERSION}）"
ls -l "dist/${NAME}.tar.gz"
sha256sum "dist/${NAME}.tar.gz" 2>/dev/null || true

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WG_SRC="$ROOT_DIR/WireGuardGo"
OUT_DIR="$ROOT_DIR/build/wireguard-go"
FAT_LIB="$OUT_DIR/libwg-go.a"
STAMP_FILE="$OUT_DIR/.build-stamp"

mkdir -p "$OUT_DIR"

# Ensure Homebrew / standard Go binary is on PATH even when invoked from Xcode.
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"

if ! command -v go >/dev/null 2>&1; then
  echo "ERROR: 'go' is required to build the embedded wireguard-go static library (brew install go)." >&2
  exit 1
fi

CURRENT_STAMP="$(shasum -a 256 "$WG_SRC/go.mod" "$WG_SRC/go.sum" "$WG_SRC/api-darwin.go" "$WG_SRC/wireguard.h" 2>/dev/null | shasum -a 256 | awk '{print $1}')"
if [ -f "$FAT_LIB" ] && [ -f "$STAMP_FILE" ] && [ "$(cat "$STAMP_FILE")" = "$CURRENT_STAMP" ]; then
  echo "==> libwg-go.a is up to date ($FAT_LIB)"
  exit 0
fi

SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
MIN_MACOS="15.0"

echo "==> Building embedded wireguard-go static library (arm64 + x86_64)..."
cd "$WG_SRC"

CGO_ENABLED=1 \
GOOS=darwin \
GOARCH=arm64 \
CGO_CFLAGS="-isysroot ${SDK_PATH} -mmacosx-version-min=${MIN_MACOS} -arch arm64" \
CGO_LDFLAGS="-isysroot ${SDK_PATH} -mmacosx-version-min=${MIN_MACOS} -arch arm64" \
  go build -trimpath -buildmode=c-archive -o "$OUT_DIR/libwg-go-arm64.a" .

CGO_ENABLED=1 \
GOOS=darwin \
GOARCH=amd64 \
CGO_CFLAGS="-isysroot ${SDK_PATH} -mmacosx-version-min=${MIN_MACOS} -arch x86_64" \
CGO_LDFLAGS="-isysroot ${SDK_PATH} -mmacosx-version-min=${MIN_MACOS} -arch x86_64" \
  go build -trimpath -buildmode=c-archive -o "$OUT_DIR/libwg-go-x86_64.a" .

lipo -create "$OUT_DIR/libwg-go-arm64.a" "$OUT_DIR/libwg-go-x86_64.a" -output "$FAT_LIB"
rm -f "$OUT_DIR/libwg-go-arm64.a" "$OUT_DIR/libwg-go-x86_64.a" "$OUT_DIR/libwg-go-arm64.h" "$OUT_DIR/libwg-go-x86_64.h"

echo "$CURRENT_STAMP" > "$STAMP_FILE"
lipo -info "$FAT_LIB"
ls -lh "$FAT_LIB"

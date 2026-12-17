#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FLAVOR="${1:-offline}"
APP_DIR="$ROOT_DIR/apps/mobile/android/app/src/$FLAVOR/rustLibs"

FEATURES_ARGS=()
if [ "$FLAVOR" = "sync" ]; then
  FEATURES_ARGS=(--features sync)
fi

cd "$ROOT_DIR"

build_abi() {
  local rust_target="$1"
  local abi="$2"
  cargo ndk -t "$abi" --platform 29 build -p wire-pass-ffi --release "${FEATURES_ARGS[@]}"
  mkdir -p "$APP_DIR/$abi"
  cp "target/$rust_target/release/libwire_pass_ffi.a" "$APP_DIR/$abi/libwire_pass_ffi.a"
}

build_abi aarch64-linux-android arm64-v8a
build_abi armv7-linux-androideabi armeabi-v7a
build_abi x86_64-linux-android x86_64

echo "Built Android Rust static libs for flavor=$FLAVOR in $APP_DIR"

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IOS_DIR="$ROOT_DIR/apps/mobile/ios"
HEADERS_DIR="$IOS_DIR/CWirePassFfi"
OUT_XCFW="$IOS_DIR/Frameworks/WirePassFfi.xcframework"

cd "$ROOT_DIR"
cp crates/wire-pass-ffi/include/wire_pass_ffi.h "$HEADERS_DIR/wire_pass_ffi.h"

cargo build -p wire-pass-ffi --release --features sync --target aarch64-apple-ios
cargo build -p wire-pass-ffi --release --features sync --target aarch64-apple-ios-sim

rm -rf "$OUT_XCFW"
mkdir -p "$IOS_DIR/Frameworks"

xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libwire_pass_ffi.a \
  -headers "$HEADERS_DIR" \
  -library target/aarch64-apple-ios-sim/release/libwire_pass_ffi.a \
  -headers "$HEADERS_DIR" \
  -output "$OUT_XCFW"

echo "Built $OUT_XCFW"

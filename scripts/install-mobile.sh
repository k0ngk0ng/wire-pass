#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REPO_SLUG="k0ngk0ng/wire-pass"

TARGET="both"
ANDROID_FLAVOR="sync"
ANDROID_SOURCE="auto"
ANDROID_APK=""
RELEASE_TAG=""
IOS_DEVICE="${IOS_DEVICE:-}"
ANDROID_DEVICE="${ANDROID_DEVICE:-}"
IOS_TEAM="${DEVELOPMENT_TEAM:-}"
IOS_SCHEME="${IOS_SCHEME:-WirePass}"
REBUILD_FFI=0
ANDROID_REINSTALL=0
LAUNCH_APP=0

usage() {
  cat <<'EOF'
Usage: ./scripts/install-mobile.sh [ios|android|both] [options]

Options:
  --flavor <sync|offline>        Android flavor (default: sync)
  --source <auto|release|local>  Android APK source (default: auto)
  --tag <vX.Y.Z|latest>          GitHub Release tag for Android APK
  --apk <path>                   Install a specific local APK file
  --ios-device <udid>            Target iOS device UDID (auto-detected if omitted)
  --android-device <serial>      Target Android adb serial (prefers USB if omitted)
  --team <team_id>               Apple Development Team ID (auto-detected if omitted)
  --scheme <WirePass|WirePassFull>  iOS Xcode scheme (default: WirePass)
  --rebuild-ffi                  Force rebuild iOS WirePassFfi.xcframework
  --reinstall                    Uninstall and reinstall Android app on signature mismatch
  --launch                       Launch app(s) after installation
  -h, --help                     Show this help message

Examples:
  ./scripts/install-mobile.sh
  ./scripts/install-mobile.sh ios --rebuild-ffi
  ./scripts/install-mobile.sh android --flavor sync
  ./scripts/install-mobile.sh android --source local
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    ios|android|both)
      TARGET="$1"
      shift
      ;;
    --flavor)
      ANDROID_FLAVOR="${2:?missing value for --flavor}"
      shift 2
      ;;
    --source)
      ANDROID_SOURCE="${2:?missing value for --source}"
      shift 2
      ;;
    --tag)
      RELEASE_TAG="${2:?missing value for --tag}"
      shift 2
      ;;
    --apk)
      ANDROID_APK="${2:?missing value for --apk}"
      shift 2
      ;;
    --ios-device)
      IOS_DEVICE="${2:?missing value for --ios-device}"
      shift 2
      ;;
    --android-device)
      ANDROID_DEVICE="${2:?missing value for --android-device}"
      shift 2
      ;;
    --team)
      IOS_TEAM="${2:?missing value for --team}"
      shift 2
      ;;
    --scheme)
      IOS_SCHEME="${2:?missing value for --scheme}"
      shift 2
      ;;
    --rebuild-ffi)
      REBUILD_FFI=1
      shift
      ;;
    --reinstall)
      ANDROID_REINSTALL=1
      shift
      ;;
    --launch)
      LAUNCH_APP=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

case "$ANDROID_FLAVOR" in
  sync|offline) ;;
  *)
    echo "Invalid --flavor: $ANDROID_FLAVOR (expected sync or offline)" >&2
    exit 1
    ;;
esac

case "$ANDROID_SOURCE" in
  auto|release|local) ;;
  *)
    echo "Invalid --source: $ANDROID_SOURCE (expected auto, release, or local)" >&2
    exit 1
    ;;
esac

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wirepass-mobile-install.XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

detect_repo_version() {
  python3 - "$ROOT_DIR/package.json" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(data.get("version", ""))
PY
}

ensure_developer_dir() {
  if ! xcrun -f devicectl >/dev/null 2>&1; then
    if [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
      export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
    fi
  fi
  if ! xcrun -f devicectl >/dev/null 2>&1; then
    echo "Error: Xcode devicectl not found. Install Xcode and check DEVELOPER_DIR." >&2
    exit 1
  fi
}

detect_ios_device() {
  if [ -n "$IOS_DEVICE" ]; then
    return 0
  fi
  local json_out="$TMP_DIR/ios-devices.json"
  xcrun devicectl list devices --json-output "$json_out" >/dev/null
  IOS_DEVICE="$(python3 - "$json_out" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
devices = data.get("result", {}).get("devices", [])
candidates = []
for dev in devices:
    hw = dev.get("hardwareProperties", {})
    if hw.get("platform") != "iOS":
        continue
    if hw.get("reality") != "physical":
        continue
    udid = hw.get("udid") or dev.get("identifier")
    if not udid:
        continue
    conn = dev.get("connectionProperties", {})
    tunnel = conn.get("tunnelState", "")
    pairing = conn.get("pairingState", "")
    transport = conn.get("transportType", "")
    score = 0
    if pairing == "paired":
        score += 10
    if tunnel in ("connected", "available"):
        score += 5
    if transport == "wired":
        score += 3
    candidates.append((score, udid))
if candidates:
    candidates.sort(key=lambda item: item[0], reverse=True)
    print(candidates[0][1])
PY
)"
  if [ -z "$IOS_DEVICE" ]; then
    echo "Error: No paired physical iOS device found. Connect your iPhone and unlock it." >&2
    exit 1
  fi
}

detect_ios_team() {
  if [ -n "$IOS_TEAM" ]; then
    return 0
  fi
  local subject=""
  subject="$(security find-certificate -c "Apple Development" -p 2>/dev/null | openssl x509 -noout -subject 2>/dev/null || true)"
  IOS_TEAM="$(printf '%s\n' "$subject" | sed -n 's/.*OU=\([A-Z0-9]\{10\}\).*/\1/p' | head -n 1)"
  if [ -z "$IOS_TEAM" ]; then
    echo "Error: Could not auto-detect Apple Development Team ID. Pass --team <TEAM_ID> or set DEVELOPMENT_TEAM." >&2
    exit 1
  fi
}

ios_ffi_needs_rebuild() {
  local lib_path="$ROOT_DIR/apps/mobile/ios/Frameworks/WirePassFfi.xcframework/ios-arm64/libwire_pass_ffi.a"
  if [ "$REBUILD_FFI" -eq 1 ]; then
    return 0
  fi
  if [ ! -f "$lib_path" ]; then
    return 0
  fi
  if [ -n "$(find "$ROOT_DIR/crates/wire-pass-core/src" "$ROOT_DIR/crates/wire-pass-ffi/src" "$ROOT_DIR/crates/wire-pass-ffi/include" "$ROOT_DIR/crates/wire-pass-sync/src" -type f -newer "$lib_path" -print -quit 2>/dev/null)" ]; then
    return 0
  fi
  return 1
}

build_ios_ffi() {
  echo "==> Rebuilding iOS WirePassFfi.xcframework"
  local rust_path="$PATH"
  local cargo_cmd=(cargo)
  if [ -x "$HOME/.cargo/bin/rustup" ] && "$HOME/.cargo/bin/rustup" target list --installed --toolchain stable 2>/dev/null | grep -qx "aarch64-apple-ios"; then
    rust_path="$HOME/.cargo/bin:$PATH"
    cargo_cmd=("$HOME/.cargo/bin/cargo" "+stable")
  fi
  local ios_dir="$ROOT_DIR/apps/mobile/ios"
  local headers_dir="$ios_dir/CWirePassFfi"
  local out_xcfw="$ios_dir/Frameworks/WirePassFfi.xcframework"
  mkdir -p "$headers_dir" "$ios_dir/Frameworks"
  cp "$ROOT_DIR/crates/wire-pass-ffi/include/wire_pass_ffi.h" "$headers_dir/wire_pass_ffi.h"
  (
    cd "$ROOT_DIR"
    PATH="$rust_path" "${cargo_cmd[@]}" build -p wire-pass-ffi --release --features sync --target aarch64-apple-ios
    PATH="$rust_path" "${cargo_cmd[@]}" build -p wire-pass-ffi --release --features sync --target aarch64-apple-ios-sim
  )
  rm -rf "$out_xcfw"
  xcodebuild -create-xcframework \
    -library "$ROOT_DIR/target/aarch64-apple-ios/release/libwire_pass_ffi.a" \
    -headers "$headers_dir" \
    -library "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libwire_pass_ffi.a" \
    -headers "$headers_dir" \
    -output "$out_xcfw"
}

install_ios() {
  ensure_developer_dir
  detect_ios_device
  detect_ios_team
  echo "==> iOS target: device=$IOS_DEVICE team=$IOS_TEAM scheme=$IOS_SCHEME"

  if ios_ffi_needs_rebuild; then
    build_ios_ffi
  else
    echo "==> iOS WirePassFfi.xcframework is up to date"
  fi

  local derived_dir="$TMP_DIR/ios-derived"
  xcodebuild \
    -project "$ROOT_DIR/apps/mobile/ios/WirePass.xcodeproj" \
    -scheme "$IOS_SCHEME" \
    -configuration Release \
    -destination "id=$IOS_DEVICE" \
    -derivedDataPath "$derived_dir" \
    DEVELOPMENT_TEAM="$IOS_TEAM" \
    CODE_SIGN_STYLE=Automatic \
    -allowProvisioningUpdates \
    build

  local app_path="$derived_dir/Build/Products/Release-iphoneos/WirePass.app"
  if [ ! -d "$app_path" ]; then
    echo "Error: Built WirePass.app not found at $app_path" >&2
    exit 1
  fi

  echo "==> Installing WirePass.app onto iOS device $IOS_DEVICE"
  xcrun devicectl device install app --device "$IOS_DEVICE" "$app_path"

  echo "==> Installed iOS app status:"
  xcrun devicectl device info apps --device "$IOS_DEVICE" | grep -i wirepass || true

  if [ "$LAUNCH_APP" -eq 1 ]; then
    xcrun devicectl device process launch --device "$IOS_DEVICE" com.wirepass.iphone.k0ngk0ng || true
  fi
}

detect_android_device() {
  if ! command -v adb >/dev/null 2>&1; then
    echo "Error: adb not found in PATH." >&2
    exit 1
  fi
  if [ -n "$ANDROID_DEVICE" ]; then
    return 0
  fi
  local adb_out="$TMP_DIR/adb-devices.txt"
  adb devices -l >"$adb_out"
  ANDROID_DEVICE="$(python3 - "$adb_out" <<'PY'
import pathlib, sys
usb = []
other = []
for line in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()[1:]:
    parts = line.split()
    if len(parts) < 2 or parts[1] != "device":
        continue
    serial = parts[0]
    if "usb:" in line:
        usb.append(serial)
    else:
        other.append(serial)
if usb:
    print(usb[0])
elif other:
    print(other[0])
PY
)"
  if [ -z "$ANDROID_DEVICE" ]; then
    echo "Error: No connected Android device found via adb." >&2
    exit 1
  fi
}

find_java_home() {
  if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
    echo "$JAVA_HOME"
    return 0
  fi
  local candidate=""
  for candidate in \
    /opt/homebrew/opt/openjdk@17 \
    /opt/homebrew/opt/openjdk@21 \
    /opt/homebrew/opt/openjdk; do
    if [ -x "$candidate/bin/java" ]; then
      echo "$candidate"
      return 0
    fi
  done
  if [ -x /usr/libexec/java_home ]; then
    /usr/libexec/java_home 2>/dev/null || true
  fi
}

find_android_sdk() {
  local candidate=""
  for candidate in \
    "${ANDROID_HOME:-}" \
    "${ANDROID_SDK_ROOT:-}" \
    "$HOME/Library/Android/sdk" \
    "/opt/homebrew/share/android-commandlinetools"; do
    if [ -n "$candidate" ] && [ -d "$candidate" ]; then
      echo "$candidate"
      return 0
    fi
  done
}

find_apksigner() {
  local sdk_dir="$1"
  if [ -n "$sdk_dir" ] && [ -d "$sdk_dir/build-tools" ]; then
    find "$sdk_dir/build-tools" -maxdepth 2 -type f -name apksigner | sort -V | tail -n 1
    return 0
  fi
  command -v apksigner 2>/dev/null || true
}

ensure_debug_keystore() {
  local java_home="$1"
  local keystore="$HOME/.android/debug.keystore"
  if [ -f "$keystore" ]; then
    echo "$keystore"
    return 0
  fi
  mkdir -p "$HOME/.android"
  local keytool_bin="keytool"
  if [ -n "$java_home" ] && [ -x "$java_home/bin/keytool" ]; then
    keytool_bin="$java_home/bin/keytool"
  fi
  "$keytool_bin" -genkeypair \
    -v \
    -keystore "$keystore" \
    -storepass android \
    -alias androiddebugkey \
    -keypass android \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
  echo "$keystore"
}

resolve_android_apk() {
  local repo_version="$1"
  local apk_name="WirePass-android-${ANDROID_FLAVOR}.apk"

  if [ -n "$ANDROID_APK" ]; then
    if [ ! -f "$ANDROID_APK" ]; then
      echo "Error: APK not found at $ANDROID_APK" >&2
      exit 1
    fi
    echo "$ANDROID_APK"
    return 0
  fi

  local gradle_apk="$ROOT_DIR/apps/mobile/android/app/build/outputs/apk/${ANDROID_FLAVOR}/release/app-${ANDROID_FLAVOR}-release.apk"

  if [ "$ANDROID_SOURCE" = "local" ]; then
    local sdk_dir
    sdk_dir="$(find_android_sdk)"
    if [ -z "$sdk_dir" ]; then
      echo "Error: Android SDK not found. Set ANDROID_HOME or use --source release." >&2
      exit 1
    fi
    local java_home
    java_home="$(find_java_home)"
    export ANDROID_HOME="$sdk_dir"
    export ANDROID_SDK_ROOT="$sdk_dir"
    if [ -n "$java_home" ]; then
      export JAVA_HOME="$java_home"
    fi
    local ndk_dir
    ndk_dir="$(ls -d "$sdk_dir/ndk/"* 2>/dev/null | sort -V | tail -n 1 || true)"
    if [ -n "$ndk_dir" ]; then
      export ANDROID_NDK_HOME="$ndk_dir"
      export ANDROID_NDK_ROOT="$ndk_dir"
    fi
    "$ROOT_DIR/scripts/build-android-ffi.sh" "$ANDROID_FLAVOR" >&2
    local task_name="assembleSyncRelease"
    if [ "$ANDROID_FLAVOR" = "offline" ]; then
      task_name="assembleOfflineRelease"
    fi
    (cd "$ROOT_DIR/apps/mobile/android" && gradle "$task_name") >&2
    echo "$gradle_apk"
    return 0
  fi

  if [ "$ANDROID_SOURCE" = "auto" ] && [ -f "$gradle_apk" ]; then
    local sdk_dir
    sdk_dir="$(find_android_sdk)"
    local aapt2_bin=""
    if [ -n "$sdk_dir" ] && [ -d "$sdk_dir/build-tools" ]; then
      aapt2_bin="$(find "$sdk_dir/build-tools" -maxdepth 2 -type f -name aapt2 | sort -V | tail -n 1 || true)"
    fi
    if [ -n "$aapt2_bin" ] && "$aapt2_bin" dump badging "$gradle_apk" 2>/dev/null | grep -q "versionName='${repo_version}'"; then
      echo "$gradle_apk"
      return 0
    fi
  fi

  local tag="${RELEASE_TAG}"
  if [ -z "$tag" ] && [ -n "$repo_version" ]; then
    tag="v${repo_version}"
  fi
  local downloaded="$TMP_DIR/$apk_name"
  local url=""
  if [ -n "$tag" ] && [ "$tag" != "latest" ]; then
    url="https://github.com/${REPO_SLUG}/releases/download/${tag}/${apk_name}"
  else
    url="https://github.com/${REPO_SLUG}/releases/latest/download/${apk_name}"
  fi
  echo "==> Downloading $url" >&2
  if ! curl -fsSL -o "$downloaded" "$url"; then
    if [ "$tag" != "latest" ]; then
      url="https://github.com/${REPO_SLUG}/releases/latest/download/${apk_name}"
      echo "==> Falling back to $url" >&2
      curl -fsSL -o "$downloaded" "$url"
    else
      echo "Error: Failed to download $apk_name" >&2
      exit 1
    fi
  fi
  echo "$downloaded"
}

install_android() {
  detect_android_device
  local repo_version
  repo_version="$(detect_repo_version)"
  local pkg="com.k0ngk0ng.wirepass.sync"
  if [ "$ANDROID_FLAVOR" = "offline" ]; then
    pkg="com.k0ngk0ng.wirepass"
  fi
  echo "==> Android target: device=$ANDROID_DEVICE flavor=$ANDROID_FLAVOR package=$pkg"

  local raw_apk
  raw_apk="$(resolve_android_apk "$repo_version")"
  local install_apk="$raw_apk"

  local sdk_dir
  sdk_dir="$(find_android_sdk)"
  local java_home
  java_home="$(find_java_home)"
  local apksigner_bin
  apksigner_bin="$(find_apksigner "$sdk_dir")"

  if [ -n "$apksigner_bin" ]; then
    local keystore
    keystore="$(ensure_debug_keystore "$java_home")"
    local signed_apk="$TMP_DIR/WirePass-android-${ANDROID_FLAVOR}-signed.apk"
    echo "==> Signing APK with local debug keystore ($keystore)"
    if [ -n "$java_home" ]; then
      JAVA_HOME="$java_home" "$apksigner_bin" sign \
        --ks "$keystore" \
        --ks-key-alias androiddebugkey \
        --ks-pass pass:android \
        --key-pass pass:android \
        --out "$signed_apk" \
        "$raw_apk"
    else
      "$apksigner_bin" sign \
        --ks "$keystore" \
        --ks-key-alias androiddebugkey \
        --ks-pass pass:android \
        --key-pass pass:android \
        --out "$signed_apk" \
        "$raw_apk"
    fi
    install_apk="$signed_apk"
  else
    echo "Warning: apksigner not found; installing APK with its existing signature" >&2
  fi

  echo "==> Installing APK onto Android device $ANDROID_DEVICE"
  if ! adb -s "$ANDROID_DEVICE" install -r "$install_apk"; then
    if [ "$ANDROID_REINSTALL" -eq 1 ]; then
      echo "==> Signature mismatch detected; uninstalling $pkg and reinstalling"
      adb -s "$ANDROID_DEVICE" uninstall "$pkg" || true
      adb -s "$ANDROID_DEVICE" install "$install_apk"
    else
      echo "Error: adb install -r failed. If signatures differ, rerun with --reinstall." >&2
      exit 1
    fi
  fi

  echo "==> Installed Android app status:"
  adb -s "$ANDROID_DEVICE" shell dumpsys package "$pkg" | grep -E "versionName|versionCode" | head -n 4 || true

  if [ "$LAUNCH_APP" -eq 1 ]; then
    adb -s "$ANDROID_DEVICE" shell monkey -p "$pkg" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || true
  fi
}

case "$TARGET" in
  ios)
    install_ios
    ;;
  android)
    install_android
    ;;
  both)
    install_ios
    install_android
    ;;
esac

echo "==> Mobile installation complete."

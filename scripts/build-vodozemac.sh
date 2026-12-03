#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/native/kymessages-crypto"
MODE="${1:---host}"

build_host() {
  local out="$ROOT/app/build/vodozemac-host"
  mkdir -p "$out"
  (cd "$CRATE" && cargo build --release --locked)
  cp "$CRATE/target/release/libkymessages_crypto.so" "$out/libkymessages_crypto.so"
  echo "Built host library: $out/libkymessages_crypto.so"
}

find_ndk() {
  if [[ -n "${ANDROID_NDK_HOME:-}" && -d "$ANDROID_NDK_HOME" ]]; then
    echo "$ANDROID_NDK_HOME"
    return
  fi
  if [[ -n "${ANDROID_NDK_LATEST_HOME:-}" && -d "$ANDROID_NDK_LATEST_HOME" ]]; then
    echo "$ANDROID_NDK_LATEST_HOME"
    return
  fi
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
  local latest
  latest=$(find "$sdk/ndk" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -V | tail -n 1 || true)
  if [[ -z "$latest" ]]; then
    echo "Android NDK not found under $sdk/ndk; set ANDROID_NDK_HOME." >&2
    exit 1
  fi
  echo "$latest"
}

build_android() {
  local ndk
  ndk="$(find_ndk)"
  local host_tag="linux-x86_64"
  local prebuilt="$ndk/toolchains/llvm/prebuilt/$host_tag/bin"
  if [[ ! -d "$prebuilt" ]]; then
    echo "NDK LLVM prebuilt toolchain not found at $prebuilt" >&2
    exit 1
  fi

  local api=31
  local pairs=(
    "aarch64-linux-android:arm64-v8a:aarch64-linux-android${api}-clang:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
    "armv7-linux-androideabi:armeabi-v7a:armv7a-linux-androideabi${api}-clang:CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER"
    "x86_64-linux-android:x86_64:x86_64-linux-android${api}-clang:CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"
  )

  for entry in "${pairs[@]}"; do
    IFS=: read -r target abi clang env_var <<<"$entry"
    local cc="$prebuilt/$clang"
    if [[ ! -x "$cc" ]]; then
      echo "Missing NDK compiler: $cc" >&2
      exit 1
    fi
    echo "Building vodozemac JNI for $abi ($target)..."
    (
      cd "$CRATE"
      export "$env_var=$cc"
      export "CC_${target//-/_}=$cc"
      export "AR_${target//-/_}=$prebuilt/llvm-ar"
      cargo build --release --locked --target "$target"
    )
    local dst="$ROOT/app/src/main/jniLibs/$abi"
    mkdir -p "$dst"
    cp "$CRATE/target/$target/release/libkymessages_crypto.so" "$dst/libkymessages_crypto.so"
  done
  echo "Built Android JNI libraries under $ROOT/app/src/main/jniLibs/"
}

case "$MODE" in
  --host)
    build_host
    ;;
  --android)
    build_android
    ;;
  --all)
    build_host
    build_android
    ;;
  *)
    echo "Usage: $0 [--host|--android|--all]" >&2
    exit 2
    ;;
esac

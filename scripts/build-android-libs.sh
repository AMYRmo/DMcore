#!/usr/bin/env bash
set -euo pipefail

WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="${PROFILE:-release}"
PINNED_ANDROID_API_LEVEL=24
ANDROID_API_LEVEL="${ANDROID_API_LEVEL:-$PINNED_ANDROID_API_LEVEL}"
OUT_DIR="${OUT_DIR:-"$WORKSPACE_ROOT/target/mobile/android"}"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-"$WORKSPACE_ROOT/target"}"
HEADER_DIR="$WORKSPACE_ROOT/crates/xray-ffi/include"
CRATE_PACKAGE="xray-ffi"
LIB_NAME="libxray_ffi.so"
PINNED_ANDROID_NDK_VERSION="26.3.11579264"
ANDROID_PAGE_SIZE=16384

TARGETS=(
  "aarch64-linux-android:arm64-v8a"
  "armv7-linux-androideabi:armeabi-v7a"
  "i686-linux-android:x86"
  "x86_64-linux-android:x86_64"
)

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "missing required command: $1" >&2
    exit 1
  fi
}

cargo_profile_args() {
  if [[ "$PROFILE" == "release" ]]; then
    echo "--release"
  elif [[ "$PROFILE" == "dev" || "$PROFILE" == "debug" ]]; then
    return
  else
    echo "--profile" "$PROFILE"
  fi
}

profile_dir() {
  if [[ "$PROFILE" == "release" ]]; then
    echo "release"
  elif [[ "$PROFILE" == "dev" || "$PROFILE" == "debug" ]]; then
    echo "debug"
  else
    echo "$PROFILE"
  fi
}

first_existing_android_ndk_path() {
  local candidate
  for candidate in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}"; do
    if [[ -n "$candidate" && -d "$candidate" ]]; then
      if [[ "$(basename "$candidate")" != "$PINNED_ANDROID_NDK_VERSION" ]]; then
        echo "Android NDK must be $PINNED_ANDROID_NDK_VERSION, got $candidate" >&2
        return 1
      fi
      echo "$candidate"
      return 0
    fi
  done

  for candidate in "${ANDROID_HOME:-}/ndk" "$HOME/Library/Android/sdk/ndk" "$HOME/Android/Sdk/ndk"; do
    if [[ -n "$candidate" && -d "$candidate/$PINNED_ANDROID_NDK_VERSION" ]]; then
      echo "$candidate/$PINNED_ANDROID_NDK_VERSION"
      return 0
    fi
  done
}

host_toolchain_dir() {
  local ndk_path="$1"
  local host_tag
  case "$(uname -s)" in
    Darwin)
      for host_tag in "darwin-$(uname -m)" "darwin-x86_64"; do
        if [[ -d "$ndk_path/toolchains/llvm/prebuilt/$host_tag/bin" ]]; then
          echo "$ndk_path/toolchains/llvm/prebuilt/$host_tag"
          return 0
        fi
      done
      ;;
    Linux)
      for host_tag in "linux-$(uname -m)" "linux-x86_64"; do
        if [[ -d "$ndk_path/toolchains/llvm/prebuilt/$host_tag/bin" ]]; then
          echo "$ndk_path/toolchains/llvm/prebuilt/$host_tag"
          return 0
        fi
      done
      ;;
  esac
}

require_android_ndk_toolchain() {
  local ndk_path
  ndk_path="$(first_existing_android_ndk_path || true)"
  if [[ -z "$ndk_path" ]]; then
    echo "missing Android NDK: set ANDROID_NDK_HOME, ANDROID_NDK_ROOT, or ANDROID_HOME" >&2
    exit 1
  fi

  local toolchain_dir
  toolchain_dir="$(host_toolchain_dir "$ndk_path" || true)"
  if [[ -z "$toolchain_dir" ]]; then
    echo "missing Android NDK LLVM prebuilt toolchain under $ndk_path/toolchains/llvm/prebuilt" >&2
    exit 1
  fi

  echo "$toolchain_dir"
}

export_android_toolchain_env() {
  local toolchain_dir="$1"
  local bin_dir="$toolchain_dir/bin"
  local llvm_ar="$bin_dir/llvm-ar"

  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin_dir/aarch64-linux-android${ANDROID_API_LEVEL}-clang"
  export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$bin_dir/armv7a-linux-androideabi${ANDROID_API_LEVEL}-clang"
  export CARGO_TARGET_I686_LINUX_ANDROID_LINKER="$bin_dir/i686-linux-android${ANDROID_API_LEVEL}-clang"
  export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$bin_dir/x86_64-linux-android${ANDROID_API_LEVEL}-clang"

  # Plain NDK clang (NOT the triple-prefixed *-clang wrappers): boring-sys
  # passes -DCMAKE_C_COMPILER from CC_<target> AND the NDK toolchain file,
  # which overrides the compiler with plain clang during configure #1, so
  # the cache holds plain clang; boring-sys configures twice (ssl, then
  # crypto), and the second configure saw the triple-prefixed -D values as
  # "changed variables", wiped the cache and re-configured -- where the
  # bundled benchmark's regex detection fails (run 48627580746, round 16).
  # With plain clang here, the -D values equal the toolchain's values on
  # every configure, so no re-configure can be triggered. The `cc` crate
  # still targets Android: for plain clang it appends --target=<triple>
  # itself (cc 1.13.0 lib.rs:3403-3430; it skips --target only for
  # triple-prefixed compiler names). The rustc linker below stays
  # triple-prefixed -- only CC/CXX move to plain clang.
  export CC_aarch64_linux_android="$bin_dir/clang"
  export CC_armv7_linux_androideabi="$bin_dir/clang"
  export CC_i686_linux_android="$bin_dir/clang"
  export CC_x86_64_linux_android="$bin_dir/clang"

  # BoringSSL (boring-sys, pulled in by quiche) is C++: its CMake build
  # derives the C++ compiler from the `cc` crate, which honours
  # CXX_<target> and otherwise falls back to host `c++` -- producing a
  # host-arch libcrypto.a that the aarch64 link then rejects. (aarch64
  # run 48625009328, round 15.) Same plain-clang rule as CC above: the
  # NDK toolchain file sets plain clang++, so CXX_<target> must agree
  # with it or boring-sys's second configure fails (round 16).
  export CXX_aarch64_linux_android="$bin_dir/clang++"
  export CXX_armv7_linux_androideabi="$bin_dir/clang++"
  export CXX_i686_linux_android="$bin_dir/clang++"
  export CXX_x86_64_linux_android="$bin_dir/clang++"

  # armv7: plain clang + the cc crate's bare --target=arm-none-linux-android
  # defaults to an ARM arch older than armv5te, so ring's x25519 asm
  # (strd/ldrd) fails to assemble (armv7 run 48632044265, round 18).
  # The NDK's triple-prefixed armv7a-linux-androideabi24-clang driver
  # defaults to -march=armv7-a; restore that explicitly for armv7 only
  # (the other targets need no -march: their bare triples already imply
  # a new enough arch). CFLAGS/CXXFLAGS_<target> are honoured by the cc
  # crate (including .S assembly) and by the cmake crate.
  export CFLAGS_armv7_linux_androideabi="-march=armv7-a"
  export CXXFLAGS_armv7_linux_androideabi="-march=armv7-a"

  export AR_aarch64_linux_android="$llvm_ar"
  export AR_armv7_linux_androideabi="$llvm_ar"
  export AR_i686_linux_android="$llvm_ar"
  export AR_x86_64_linux_android="$llvm_ar"

  export ANDROID_LLVM_READELF="$bin_dir/llvm-readelf"
  export ANDROID_LLVM_AR="$llvm_ar"

  local page_size_flags
  page_size_flags="-C link-arg=-Wl,-z,max-page-size=$ANDROID_PAGE_SIZE -C link-arg=-Wl,-z,common-page-size=$ANDROID_PAGE_SIZE"
  append_rustflags CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS "$page_size_flags"
  append_rustflags CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS "$page_size_flags"
  append_rustflags CARGO_TARGET_I686_LINUX_ANDROID_RUSTFLAGS "$page_size_flags"
  append_rustflags CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS "$page_size_flags"
}

append_rustflags() {
  local variable_name="$1"
  local required_flags="$2"
  local current_flags="${!variable_name:-}"
  if [[ -n "$current_flags" ]]; then
    printf -v "$variable_name" "%s %s" "$current_flags" "$required_flags"
  else
    printf -v "$variable_name" "%s" "$required_flags"
  fi
  export "$variable_name"
}

require_android_linkers() {
  local linker
  for linker in \
    "$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER" \
    "$CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER" \
    "$CARGO_TARGET_I686_LINUX_ANDROID_LINKER" \
    "$CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"; do
    if [[ ! -x "$linker" ]]; then
      echo "missing Android linker: $linker" >&2
      exit 1
    fi
  done
  local cxx
  for cxx in \
    "$CXX_aarch64_linux_android" \
    "$CXX_armv7_linux_androideabi" \
    "$CXX_i686_linux_android" \
    "$CXX_x86_64_linux_android"; do
    if [[ ! -x "$cxx" ]]; then
      echo "missing Android C++ compiler: $cxx" >&2
      exit 1
    fi
  done
  if [[ ! -x "$ANDROID_LLVM_READELF" ]]; then
    echo "missing Android ELF inspector: $ANDROID_LLVM_READELF" >&2
    exit 1
  fi
}

build_target() {
  local target="$1"
  cargo build \
    --locked \
    --manifest-path "$WORKSPACE_ROOT/Cargo.toml" \
    --package xray-ffi \
    --target "$target" \
    $(cargo_profile_args)
}

target_machine() {
  case "$1" in
    aarch64-linux-android) echo "AArch64" ;;
    armv7-linux-androideabi) echo "ARM" ;;
    i686-linux-android) echo "Intel 80386" ;;
    x86_64-linux-android) echo "Advanced Micro Devices X86-64" ;;
    *) echo "" ;;
  esac
}

# Fail fast if boring-sys built BoringSSL for the wrong architecture
# (e.g. with the host C++ compiler): the stale link error at libquiche.so
# only says the objects are "incompatible with aarch64linux", while this
# names the arch actually found. Never fails the build on missing tooling
# or a missing libcrypto.a -- only on a positively identified wrong arch.
verify_boringssl_arch() {
  local target="$1"
  local expected_machine="$2"
  local libcrypto
  libcrypto="$(ls -d "$CARGO_TARGET_DIR/$target/$(profile_dir)/build"/boring-sys-*/out/build/lib/libcrypto.a 2>/dev/null | head -n 1 || true)"
  if [[ -z "$libcrypto" || ! -f "$libcrypto" ]]; then
    echo "warning: libcrypto.a not found for $target, skipping BoringSSL arch check" >&2
    return 0
  fi
  local tmp_dir member machine
  tmp_dir="$(mktemp -d)"
  member="$("$ANDROID_LLVM_AR" t "$libcrypto" 2>/dev/null | head -n 1 || true)"
  if [[ -z "$member" ]]; then
    echo "warning: could not list $libcrypto, skipping BoringSSL arch check" >&2
    rm -rf "$tmp_dir"
    return 0
  fi
  if ! (cd "$tmp_dir" && "$ANDROID_LLVM_AR" x "$libcrypto" "$member" 2>/dev/null); then
    echo "warning: could not extract $member from $libcrypto, skipping BoringSSL arch check" >&2
    rm -rf "$tmp_dir"
    return 0
  fi
  machine="$("$ANDROID_LLVM_READELF" -h "$tmp_dir/$member" 2>/dev/null | awk -F: '/Machine:/ {print $2}' | xargs || true)"
  rm -rf "$tmp_dir"
  if [[ -z "$machine" ]]; then
    echo "warning: could not read arch of $member, skipping BoringSSL arch check" >&2
    return 0
  fi
  if [[ "$machine" != *"$expected_machine"* ]]; then
    echo "BoringSSL libcrypto.a for $target has wrong-arch objects (Machine: $machine, expected $expected_machine): $libcrypto" >&2
    return 1
  fi
  echo "BoringSSL libcrypto.a for $target is $machine (expected $expected_machine)"
}

copy_target_lib() {
  local target="$1"
  local abi="$2"
  local source="$CARGO_TARGET_DIR/$target/$(profile_dir)/$LIB_NAME"
  local dest_dir="$OUT_DIR/jniLibs/$abi"
  mkdir -p "$dest_dir"
  cp "$source" "$dest_dir/$LIB_NAME"
}

verify_elf_alignment() {
  local library="$1"
  local minimum_alignment="0x4000"
  local alignment
  local saw_load_segment=0

  while IFS= read -r alignment; do
    saw_load_segment=1
    if (( alignment < minimum_alignment )); then
      echo "Android library has a LOAD segment aligned below 16 KB: $library ($alignment)" >&2
      exit 1
    fi
  done < <("$ANDROID_LLVM_READELF" -lW "$library" | awk '$1 == "LOAD" { print $NF }')

  if (( saw_load_segment == 0 )); then
    echo "Android library has no ELF LOAD segments: $library" >&2
    exit 1
  fi
}

main() {
  require_command cargo
  require_command awk

  if [[ "$ANDROID_API_LEVEL" != "$PINNED_ANDROID_API_LEVEL" ]]; then
    echo "Android API level must be $PINNED_ANDROID_API_LEVEL to match the library minSdk, got $ANDROID_API_LEVEL" >&2
    exit 1
  fi

  mkdir -p "$CARGO_TARGET_DIR"
  CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd -P)"
  export CARGO_TARGET_DIR

  local toolchain_dir
  toolchain_dir="$(require_android_ndk_toolchain)"
  export_android_toolchain_env "$toolchain_dir"
  require_android_linkers

  mkdir -p "$OUT_DIR"
  local canonical_out_dir
  canonical_out_dir="$(cd "$OUT_DIR" && pwd -P)"
  if [[ -z "$canonical_out_dir" || "$canonical_out_dir" == "/" ]]; then
    echo "refusing unsafe Android output directory: $canonical_out_dir" >&2
    exit 1
  fi
  OUT_DIR="$canonical_out_dir"

  mkdir -p "$OUT_DIR/include"
  cp "$HEADER_DIR/xray_ffi.h" "$OUT_DIR/include/xray_ffi.h"
  rm -rf "$OUT_DIR/jniLibs"

  local entry target abi
  for entry in "${TARGETS[@]}"; do
    IFS=":" read -r target abi <<<"$entry"
    build_target "$target"
    verify_boringssl_arch "$target" "$(target_machine "$target")"
    copy_target_lib "$target" "$abi"
    verify_elf_alignment "$OUT_DIR/jniLibs/$abi/$LIB_NAME"
  done

  echo "$OUT_DIR"
}

main "$@"

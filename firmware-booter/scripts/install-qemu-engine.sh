#!/usr/bin/env bash
# Installs QEMU binaries you built for Android into the Firmware Booter app project.
#
#   scripts/install-qemu-engine.sh <abi> <qemu-system-binary>... [--share <dir>] [--libs <dir>]
#
#   <abi>     arm64-v8a or x86_64: the CPU of the Android device/emulator that will run the app
#   binaries  qemu-system-aarch64 and/or qemu-system-x86_64 (and optionally -arm / -i386) built for that ABI
#   --share   directory with QEMU's data files (bios-256k.bin, vgabios-*.bin, efi-*.rom, keymaps/...) -> app/src/main/assets/qemu-share
#   --libs    directory with extra shared libraries the binaries need (libglib-2.0.so, libpixman-1.so, ...) -> same jniLibs folder
#
# The binaries are renamed lib<name>.so because Android only lets an app execute files from its native library directory.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
abi="${1:-}"; shift || true
case "$abi" in arm64-v8a|x86_64) ;; *) echo "usage: $0 <arm64-v8a|x86_64> <qemu-system-binary>... [--share dir] [--libs dir]" >&2; exit 2;; esac

want_machine() { case "$abi" in arm64-v8a) echo "AArch64";; x86_64) echo "Advanced Micro Devices X86-64";; esac; }

check_elf() {
  local f="$1"
  [ -f "$f" ] || { echo "error: $f does not exist" >&2; exit 1; }
  if command -v readelf >/dev/null; then
    local machine; machine="$(readelf -h "$f" 2>/dev/null | awk -F: '/Machine:/{gsub(/^ +/,"",$2); print $2}')"
    [ "$machine" = "$(want_machine)" ] || { echo "error: $f is built for '$machine', but ABI $abi needs '$(want_machine)'" >&2; exit 1; }
  else
    echo "warning: readelf not found, not checking the architecture of $f" >&2
  fi
}

dest="$root/app/src/main/jniLibs/$abi"
mkdir -p "$dest"
share=""; libs=""; bins=()
while [ $# -gt 0 ]; do
  case "$1" in
    --share) share="$2"; shift 2;;
    --libs) libs="$2"; shift 2;;
    *) bins+=("$1"); shift;;
  esac
done
[ ${#bins[@]} -gt 0 ] || { echo "error: give at least one qemu-system binary" >&2; exit 2; }

for b in "${bins[@]}"; do
  name="$(basename "$b")"
  case "$name" in qemu-system-aarch64|qemu-system-x86_64|qemu-system-arm|qemu-system-i386) ;; *) echo "error: unexpected binary name '$name' (expected qemu-system-aarch64|x86_64|arm|i386)" >&2; exit 1;; esac
  check_elf "$b"
  install -m 0755 "$b" "$dest/lib$name.so"
  echo "installed $dest/lib$name.so"
done

if [ -n "$libs" ]; then
  for l in "$libs"/*.so*; do [ -f "$l" ] || continue; check_elf "$l"; install -m 0755 "$l" "$dest/$(basename "$l")"; echo "installed $dest/$(basename "$l")"; done
fi

if [ -n "$share" ]; then
  [ -d "$share" ] || { echo "error: $share is not a directory" >&2; exit 1; }
  mkdir -p "$root/app/src/main/assets/qemu-share"
  # flatten: the app copies this folder as-is and passes it to QEMU with -L
  find -L "$share" -maxdepth 1 -type f -exec cp -L {} "$root/app/src/main/assets/qemu-share/" \;
  echo "copied $(ls "$root/app/src/main/assets/qemu-share" | wc -l) data files to app/src/main/assets/qemu-share"
fi
echo "Done. Rebuild the app (./gradlew :app:assembleDebug); the engine status is shown under 'About & limits'."

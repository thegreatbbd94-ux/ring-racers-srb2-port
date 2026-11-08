# Supplying the QEMU engine

Firmware Booter launches QEMU as a child process. Android only allows an app to execute files that live in its
**native library directory**, so the emulator executables are packaged as shared-library-named files:

```
app/src/main/jniLibs/arm64-v8a/libqemu-system-aarch64.so      # guests: ARM64 and ARM32
app/src/main/jniLibs/arm64-v8a/libqemu-system-x86_64.so       # guests: x86_64 and x86 (slow on ARM phones)
app/src/main/jniLibs/arm64-v8a/lib<dependency>.so             # glib, pixman, ... if they are not statically linked
app/src/main/assets/qemu-share/                               # QEMU data files (BIOS, VGA ROMs, keymaps) → passed as -L
```

(`x86_64/` instead of `arm64-v8a/` when you develop on an x86_64 Android emulator.)
`libqemu-system-arm.so` / `libqemu-system-i386.so` are optional: 32-bit guests fall back to the 64-bit emulators.

## Requirements for the binaries

* QEMU **8.0 or newer** (the command line uses `-accel tcg,thread=multi`, `virtio-vga,xres=…`, `-object secret` for VNC).
* Built for Android API 26+, ABI = the folder name, with the **VNC server enabled** (`--enable-vnc`) and TCG. KVM is
  not usable from an app. SDL/GTK/OpenGL/audio can all be disabled.
* Everything it dlopens must be next to it in the same `jniLibs/<abi>/` folder (the app sets `LD_LIBRARY_PATH` to it).
* `qemu-share/` needs at least `bios-256k.bin`, `vgabios-stdvga.bin`, `vgabios-virtio.bin`, `kvmvapic.bin`,
  `linuxboot_dma.bin` for x86 guests (ARM `virt` guests need none).
  Distros scatter these over several directories (`/usr/share/qemu`, `/usr/share/seabios`, `/usr/lib/ipxe/qemu`) —
  merge them into one folder.

## Installing

```bash
scripts/install-qemu-engine.sh arm64-v8a /path/to/qemu-system-aarch64 /path/to/qemu-system-x86_64 \
        --libs /path/to/needed/shared/libs --share /path/to/merged/qemu-share
./gradlew :app:assembleDebug
```

The script refuses binaries built for the wrong CPU, renames them to `lib*.so` and copies the data files.
Check **About & limits → QEMU engine** in the app to see which guest architectures were found.

## Building QEMU for Android

This repository does not do that for you and the author has not produced a verified Android build of QEMU here.
Typical routes: cross-compile with the Android NDK (clang, `--cross-prefix`, a meson cross file, static glib/pixman/zlib),
or reuse the build recipes of projects that ship QEMU in Android apps (for example the UTM/Termux/Limbo ecosystem).
Mind QEMU's GPL licence when you distribute an APK containing it (offer the corresponding source).

## Why `targetSdk` is 34

Android 10+ blocks executing files from writable app storage, but allows executing the *native library directory*.
Apps targeting API 35 and above lose even that for non-library executables. Keep `targetSdk` at 34 (or replace the
child-process design with `dlopen`ing QEMU as a library) if you want this to keep working.

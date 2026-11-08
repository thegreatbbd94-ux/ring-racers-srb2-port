# The QEMU engine

Firmware Booter launches QEMU as a child process. Android only lets an app execute files from its **native library
directory**, so the emulator executables are packaged as `lib*.so` files under `app/src/main/jniLibs/<abi>/`.

## Getting it (one command)

```bash
python3 scripts/fetch_qemu_engine.py                  # arm64-v8a: qemu-system-aarch64 + qemu-system-x86_64
python3 scripts/fetch_qemu_engine.py --abi x86_64     # for an x86_64 Android emulator instead
./gradlew :app:assembleDebug
```

The script downloads QEMU 11.x built for Android by the [Termux](https://termux.dev) project, verifies every package's
SHA-256 against the repository index, works out the **exact** shared-library set the executables need by reading their ELF
headers (69 libraries), and installs:

| Output | Content |
|---|---|
| `app/src/main/jniLibs/<abi>/libqemu-system-aarch64.so`, `…-x86_64.so` | the emulators (ARM32 guests use the aarch64 one, x86 guests the x86_64 one) |
| `app/src/main/jniLibs/<abi>/lib*.so` | dependency libraries (glib, pixman, slirp, gnutls, spice, …) |
| `app/src/main/assets/qemu-libs-<abi>.map` | original → packaged names of libraries whose name is versioned |
| `app/src/main/assets/qemu-share/` | BIOS, VGA ROMs, keymaps (passed to QEMU as `-L`) |
| `app/src/main/assets/qemu-licenses.txt` | package list, versions, where the source is |

### Why there is a name map

The executables were linked against names like `libz.so.1`, but Android only extracts files called `lib*.so`. Those
libraries are packaged as `libz_so_1.so`; at start-up the app recreates `libz.so.1 → …/libz_so_1.so` as symlinks in a private
directory that is put on `LD_LIBRARY_PATH`. **The executables are not patched.**

### The one patched string

`libslirp` (QEMU's user-mode networking) reads the host's DNS servers from `/data/data/com.termux/files/usr/etc/resolv.conf`, a
path that cannot exist for this app. The script replaces that string, same length, with `./resolv.conf`. QEMU runs with the VM's
`runtime/` directory as its working directory, and `VmSession` writes the device's current DNS servers there before launch.

## What has and hasn't been verified

* Verified: all ELF files are for the right CPU (aarch64 = e_machine 183), every `DT_NEEDED` entry resolves to a bundled file, a
  system library, or a mapped name; executables are PIE; load segments are 16 KB-aligned; the packages' hashes match.
* **Not verified: running these binaries on Android.** The development machine could not execute arm64 Android code. If Boot
  fails on your device the log screen shows QEMU's own error output.

## Licences

QEMU is GPL-2.0 and the libraries have their own (mostly LGPL/GPL/MIT/BSD) licences. If you distribute an APK containing
them you must offer the corresponding source; `qemu-licenses.txt` lists the packages and the Termux build recipes
(<https://github.com/termux/termux-packages>) that produce them.

## Bringing your own build

Any QEMU ≥ 8 built for Android with VNC and TCG works: `scripts/install-qemu-engine.sh <abi> <qemu-system-…>… [--libs dir] [--share dir]`
(checks the CPU, renames to `lib*.so`, copies data files). Libraries with versioned names need the map file described above.

## Why `targetSdk` is 34

Executing binaries out of the native-library directory is what this design depends on; Android restricts executing app-writable
files from API 29 and keeps tightening around exec at newer target levels. Keep `targetSdk` at 34 unless you re-test Boot.

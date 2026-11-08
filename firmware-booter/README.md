# Firmware Booter

An Android app (Kotlin + Jetpack Compose) that works as a **VM library for Android ROMs and firmware**:
import a firmware file, have it checked carefully, add it as a VM, tweak the VM's hardware, and boot it
inside the app on an embedded QEMU, with the guest screen shown in the app.

> **Read this first — honest limits**
>
> * **QEMU is bundled at build time, not committed.** `scripts/fetch_qemu_engine.py` downloads QEMU 11 for Android
>   (the Termux project's builds, SHA-256-verified) and installs it into the app (≈ 91 MB of libraries, 46 MB APK).
>   The binaries are git-ignored. Without them the app still imports/analyses firmware but *Boot* says "engine not
>   installed". See [`qemu-engine/README.md`](qemu-engine/README.md).
> * **The bundled QEMU has been checked statically, not executed.** All 71 ELF files are aarch64, every dependency
>   resolves, the executables are PIE and 16 KB-aligned — but nothing here could run an arm64 Android binary, so
>   booting on a real phone is untested. The command lines were verified against QEMU 8.2.2 on Linux, not 11.
> * **Generic QEMU is not your phone.** Firmware built for one phone (Samsung/Xiaomi/Pixel/OnePlus, most
>   LineageOS builds…) expects that phone's SoC, device tree and vendor drivers. It will usually panic, hang or
>   bootloop on QEMU's virtual hardware. The analyzer still tells you everything it can about such files, and says
>   so plainly. Images built for PC-like/virtual hardware (Android-x86, BlissOS, some GSIs with a kernel) are the ones
>   with a real chance.
> * **Everything is software-emulated** (Android apps can't use KVM). Expect slow boots, much slower still when the
>   guest CPU differs from the phone's.
> * The Compose UI compiles, passes Android lint and packages into an APK, but **has not been run on a device or
>   emulator by the author** (no KVM / Android emulator was available). Everything below the UI is tested — see
>   "Verification".

## What it does

| Requirement | Where |
|---|---|
| Import zip, tar, tar.md5, tar.gz, OTA, fastboot zip, Samsung AP (plus `payload.bin`, `.img`, `.lz4`, `.gz`, `.iso`) | `analyzer` (`FirmwareAnalyzer`), SAF picker in `app` |
| Detect Android version **1.0 – 16** | `AndroidVersions`, `FirmwareAnalyzer.resolveVersion` (build.prop, OTA metadata, source.properties, boot.img header, ramdisk props, fingerprints, file name — with confidence and an evidence list) |
| 32/64-bit, ABI, kernel architecture | `AbiInfo` (build.prop ABI lists, `lib64`/`app_process64` inside ext4 images, kernel magic of boot.img/kernel files) |
| Partitions: system/boot/vendor/… | file names, `payload.bin` manifest, **LP `super` metadata**, `.new.dat`, updater-script, ext4 probing |
| `payload.bin`, `updater-script`, `build.prop` | `PayloadParser` (hand-written protobuf reader), `UpdaterScript`/`TransferList`, `BuildProps` |
| Checksums & integrity | SHA-256/SHA-1/MD5, Samsung `.tar.md5` trailer, ZIP CRC-32 of every entry, `payload.bin` vs `payload_properties.txt`, user-supplied hash |
| Warnings for anything that can't boot | `BootAssessor` + `Finding`s: incremental OTAs, phone-specific SoCs, goldfish/ranchu images, ancient Android, missing kernel, BL/CP/CSC-only Odin files, corrupt/truncated downloads, host/guest architecture mismatch … |
| Library with unlimited VMs | `VmLibrary` (one self-contained directory per VM) |
| Per-VM settings: name, RAM, cores, storage, resolution, architecture, network | `VmConfig`, `VmPolicy` (limits/validation), `SettingsScreen` |
| Old Androids force 32-bit | `VmPolicy.limitsFor`: Android < 5.0 (API < 21) or 32-bit-only firmware → 32-bit guest only, ≤ 3 GB RAM; < 3.0 → 1 core |
| Boot in-app with embedded QEMU, show the screen | `ImagePreparer` → `QemuCommandBuilder` → `VmSession` (QEMU child process) → `RfbClient` (VNC) → `GuestScreen` |

## Layout

```
analyzer/   pure Kotlin/JVM — the firmware analyzer (no Android APIs). 70 tests.
vmcore/     pure Kotlin/JVM (47 tests) — VM model & policy, QEMU command line, image preparation
            (lz4/sparse/super/payload.bin/sdat), VNC client, library. Tests incl. real-QEMU integration.
app/        Android app: Compose UI, VmSession (process management), foreground service, SAF import.
qemu-engine/  how to supply the QEMU binaries.   scripts/  install helper.
```

### How a boot works

1. **Import** copies the picked file into app storage and runs `FirmwareAnalyzer` (cancellable, with progress).
2. **Add** creates `vms/<id>/{vm.json, report.json, firmware/}` with defaults from `VmPolicy` for that Android version.
3. **Boot** → `ImagePreparer` unpacks only what is needed into `vms/<id>/runtime/` (once, cached): kernel + ramdisk (from
   `boot.img`/`init_boot`/`vendor_boot` or explicit kernel files), one raw image per partition (de-lz4, de-sparse, split `super`,
   unpack full-OTA `payload.bin` with REPLACE/XZ/BZ2 ops, convert `system.new.dat[.br]`), and a sparse user-data disk.
   ISOs are booted as CD-ROM; raw disk images directly.
4. `QemuCommandBuilder` produces the argv (machine `virt`/`q35`/`pc` per architecture and Android version, virtio devices,
   user-mode networking, `-vnc 127.0.0.1:N` protected by a random per-boot password via `-object secret`).
5. `VmSession` starts the binary from the app's native-library directory (the only place Android allows executing files from),
   connects `RfbClient` to the VNC port and draws the framebuffer; touches/keys are sent back as VNC input.
   A foreground service keeps VMs alive in the background.

## Build & test

Requirements: JDK 17+ and the Android SDK (platform 35, build-tools 35.0.0) for the app.

```bash
./gradlew :analyzer:test :vmcore:test     # pure JVM, no Android needed
./gradlew :app:assembleDebug              # needs ANDROID_HOME / local.properties sdk.dir
./gradlew :app:lintDebug
```

`targetSdk` is deliberately 34: executing helper binaries from the native-library directory is the mechanism QEMU relies
on, and Android keeps tightening what apps may execute at higher target levels. Treat raising it as a re-test of Boot.

Get the QEMU engine first (needs `python3` and internet): `python3 scripts/fetch_qemu_engine.py`, then build.

## Verification (what was actually run)

* `:analyzer:test` — format parsers (LZ4 frame/legacy, sparse, tar/pax, ISO9660, boot.img v0–v4, cpio, LP metadata,
  protobuf payload manifest, Edify), a real ext4/ext2 reader tested against images made with `mke2fs`, and end-to-end
  analysis of synthetic Lineage-style, A/B, block-based, incremental, Samsung AP (lz4 → sparse → super → ext4), fastboot
  (nested zip), AOSP-emulator, ISO, corrupt, truncated and unsupported inputs.
* `:vmcore:test` — policy/validation, command line, image preparation (incl. XZ/BZ2 payload ops and sdat conversion),
  VNC client against an in-process fake server (auth, raw/CopyRect/resize, input), library persistence.
* **Real QEMU 8.2.2** (when installed on the build machine): a guest is booted from the generated command line and its
  screen is read through the app's VNC client with the password handshake; a second test starts all seven machine
  profiles (x86_64/x86 modern + legacy, ARM64, ARM32 via both emulators) and checks QEMU accepts every option.
* APK builds, `lintDebug` has no errors.
* **Not verified:** the Compose UI on a device; the bundled Android QEMU actually running on a phone; guest DNS through the patched `libslirp`; booting any real Android firmware.

## Extending

* Add a firmware layout: teach `FirmwareAnalyzer.classify` and `ImagePreparer` about it; add a fixture builder in
  `analyzer/src/testFixtures` and a test.
* Not implemented: EROFS reading, ZSTD/delta payload operations, packing file-based OTAs into an image, snapshots, audio,
  GPU acceleration.

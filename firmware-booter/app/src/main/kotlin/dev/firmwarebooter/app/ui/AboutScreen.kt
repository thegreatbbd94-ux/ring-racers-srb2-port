package dev.firmwarebooter.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.firmwarebooter.app.app

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AboutScreen(onBack: () -> Unit) {
    val engine = LocalContext.current.app.engine
    Scaffold(topBar = { TopAppBar(title = { Text("About & limits") }, navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } }) }) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SectionCard("What works, honestly") {
                Text("Firmware Booter analyses firmware and runs it in QEMU with generic virtual hardware, software-emulated (TCG). Android apps can't use hardware virtualisation (KVM), so every guest is slow, and cross-architecture guests (x86 on an ARM phone) are slower still.")
                Text("• Best chance: Android-x86 / BlissOS / PrimeOS style ISOs and other images built for PC-like hardware.")
                Text("• Possible: generic system images (GSI) that come with a compatible kernel.")
                Text("• Unlikely: ROMs and firmware built for one phone (Samsung, Xiaomi, Pixel, OnePlus, LineageOS builds…). Their kernels, device trees and vendor drivers expect that phone's SoC. They typically panic, hang before the boot animation or bootloop. The analyzer still reads them, so you get version, ABI and partition information, but don't expect a home screen.")
                Text("• Official emulator (ranchu/goldfish) and Cuttlefish images need Google's virtual devices (graphics pipe, sensors) that upstream QEMU doesn't provide.")
                Text("• Android before 4.0 targets goldfish/OMAP boards that modern QEMU doesn't emulate. Only Android-x86 ports of these versions are known to boot.")
            }
            SectionCard("What the analyzer can and can't read") {
                Text("Reads: zip, tar, tar.gz, tar.md5 (Odin), gz, lz4, ISO, payload.bin, raw and sparse images, Android boot images (v0–v4), dynamic-partition (super) metadata, ext4 filesystems (for build.prop and library folders).")
                Text("Cannot read inside: EROFS and F2FS partitions (detected, version taken from other sources), encrypted or vendor-signed containers, 7z/rar/xz archives (extract them first).")
                Text("Can't unpack on-device: incremental OTAs (they need the previous build), file-based OTAs with a system/ folder (no image to boot), payloads that use delta or Zstandard operations.")
                Text("Integrity: SHA-256/SHA-1/MD5 of the file, Samsung .tar.md5 trailer, ZIP CRC-32 of every entry, payload.bin vs payload_properties.txt, plus any hash you paste in.")
            }
            SectionCard("Architecture rules") {
                Text("Android before 5.0 (API 21) has no 64-bit userspace, so those VMs are forced to a 32-bit guest with at most 3 GB of RAM; before 3.0 they also get a single core. The architecture is also tied to the firmware's kernel: an ARM kernel can't run on an x86 emulator.")
            }
            SectionCard("QEMU engine") {
                val ok = engine.supportedArchs()
                Text(if (ok.isEmpty()) "Installed: none. This build contains no QEMU binaries, so VMs cannot be booted yet." else "Installed for: ${ok.joinToString { it.displayName }}")
                Text("Why: QEMU is GPL software that has to be built for Android separately; this repository doesn't include prebuilt binaries. Build QEMU 8+ for Android (arm64-v8a and/or x86_64), name the executables libqemu-system-aarch64.so and libqemu-system-x86_64.so, put them in app/src/main/jniLibs/<abi>/ (with any shared libraries they need), put QEMU's BIOS/ROM files in app/src/main/assets/qemu-share/, and rebuild. Details: qemu-engine/README.md in the repository.")
                Text("The display is QEMU's built-in VNC server on 127.0.0.1 with a random password per boot; the app embeds a VNC client to show the screen.")
            }
            SectionCard("Privacy") { Text("Nothing leaves the device. The INTERNET permission exists only for the guest's optional NAT networking.") }
        }
    }
}

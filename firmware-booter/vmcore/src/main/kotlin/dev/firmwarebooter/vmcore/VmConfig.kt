package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.BootLevel
import dev.firmwarebooter.analyzer.GuestArch
import kotlinx.serialization.Serializable

@Serializable
data class Resolution(val width: Int, val height: Int, val densityDpi: Int) {
    val label: String get() = "${width}×${height} @${densityDpi}dpi"
}

@Serializable
enum class NetworkMode(val label: String, val description: String) {
    NONE("No network", "The guest has no network adapter."),
    NAT("NAT (internet access)", "QEMU user-mode networking. The guest can reach the internet; nothing can reach the guest."),
    NAT_ADB("NAT + ADB forward", "Like NAT, and forwards 127.0.0.1:<port> on this device to the guest's adb (5555)."),
}

/** Pointer to the firmware file a VM was created from, plus a snapshot of what the analyzer found. */
@Serializable
data class FirmwareRef(
    val fileName: String,
    /** Path relative to the VM directory. */
    val relativePath: String,
    val sizeBytes: Long,
    val sha256: String? = null,
    val androidName: String? = null,
    val apiLevel: Int? = null,
    val kindLabel: String? = null,
    val bootLevel: BootLevel? = null,
    val importedAtMillis: Long = 0,
)

@Serializable
data class VmConfig(
    val id: String,
    val name: String,
    val ramMb: Int,
    val cpuCores: Int,
    val storageGb: Int,
    val resolution: Resolution,
    val arch: GuestArch,
    val network: NetworkMode = NetworkMode.NAT,
    val adbHostPort: Int = 5555,
    val firmware: FirmwareRef,
    val createdAtMillis: Long = 0,
    val lastBootMillis: Long? = null,
    val notes: String = "",
)

object Resolutions {
    val presets: List<Resolution> = listOf(
        Resolution(320, 480, 160), Resolution(480, 800, 240), Resolution(720, 1280, 320), Resolution(1080, 1920, 420),
        Resolution(1080, 2400, 420), Resolution(800, 1280, 160), Resolution(1280, 800, 160), Resolution(1920, 1080, 160),
    )

    const val MIN_SIDE = 240
    const val MAX_SIDE = 3840

    /** Phone-ish density guess for custom sizes. */
    fun suggestDensity(w: Int, h: Int): Int {
        val short = minOf(w, h)
        return when {
            short <= 360 -> 160
            short <= 540 -> 240
            short <= 800 -> 320
            short <= 1200 -> 420
            else -> 480
        }
    }
}

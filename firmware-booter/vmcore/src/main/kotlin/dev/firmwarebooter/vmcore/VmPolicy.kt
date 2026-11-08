package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.AndroidVersions
import dev.firmwarebooter.analyzer.FirmwareKind
import dev.firmwarebooter.analyzer.FirmwareReport
import dev.firmwarebooter.analyzer.GuestArch
import dev.firmwarebooter.analyzer.HostCpu
import dev.firmwarebooter.analyzer.KernelArch

/** Facts about the device the emulator runs on, used to cap sliders. */
data class HostInfo(
    val cpu: HostCpu = HostCpu.UNKNOWN,
    val cores: Int = 4,
    val totalRamMb: Long = 0,
    val freeStorageGb: Long = 64,
)

data class VmLimits(
    val allowedArchs: List<GuestArch>,
    /** True when only 32-bit guests are possible (old Android, or 32-bit-only firmware). */
    val forced32: Boolean,
    val forcedReason: String?,
    val minRamMb: Int,
    val recommendedRamMb: Int,
    val maxRamMb: Int,
    val maxCores: Int,
    val recommendedCores: Int,
    val minStorageGb: Int,
    val recommendedStorageGb: Int,
    val maxStorageGb: Int,
)

enum class IssueLevel { ERROR, WARNING }
data class ValidationIssue(val level: IssueLevel, val field: String, val message: String)

/** Rules that turn "what the firmware is" into "what settings are sensible/possible". */
object VmPolicy {
    const val MAX_32BIT_RAM_MB = 3072
    const val ABSOLUTE_MAX_RAM_MB = 16384
    const val MAX_CORES = 8

    fun limitsFor(report: FirmwareReport?, host: HostInfo = HostInfo()): VmLimits {
        val api = report?.android?.apiLevel
        val abi = report?.abi
        val kernel = abi?.kernelArch
        val bits32Reason = when {
            api != null && api < AndroidVersions.FIRST_64BIT_API ->
                "Android ${report?.android?.release ?: api} (API $api) predates 64-bit support, which arrived in Android 5.0."
            abi != null && abi.userspaceBits == 32 && kernel != KernelArch.ARM64 && kernel != KernelArch.X86_64 ->
                "This firmware only contains 32-bit code."
            else -> null
        }

        val primary = abi?.primaryGuest
        val candidates: List<GuestArch> = when {
            bits32Reason != null && primary != null -> listOf(to32(primary))
            primary != null -> listOf(primary)
            bits32Reason != null -> listOf(GuestArch.ARM32, GuestArch.X86)
            else -> listOf(GuestArch.ARM64, GuestArch.X86_64, GuestArch.ARM32, GuestArch.X86)
        }
        val allowed = candidates.distinct()
        val forced32 = allowed.all { it.bits == 32 }

        val (minRam, recRam) = ramNeeds(api)
        val hostRamCap = if (host.totalRamMb > 0) maxOf(minRam, (host.totalRamMb * 0.7).toInt()) else ABSOLUTE_MAX_RAM_MB
        val ramCap = if (forced32) minOf(MAX_32BIT_RAM_MB, hostRamCap) else minOf(ABSOLUTE_MAX_RAM_MB, hostRamCap)
        val maxCores = if (api != null && api < 11) 1 else minOf(MAX_CORES, maxOf(1, host.cores))
        val (minSt, recSt) = when {
            api == null -> 4 to 16
            api <= 19 -> 2 to 4
            api <= 28 -> 4 to 8
            else -> 8 to 16
        }
        val maxSt = minOf(512L, maxOf(minSt.toLong(), host.freeStorageGb - 1)).toInt()
        return VmLimits(
            allowedArchs = allowed, forced32 = forced32, forcedReason = if (forced32) bits32Reason ?: "The firmware's kernel is 32-bit." else null,
            minRamMb = minRam, recommendedRamMb = minOf(recRam, ramCap), maxRamMb = ramCap,
            maxCores = maxCores, recommendedCores = minOf(maxCores, if ((api ?: 28) >= 28) 4 else 2),
            minStorageGb = minSt, recommendedStorageGb = minOf(recSt, maxSt), maxStorageGb = maxSt,
        )
    }

    private fun to32(a: GuestArch) = when (a) { GuestArch.ARM64 -> GuestArch.ARM32; GuestArch.X86_64 -> GuestArch.X86; else -> a }

    /** (minimum, recommended) RAM in MiB for the Android version. */
    fun ramNeeds(api: Int?): Pair<Int, Int> = when {
        api == null -> 1024 to 2048
        api <= 10 -> 192 to 384
        api <= 15 -> 256 to 512
        api <= 19 -> 512 to 1024
        api <= 23 -> 768 to 1536
        api <= 27 -> 1024 to 2048
        api <= 30 -> 1536 to 3072
        api <= 32 -> 2048 to 3072
        else -> 2048 to 4096
    }

    fun defaultResolution(report: FirmwareReport?): Resolution {
        val api = report?.android?.apiLevel
        return when {
            report?.kind == FirmwareKind.ANDROID_X86_ISO || report?.kind == FirmwareKind.ISO_OTHER -> Resolution(1280, 800, 160)
            api != null && api <= 10 -> Resolutions.presets[0]
            api != null && api <= 15 -> Resolutions.presets[1]
            else -> Resolutions.presets[2] // small framebuffers keep software rendering usable
        }
    }

    fun defaults(report: FirmwareReport?, host: HostInfo, id: String, name: String, firmware: FirmwareRef, nowMillis: Long = 0): VmConfig {
        val lim = limitsFor(report, host)
        val arch = report?.boot?.guestArch?.takeIf { it in lim.allowedArchs } ?: lim.allowedArchs.first()
        return VmConfig(
            id = id, name = name, ramMb = lim.recommendedRamMb, cpuCores = lim.recommendedCores, storageGb = lim.recommendedStorageGb,
            resolution = defaultResolution(report), arch = arch, network = NetworkMode.NAT, firmware = firmware, createdAtMillis = nowMillis,
        )
    }

    /** Forces a config into the limits (used when firmware changes or sliders are out of range). */
    fun clamp(c: VmConfig, lim: VmLimits): VmConfig = c.copy(
        arch = if (c.arch in lim.allowedArchs) c.arch else lim.allowedArchs.first(),
        ramMb = c.ramMb.coerceIn(lim.minRamMb, maxOf(lim.minRamMb, lim.maxRamMb)),
        cpuCores = c.cpuCores.coerceIn(1, lim.maxCores),
        storageGb = c.storageGb.coerceIn(lim.minStorageGb, maxOf(lim.minStorageGb, lim.maxStorageGb)),
        resolution = c.resolution.copy(
            width = c.resolution.width.coerceIn(Resolutions.MIN_SIDE, Resolutions.MAX_SIDE),
            height = c.resolution.height.coerceIn(Resolutions.MIN_SIDE, Resolutions.MAX_SIDE),
            densityDpi = c.resolution.densityDpi.coerceIn(80, 640),
        ),
    )

    fun validate(c: VmConfig, lim: VmLimits): List<ValidationIssue> {
        val out = ArrayList<ValidationIssue>()
        fun err(f: String, m: String) = out.add(ValidationIssue(IssueLevel.ERROR, f, m))
        fun warn(f: String, m: String) = out.add(ValidationIssue(IssueLevel.WARNING, f, m))
        if (c.name.isBlank()) err("name", "Give the VM a name.")
        else if (c.name.length > 64) err("name", "Name is longer than 64 characters.")
        else if (c.name.any { it.isISOControl() }) err("name", "Name contains control characters.")
        if (c.arch !in lim.allowedArchs) err("arch", "${c.arch.displayName} can't run this firmware. Allowed: ${lim.allowedArchs.joinToString { it.displayName }}.")
        if (lim.forced32 && c.arch.bits != 32) err("arch", "This firmware needs a 32-bit guest. ${lim.forcedReason ?: ""}".trim())
        if (c.ramMb < lim.minRamMb) err("ram", "At least ${lim.minRamMb} MB of RAM is required for this Android version.")
        else if (c.ramMb < lim.recommendedRamMb) warn("ram", "${lim.recommendedRamMb} MB is recommended; less may cause crashes or very slow boots.")
        if (c.ramMb > lim.maxRamMb) err("ram", "At most ${lim.maxRamMb} MB is possible " + (if (c.arch.bits == 32) "for a 32-bit guest or this device." else "on this device."))
        if (c.cpuCores !in 1..lim.maxCores) err("cpu", "Choose between 1 and ${lim.maxCores} cores.")
        if (c.storageGb < lim.minStorageGb) err("storage", "At least ${lim.minStorageGb} GB is needed.")
        if (c.storageGb > lim.maxStorageGb) err("storage", "Only ${lim.maxStorageGb} GB can be reserved on this device.")
        val r = c.resolution
        if (r.width !in Resolutions.MIN_SIDE..Resolutions.MAX_SIDE || r.height !in Resolutions.MIN_SIDE..Resolutions.MAX_SIDE)
            err("resolution", "Width and height must be between ${Resolutions.MIN_SIDE} and ${Resolutions.MAX_SIDE}.")
        else if (r.width.toLong() * r.height > 1920L * 1200) warn("resolution", "Large screens are very slow with software rendering.")
        if (r.densityDpi !in 80..640) err("resolution", "Density must be between 80 and 640 dpi.")
        if (c.network == NetworkMode.NAT_ADB && c.adbHostPort !in 1024..65535) err("network", "ADB port must be between 1024 and 65535.")
        return out
    }

    fun isValid(c: VmConfig, lim: VmLimits) = validate(c, lim).none { it.level == IssueLevel.ERROR }
}

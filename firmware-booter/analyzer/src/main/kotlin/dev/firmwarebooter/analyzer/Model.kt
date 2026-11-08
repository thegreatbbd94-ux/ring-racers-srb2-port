package dev.firmwarebooter.analyzer

import kotlinx.serialization.Serializable

@Serializable
enum class ContainerType(val label: String) {
    ZIP("ZIP archive"),
    TAR("TAR archive"),
    TAR_MD5("Samsung TAR.MD5 (Odin)"),
    TAR_GZ("TAR + gzip"),
    GZIP("gzip file"),
    LZ4("LZ4 file"),
    ISO9660("ISO 9660 disc image"),
    RAW_IMAGE("Raw/sparse partition image"),
    PAYLOAD_BIN("A/B OTA payload.bin"),
    UNSUPPORTED("Unsupported / unrecognised"),
}

@Serializable
enum class FirmwareKind(val label: String) {
    SAMSUNG_ODIN("Samsung Odin package (AP/BL/CP/CSC)"),
    FASTBOOT_FACTORY("Fastboot / factory image zip"),
    OTA_AB_PAYLOAD("A/B OTA update (payload.bin)"),
    OTA_BLOCK_BASED("Recovery OTA / custom ROM (block-based)"),
    OTA_FILE_BASED("Recovery OTA / custom ROM (file-based)"),
    AOSP_EMULATOR_IMAGE("AOSP emulator system image"),
    ANDROID_X86_ISO("Android-x86 style live/installer ISO"),
    ISO_OTHER("ISO image (not recognised as Android)"),
    GENERIC_SYSTEM_IMAGE("Standalone system image (GSI / dump)"),
    RAW_DISK_IMAGE("Raw disk image"),
    BOOT_IMAGE_ONLY("Boot image only"),
    UNKNOWN("Unknown firmware layout"),
}

@Serializable
enum class Severity { INFO, WARNING, BLOCKER }

@Serializable
enum class FindingCode {
    UNSUPPORTED_CONTAINER, CORRUPT_ARCHIVE, CHECKSUM_MISMATCH, CHECKSUM_OK, CHECKSUM_UNVERIFIED,
    NO_SYSTEM_IMAGE, NO_BOOT_IMAGE, ONLY_BOOTLOADER_FILES,
    PAYLOAD_BIN_NEEDS_EXTRACTION, PAYLOAD_INCREMENTAL, BLOCK_OTA_NEEDS_CONVERSION, OTA_INCREMENTAL, OTA_PARTIAL,
    PHONE_SPECIFIC_HARDWARE, VENDOR_KERNEL, VERITY_AVB, SPARSE_NEEDS_CONVERSION, EROFS_NOT_READABLE,
    VERSION_UNKNOWN, VERSION_CONFLICT, VERSION_ANCIENT, ARCH_UNKNOWN, ARCH_32BIT_ONLY, ARCH_MIPS_OR_OTHER,
    ARCH_HOST_MISMATCH, ARCH_KERNEL_USERSPACE_MISMATCH, MULTIPLE_PACKAGES_NEEDED, SAMSUNG_EXTRA_FILES,
    EMULATOR_GRAPHICS, FASTBOOT_NESTED, ENCRYPTED_OR_SIGNED, TRUNCATED, DEEP_CHECK_SKIPPED, IMAGE_TOO_LARGE_TO_INSPECT,
    DEVICE_TARGETED, BOOT_STRATEGY, GENERAL_LIMIT,
}

@Serializable
data class Finding(val code: FindingCode, val severity: Severity, val message: String, val detail: String? = null)

@Serializable
enum class CpuFamily { ARM, X86, MIPS, RISCV }

@Serializable
enum class Abi(val id: String, val bits: Int, val family: CpuFamily) {
    ARMEABI("armeabi", 32, CpuFamily.ARM),
    ARMEABI_V7A("armeabi-v7a", 32, CpuFamily.ARM),
    ARM64_V8A("arm64-v8a", 64, CpuFamily.ARM),
    X86("x86", 32, CpuFamily.X86),
    X86_64("x86_64", 64, CpuFamily.X86),
    MIPS("mips", 32, CpuFamily.MIPS),
    MIPS64("mips64", 64, CpuFamily.MIPS),
    RISCV64("riscv64", 64, CpuFamily.RISCV);

    val guestArch: GuestArch?
        get() = when (this) {
            ARMEABI, ARMEABI_V7A -> GuestArch.ARM32
            ARM64_V8A -> GuestArch.ARM64
            X86 -> GuestArch.X86
            X86_64 -> GuestArch.X86_64
            else -> null
        }

    companion object {
        fun parse(id: String): Abi? = entries.firstOrNull { it.id.equals(id.trim(), ignoreCase = true) }
            ?: when (id.trim().lowercase()) {
                "arm", "armv7", "armv7l", "arm32" -> ARMEABI_V7A
                "aarch64", "arm64", "armv8", "arm64-v8a" -> ARM64_V8A
                "i386", "i686", "ia32", "x86_32" -> X86
                "amd64", "x64", "x86-64" -> X86_64
                else -> null
            }
    }
}

/** CPU architectures the embedded QEMU can emulate for a guest. */
@Serializable
enum class GuestArch(val displayName: String, val bits: Int, val family: CpuFamily, val qemuBinary: String) {
    ARM32("ARM 32-bit (ARMv7)", 32, CpuFamily.ARM, "qemu-system-arm"),
    ARM64("ARM 64-bit (AArch64)", 64, CpuFamily.ARM, "qemu-system-aarch64"),
    X86("x86 32-bit", 32, CpuFamily.X86, "qemu-system-i386"),
    X86_64("x86-64", 64, CpuFamily.X86, "qemu-system-x86_64"),
}

@Serializable
enum class PartitionRole(val essentialForBoot: Boolean = false) {
    SYSTEM(true), VENDOR, PRODUCT, SYSTEM_EXT, ODM, BOOT(true), INIT_BOOT, VENDOR_BOOT, RECOVERY, DTBO, VBMETA,
    USERDATA, CACHE, SUPER(true), KERNEL, RAMDISK, BOOTLOADER, MODEM, RADIO, OTHER,
}

@Serializable
data class PartitionInfo(
    val name: String,
    val role: PartitionRole,
    /** Where we learned about it, e.g. "system.img.lz4", "payload.bin manifest", "super LP metadata". */
    val source: String,
    val sizeBytes: Long? = null,
    /** Filesystem / image format when known: ext4, erofs, f2fs, sparse ext4, raw, … */
    val format: String? = null,
)

@Serializable
enum class Confidence { HIGH, MEDIUM, LOW }

@Serializable
data class VersionEvidence(val source: String, val apiLevel: Int?, val release: String?, val confidence: Confidence)

@Serializable
data class AndroidVersionInfo(
    val apiLevel: Int?,
    val release: String?,
    val displayName: String,
    val confidence: Confidence,
    val basedOn: String,
    val evidence: List<VersionEvidence>,
)

@Serializable
enum class KernelArch { ARM32, ARM64, X86, X86_64, MIPS, UNKNOWN }

@Serializable
data class AbiInfo(
    /** ABIs the userspace declares (from build.prop) or implies (lib64, kernel, file names). */
    val abis: List<Abi> = emptyList(),
    /** 32 = userspace is 32-bit only; 64 = 64-bit userspace present; null = unknown. */
    val userspaceBits: Int? = null,
    val kernelArch: KernelArch? = null,
    val has32BitLibs: Boolean? = null,
    val has64BitLibs: Boolean? = null,
    val evidence: List<String> = emptyList(),
) {
    /** The best QEMU guest architecture for this firmware, if one can be determined. */
    val primaryGuest: GuestArch?
        get() {
            // The kernel decides which QEMU system emulator can run the image at all.
            when (kernelArch) {
                KernelArch.ARM32 -> return GuestArch.ARM32
                KernelArch.ARM64 -> return GuestArch.ARM64
                KernelArch.X86 -> return GuestArch.X86
                KernelArch.X86_64 -> return GuestArch.X86_64
                else -> {}
            }
            val fromAbi = abis.mapNotNull { it.guestArch }
            if (fromAbi.isNotEmpty()) {
                return if (userspaceBits == 32) fromAbi.firstOrNull { it.bits == 32 } ?: fromAbi.first()
                else fromAbi.maxByOrNull { it.bits }
            }
            return when (kernelArch) {
                KernelArch.ARM32 -> GuestArch.ARM32
                KernelArch.ARM64 -> GuestArch.ARM64
                KernelArch.X86 -> GuestArch.X86
                KernelArch.X86_64 -> GuestArch.X86_64
                else -> null
            }
        }
}

@Serializable
data class DeviceInfo(
    val brand: String? = null,
    val manufacturer: String? = null,
    val model: String? = null,
    val device: String? = null,
    val board: String? = null,
    val platform: String? = null,
    val hardware: String? = null,
    val fingerprint: String? = null,
    val buildId: String? = null,
    val displayId: String? = null,
    val securityPatch: String? = null,
    val romHint: String? = null,
    val socFamily: SocFamily? = null,
)

@Serializable
enum class SocFamily(val label: String, val genericFriendly: Boolean = false) {
    QUALCOMM("Qualcomm Snapdragon"), EXYNOS("Samsung Exynos"), MEDIATEK("MediaTek"), HISILICON("HiSilicon Kirin"),
    UNISOC("Unisoc/Spreadtrum"), TEGRA("NVIDIA Tegra"), TENSOR("Google Tensor"), ROCKCHIP("Rockchip"),
    TI_OMAP("TI OMAP"), INTEL("Intel Atom / x86 PC", true), EMULATOR("Android emulator / virtual hardware", true),
    GENERIC("Generic / GSI", true), OTHER("Other SoC"),
}

@Serializable
data class BootImageInfo(
    val source: String,
    val headerVersion: Int,
    val kernelSize: Long,
    val ramdiskSize: Long,
    val pageSize: Int,
    val osVersion: String? = null,
    val osApiLevel: Int? = null,
    val patchLevel: String? = null,
    val cmdline: String = "",
    val kernelArch: KernelArch? = null,
    val kernelCompression: String? = null,
    val ramdiskCompression: String? = null,
    val ramdiskProps: Map<String, String> = emptyMap(),
    val ramdiskHints: List<String> = emptyList(),
    val offsetKernel: Long = 0,
    val offsetRamdisk: Long = 0,
)

@Serializable
data class PayloadPartition(
    val name: String,
    val sizeBytes: Long?,
    val isIncremental: Boolean,
    val operations: Int,
)

@Serializable
data class PayloadInfo(
    val formatVersion: Long,
    val manifestSize: Long,
    val blockSize: Long,
    val minorVersion: Long,
    val isIncremental: Boolean,
    val isPartial: Boolean,
    val securityPatchLevel: String?,
    val maxTimestamp: Long?,
    val partitions: List<PayloadPartition>,
    val dynamicPartitions: List<String>,
    val operationTypes: Map<String, Int> = emptyMap(),
    val vabc: Boolean = false,
)

@Serializable
data class UpdaterScriptInfo(
    val path: String,
    val lineCount: Int,
    val assertedDevices: List<String>,
    val targetFingerprint: String?,
    val sourceFingerprints: List<String>,
    val partitionsTouched: List<String>,
    val usesBlockImageUpdate: Boolean,
    val usesApplyPatch: Boolean,
    val isIncremental: Boolean,
    val banner: List<String>,
)

@Serializable
enum class CheckStatus { OK, MISMATCH, NOT_VERIFIED, SKIPPED }

@Serializable
data class CheckResult(
    val name: String,
    val algorithm: String,
    val expected: String?,
    val actual: String?,
    val status: CheckStatus,
    val detail: String? = null,
)

@Serializable
data class FileDigests(val md5: String, val sha1: String, val sha256: String)

@Serializable
enum class BootLevel(val label: String) {
    LIKELY("Likely to boot"),
    POSSIBLE("Might boot (experimental)"),
    UNLIKELY("Unlikely to boot"),
    IMPOSSIBLE("Cannot boot"),
}

@Serializable
enum class BootStrategy(val label: String) {
    ISO_CDROM("Boot ISO as CD-ROM"),
    DISK_IMAGE("Boot raw disk image"),
    KERNEL_DIRECT("Direct kernel boot (kernel + ramdisk + partition images)"),
    NONE("No bootable layout found"),
}

@Serializable
data class BootAssessment(
    val level: BootLevel,
    val strategy: BootStrategy,
    val guestArch: GuestArch?,
    val summary: String,
    val reasons: List<String>,
)

@Serializable
data class FirmwareReport(
    val fileName: String,
    val fileSize: Long,
    val container: ContainerType,
    val kind: FirmwareKind,
    val entryCount: Int,
    val android: AndroidVersionInfo?,
    val abi: AbiInfo,
    val device: DeviceInfo,
    val partitions: List<PartitionInfo>,
    val bootImages: List<BootImageInfo>,
    val payload: PayloadInfo?,
    val updaterScript: UpdaterScriptInfo?,
    val otaMetadata: Map<String, String>,
    val buildProps: Map<String, String>,
    val digests: FileDigests?,
    val checks: List<CheckResult>,
    val findings: List<Finding>,
    val boot: BootAssessment,
    /** Key archive entries for display / debugging (capped). */
    val notableFiles: List<String> = emptyList(),
) {
    val hasBlockers: Boolean get() = findings.any { it.severity == Severity.BLOCKER }
    val warnings: List<Finding> get() = findings.filter { it.severity != Severity.INFO }
}

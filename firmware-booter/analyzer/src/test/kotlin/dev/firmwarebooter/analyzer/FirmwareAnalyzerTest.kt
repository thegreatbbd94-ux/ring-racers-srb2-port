package dev.firmwarebooter.analyzer

import kotlinx.serialization.json.Json
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FirmwareAnalyzerTest {
    private val dir: File = java.nio.file.Files.createTempDirectory("fwtest").toFile().also { it.deleteOnExit() }
    private val ext4 get() = Fx.resource("fx-ext4.img.gz")

    private fun analyze(name: String, data: ByteArray, opts: AnalyzerOptions = AnalyzerOptions(workDir = dir)): FirmwareReport {
        val f = File(dir, name); f.writeBytes(data)
        return FirmwareAnalyzer(opts.copy(workDir = dir)).analyze(f)
    }

    private fun FirmwareReport.has(code: FindingCode) = findings.any { it.code == code }
    private fun FirmwareReport.sev(code: FindingCode) = findings.first { it.code == code }.severity

    private fun qcomBoot(os: Long = Fx.osVersion(7, 1, 2, 2018, 1), kernel: ByteArray = Fx.arm32Kernel) = Fx.bootImage(
        0, kernel,
        Fx.gzip(Fx.cpioNewc("default.prop" to Fx.b("ro.hardware=qcom\n"), "init.qcom.rc" to Fx.b("#"))),
        os, "console=ttyHSL0 androidboot.hardware=qcom",
    )

    @Test fun lineageStyleFileBasedOta_isDetectedAsPhoneSpecific32Bit() {
        val buildProp = """
            ro.build.version.sdk=25
            ro.build.version.release=7.1.2
            ro.lineage.version=14.1-20180101-NIGHTLY-bacon
            ro.product.cpu.abilist=armeabi-v7a,armeabi
            ro.product.cpu.abi=armeabi-v7a
            ro.product.device=bacon
            ro.product.brand=oneplus
            ro.board.platform=msm8974
        """.trimIndent()
        val zip = Fx.zip(
            "META-INF/com/google/android/updater-script" to Fx.b("""assert(getprop("ro.product.device") == "bacon");
                mount("ext4","EMMC","/dev/block/platform/msm_sdcc.1/by-name/system","/system");
                package_extract_dir("system", "/system");
                package_extract_file("boot.img", "/dev/block/platform/msm_sdcc.1/by-name/boot");"""),
            "system/build.prop" to Fx.b(buildProp), "system/lib/libc.so" to ByteArray(100), "boot.img" to qcomBoot(),
        )
        val r = analyze("lineage-14.1-20180101-nightly-bacon-signed.zip", zip)
        assertEquals(ContainerType.ZIP, r.container); assertEquals(FirmwareKind.OTA_FILE_BASED, r.kind)
        assertEquals(25, r.android!!.apiLevel); assertEquals(Confidence.HIGH, r.android!!.confidence); assertEquals("7.1.2", r.android!!.release)
        assertEquals(32, r.abi.userspaceBits); assertEquals(GuestArch.ARM32, r.abi.primaryGuest); assertEquals(KernelArch.ARM32, r.abi.kernelArch)
        assertEquals("bacon", r.device.device); assertEquals(SocFamily.QUALCOMM, r.device.socFamily); assertEquals("LineageOS 14.1-20180101-NIGHTLY-bacon", r.device.romHint)
        assertEquals(BootLevel.UNLIKELY, r.boot.level); assertTrue(r.has(FindingCode.PHONE_SPECIFIC_HARDWARE))
        assertTrue(r.partitions.any { it.role == PartitionRole.SYSTEM }); assertTrue(r.partitions.any { it.role == PartitionRole.BOOT })
        assertEquals(1, r.bootImages.size); assertEquals(25, r.bootImages[0].osApiLevel)
        assertNotNull(r.digests); assertEquals(64, r.digests!!.sha256.length)
        assertNotNull(r.updaterScript); assertTrue(r.checks.any { it.name.contains("ZIP") && it.status == CheckStatus.OK })
    }

    @Test fun ancientAndroidIsForced32BitAndFlagged() {
        val zip = Fx.zip(
            "META-INF/com/google/android/updater-script" to Fx.b("""package_extract_dir("system", "/system");"""),
            "system/build.prop" to Fx.b("ro.build.version.sdk=10\nro.build.version.release=2.3.7\nro.product.cpu.abi=armeabi\nro.product.device=passion\nro.board.platform=qsd8k"),
            "boot.img" to Fx.bootImage(0, Fx.arm32Kernel, os = Fx.osVersion(2, 3, 7, 2012, 1)),
        )
        val r = analyze("cm-7.2.0-passion.zip", zip)
        assertEquals(10, r.android!!.apiLevel); assertEquals("2.3.7", r.android!!.release)
        assertEquals(32, r.abi.userspaceBits); assertTrue(r.abi.abis.all { it.bits == 32 })
        assertTrue(r.has(FindingCode.VERSION_ANCIENT)); assertEquals(BootLevel.UNLIKELY, r.boot.level)
    }

    @Test fun fullAbOtaWithVerifiedPayloadHash() {
        val payload = Fx.payloadBin(listOf(Triple("boot", 100L, false), Triple("system", 3_000_000L, false), Triple("vendor", 1L, false)), dynamic = listOf("system", "vendor"))
        val hash = Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(payload))
        val zip = Fx.zip(
            "payload.bin" to payload, "payload_properties.txt" to Fx.b("FILE_HASH=$hash\nFILE_SIZE=${payload.size}\n"),
            "META-INF/com/android/metadata" to Fx.b("ota-type=AB\npost-sdk-level=34\npost-build=google/oriole/oriole:14/AP1A.240305.019/11445699:user/release-keys\npre-device=oriole\npost-security-patch-level=2024-03-05\n"),
            "META-INF/com/google/android/update-binary" to ByteArray(10),
        )
        val r = analyze("oriole-ota-ap1a.zip", zip)
        assertEquals(FirmwareKind.OTA_AB_PAYLOAD, r.kind); assertEquals(34, r.android!!.apiLevel)
        assertEquals(listOf("boot", "system", "vendor"), r.payload!!.partitions.map { it.name })
        assertTrue(r.checks.any { it.name.startsWith("payload.bin") && it.status == CheckStatus.OK })
        assertTrue(r.has(FindingCode.PAYLOAD_BIN_NEEDS_EXTRACTION)); assertFalse(r.has(FindingCode.PAYLOAD_INCREMENTAL))
        assertEquals("oriole", r.device.device); assertEquals("2024-03-05", r.device.securityPatch)
        assertTrue(r.partitions.any { it.name == "system" && it.source.contains("payload") })
    }

    @Test fun incrementalOtaCannotBoot() {
        val payload = Fx.payloadBin(listOf(Triple("system", 3_000_000L, true)), minor = 7)
        val r = analyze("inc.zip", Fx.zip("payload.bin" to payload, "META-INF/com/android/metadata" to Fx.b("ota-type=AB\npre-build=google/x/x:13/A/1:user/release-keys\npost-sdk-level=34\n")))
        assertTrue(r.has(FindingCode.PAYLOAD_INCREMENTAL)); assertEquals(Severity.BLOCKER, r.sev(FindingCode.PAYLOAD_INCREMENTAL))
        assertEquals(BootLevel.IMPOSSIBLE, r.boot.level); assertTrue(r.hasBlockers)
    }

    @Test fun payloadHashMismatchIsBlocker() {
        val payload = Fx.payloadBin(listOf(Triple("system", 1L, false)))
        val r = analyze("bad.zip", Fx.zip("payload.bin" to payload, "payload_properties.txt" to Fx.b("FILE_HASH=${Base64.getEncoder().encodeToString(ByteArray(32))}\n")))
        assertTrue(r.has(FindingCode.CHECKSUM_MISMATCH)); assertEquals(BootLevel.IMPOSSIBLE, r.boot.level)
    }

    @Test fun blockBasedOtaNeedsConversion() {
        val script = """assert(getprop("ro.product.device") == "x");
            block_image_update("/dev/block/bootdevice/by-name/system", package_extract_file("system.transfer.list"), "system.new.dat.br", "system.patch.dat");
            package_extract_file("boot.img", "/dev/block/bootdevice/by-name/boot");"""
        val r = analyze("rom.zip", Fx.zip(
            "META-INF/com/google/android/updater-script" to Fx.b(script), "system.new.dat.br" to ByteArray(500), "system.patch.dat" to ByteArray(0),
            "system.transfer.list" to Fx.b("4\n100\n0\n0\nnew 2,0,100\n"), "boot.img" to qcomBoot(Fx.osVersion(10, 0, 0, 2020, 5), Fx.arm64Kernel),
            "META-INF/com/android/metadata" to Fx.b("post-sdk-level=29\n"),
        ))
        assertEquals(FirmwareKind.OTA_BLOCK_BASED, r.kind); assertTrue(r.has(FindingCode.BLOCK_OTA_NEEDS_CONVERSION))
        assertFalse(r.has(FindingCode.OTA_INCREMENTAL)); assertEquals(29, r.android!!.apiLevel)
        assertTrue(r.partitions.any { it.name == "system" && it.format!!.contains(".new.dat") })
        assertEquals(KernelArch.ARM64, r.abi.kernelArch)
    }

    @Test fun incrementalBlockOtaIsRejected() {
        val script = """assert(file_getprop("/system/build.prop", "ro.build.fingerprint") == "a/b/c:9/X/1:user/release-keys");
            block_image_verify("/dev/block/by-name/system", package_extract_file("system.transfer.list"), "system.new.dat", "system.patch.dat");
            block_image_update("/dev/block/by-name/system", package_extract_file("system.transfer.list"), "system.new.dat", "system.patch.dat");"""
        val r = analyze("inc2.zip", Fx.zip("META-INF/com/google/android/updater-script" to Fx.b(script), "system.new.dat" to ByteArray(10),
            "system.patch.dat" to ByteArray(10), "system.transfer.list" to Fx.b("4\n10\n0\n0\nstash a 2,0,1\nbsdiff 0 5 1 2 3 4 5\n")))
        assertTrue(r.has(FindingCode.OTA_INCREMENTAL)); assertEquals(BootLevel.IMPOSSIBLE, r.boot.level)
    }

    // ---- Samsung ----
    private fun samsungAp(corrupt: Boolean = false): ByteArray {
        val boot = Fx.bootImage(4, Fx.arm64Kernel, Fx.gzip(Fx.cpioNewc("init.rc" to Fx.b("#"))), Fx.osVersion(13, 0, 0, 2023, 9), "androidboot.hardware=qcom")
        val sup = Fx.lpSuper(listOf("system_a" to ext4, "vendor_a" to ByteArray(8192)))
        return Fx.tarMd5("AP_S901BXXU1.tar", "boot.img.lz4" to Fx.lz4Frame(boot), "super.img.lz4" to Fx.lz4Frame(Fx.sparseOf(sup)),
            "vbmeta.img.lz4" to Fx.lz4Frame(Fx.b("AVB0") + ByteArray(100)), "meta-data/fota.zip" to ByteArray(20), corrupt = corrupt)
    }

    @Test fun samsungApPackageIsReadThroughLz4SparseAndSuper() {
        val r = analyze("AP_S901BXXU1AVA1_CL1234.tar.md5", samsungAp())
        assertEquals(ContainerType.TAR_MD5, r.container); assertEquals(FirmwareKind.SAMSUNG_ODIN, r.kind)
        assertTrue(r.checks.any { it.name.contains("tar.md5") && it.status == CheckStatus.OK })
        assertEquals(33, r.android!!.apiLevel); assertEquals(Confidence.HIGH, r.android!!.confidence)
        assertEquals(64, r.abi.userspaceBits); assertEquals(GuestArch.ARM64, r.abi.primaryGuest)
        val names = r.partitions.map { it.name }
        assertTrue("system" in names && "vendor" in names && "boot" in names && "vbmeta" in names, names.toString())
        assertTrue(r.partitions.first { it.name == "system" }.source.contains("LP"))
        assertEquals("13.0.0", r.bootImages.single().osVersion)
        assertEquals(SocFamily.QUALCOMM, r.device.socFamily); assertEquals(BootLevel.UNLIKELY, r.boot.level)
        assertTrue(r.has(FindingCode.VERITY_AVB))
    }

    @Test fun corruptTarMd5IsAnIntegrityBlocker() {
        val r = analyze("AP_corrupt.tar.md5", samsungAp(corrupt = true))
        assertTrue(r.checks.any { it.status == CheckStatus.MISMATCH }); assertTrue(r.has(FindingCode.CHECKSUM_MISMATCH))
        assertEquals(BootLevel.IMPOSSIBLE, r.boot.level)
    }

    @Test fun samsungBootloaderOnlyPackageNeedsTheApFile() {
        val r = analyze("BL_S901BXXU1.tar.md5", Fx.tarMd5("BL.tar", "sboot.bin.lz4" to Fx.lz4Frame(ByteArray(100)), "param.bin.lz4" to Fx.lz4Frame(ByteArray(100))))
        assertEquals(FirmwareKind.SAMSUNG_ODIN, r.kind); assertTrue(r.has(FindingCode.MULTIPLE_PACKAGES_NEEDED)); assertEquals(BootLevel.IMPOSSIBLE, r.boot.level)
    }

    // ---- x86 ISOs and raw images ----
    @Test fun androidX86IsoIsTheBestCase() {
        val r = analyze("android-x86_64-9.0-r2.iso", Fx.iso("Android-x86", listOf("KERNEL", "INITRD.IMG", "SYSTEM.SFS")), AnalyzerOptions(hostCpu = HostCpu.ARM64))
        assertEquals(ContainerType.ISO9660, r.container); assertEquals(FirmwareKind.ANDROID_X86_ISO, r.kind)
        assertEquals(28, r.android!!.apiLevel); assertEquals(Confidence.LOW, r.android!!.confidence)
        assertEquals(GuestArch.X86_64, r.boot.guestArch); assertEquals(BootStrategy.ISO_CDROM, r.boot.strategy); assertEquals(BootLevel.LIKELY, r.boot.level)
        assertTrue(r.has(FindingCode.ARCH_HOST_MISMATCH), "ARM host + x86 guest must warn about slowness")
    }

    @Test fun oldAndroidX86IsoUses32Bit() {
        val r = analyze("android-x86-4.4-r5.iso", Fx.iso("Android-x86", listOf("KERNEL")))
        assertEquals(19, r.android!!.apiLevel); assertEquals(GuestArch.X86, r.boot.guestArch); assertEquals(32, r.abi.userspaceBits)
    }

    @Test fun rawSparseSystemImageGsi() {
        val r = analyze("system-arm64-ab.img", Fx.sparseOf(ext4))
        assertEquals(ContainerType.RAW_IMAGE, r.container); assertEquals(FirmwareKind.GENERIC_SYSTEM_IMAGE, r.kind)
        assertEquals(33, r.android!!.apiLevel); assertEquals(64, r.abi.userspaceBits); assertEquals(GuestArch.ARM64, r.abi.primaryGuest)
        assertEquals(BootStrategy.NONE, r.boot.strategy); assertTrue(r.boot.level >= BootLevel.UNLIKELY)
    }

    @Test fun bootImageAloneCannotRunAndroid() {
        val r = analyze("boot.img", Fx.bootImage(4, Fx.arm64Kernel, os = Fx.osVersion(14, 0, 0, 2024, 1)))
        assertEquals(FirmwareKind.BOOT_IMAGE_ONLY, r.kind); assertEquals(34, r.android!!.apiLevel); assertEquals(BootLevel.IMPOSSIBLE, r.boot.level)
    }

    // ---- factory / emulator ----
    @Test fun fastbootFactoryZipWithNestedImageZip() {
        val inner = Fx.zip("system.img" to Fx.sparseOf(ext4), "boot.img" to Fx.bootImage(4, Fx.arm64Kernel, os = Fx.osVersion(13, 0, 0, 2023, 9)),
            "vendor.img" to ByteArray(4096), "android-info.txt" to Fx.b("require board=oriole\nrequire version-bootloader=abc\n"), "vbmeta.img" to Fx.b("AVB0"))
        val outer = Fx.zip("flash-all.sh" to Fx.b("fastboot flash"), "bootloader-oriole-1.0.img" to ByteArray(10), "radio-oriole-1.0.img" to ByteArray(10), "image-oriole-tq3a.zip" to inner)
        val r = analyze("oriole-factory.zip", outer)
        assertEquals(FirmwareKind.FASTBOOT_FACTORY, r.kind); assertTrue(r.has(FindingCode.FASTBOOT_NESTED))
        assertEquals(33, r.android!!.apiLevel); assertTrue(r.partitions.any { it.role == PartitionRole.BOOTLOADER }); assertTrue(r.partitions.any { it.name == "system" })
    }

    @Test fun aospEmulatorImageGetsGoldfishWarning() {
        val r = analyze("x86_64-34_r02.zip", Fx.zip(
            "x86_64/kernel-ranchu" to Fx.x8664Kernel, "x86_64/ramdisk.img" to Fx.gzip(Fx.cpioNewc("init" to Fx.b("x"))), "x86_64/system.img" to Fx.sparseOf(ext4),
            "x86_64/vendor.img" to ByteArray(4096), "source.properties" to Fx.b("AndroidVersion.ApiLevel=34\nSystemImage.Abi=x86_64\nSystemImage.TagId=google_apis\n")))
        assertEquals(FirmwareKind.AOSP_EMULATOR_IMAGE, r.kind); assertEquals(GuestArch.X86_64, r.abi.primaryGuest)
        assertEquals(SocFamily.EMULATOR, r.device.socFamily); assertEquals(BootLevel.UNLIKELY, r.boot.level); assertTrue(r.has(FindingCode.EMULATOR_GRAPHICS))
        assertEquals(34, r.android!!.apiLevel) // source.properties wins over the 33 inside the image
    }

    // ---- failure modes ----
    @Test fun truncatedZipIsCorrupt() {
        val full = Fx.zip("system/build.prop" to Fx.b("ro.build.version.sdk=30"), "boot.img" to ByteArray(50_000) { (it * 7).toByte() })
        val r = analyze("cut.zip", full.copyOf(full.size / 2))
        assertTrue(r.has(FindingCode.CORRUPT_ARCHIVE)); assertEquals(BootLevel.IMPOSSIBLE, r.boot.level)
    }

    @Test fun flippedByteInsideStoredEntryFailsCrc() {
        val data = ByteArray(20_000) { 5 }
        val zip = Fx.zip("system/build.prop" to Fx.b("ro.build.version.sdk=30"), "blob.bin" to data, stored = true)
        var idx = 0
        while (!(0 until 50).all { zip[idx + it] == 5.toByte() }) idx++ // start of the stored blob
        zip[idx + 1000] = 9
        val r = analyze("flip.zip", zip)
        assertTrue(r.has(FindingCode.CORRUPT_ARCHIVE)); assertTrue(r.checks.any { it.status == CheckStatus.MISMATCH })
        val quick = analyze("flip.zip", zip, AnalyzerOptions(deepVerify = false, workDir = dir))
        assertFalse(quick.has(FindingCode.CORRUPT_ARCHIVE)); assertTrue(quick.has(FindingCode.DEEP_CHECK_SKIPPED))
    }

    @Test fun unsupportedContainersExplainThemselves() {
        val r = analyze("rom.7z", byteArrayOf('7'.code.toByte(), 'z'.code.toByte(), 0xBC.toByte(), 0xAF.toByte(), 0x27, 0x1C) + ByteArray(100))
        assertEquals(ContainerType.UNSUPPORTED, r.container); assertTrue(r.has(FindingCode.UNSUPPORTED_CONTAINER)); assertEquals(BootLevel.IMPOSSIBLE, r.boot.level)
        assertEquals(ContainerType.UNSUPPORTED, analyze("notes.txt", Fx.b("hello world, not firmware")).container)
    }

    @Test fun userSuppliedChecksumIsVerified() {
        val zip = Fx.zip("system/build.prop" to Fx.b("ro.build.version.sdk=30"))
        val good = analyze("c.zip", zip, AnalyzerOptions(expectedChecksum = Fx.sha256Hex(zip).uppercase(), workDir = dir))
        assertTrue(good.checks.any { it.name.startsWith("User") && it.status == CheckStatus.OK })
        val md5 = analyze("c.zip", zip, AnalyzerOptions(expectedChecksum = Fx.md5Hex(zip), workDir = dir))
        assertTrue(md5.checks.any { it.algorithm == "MD5" && it.status == CheckStatus.OK })
        val bad = analyze("c.zip", zip, AnalyzerOptions(expectedChecksum = "0".repeat(64), workDir = dir))
        assertTrue(bad.has(FindingCode.CHECKSUM_MISMATCH)); assertEquals(BootLevel.IMPOSSIBLE, bad.boot.level)
    }

    @Test fun versionConflictBetweenSourcesIsReported() {
        val zip = Fx.zip("system/build.prop" to Fx.b("ro.build.version.sdk=33\nro.product.cpu.abilist=arm64-v8a"),
            "META-INF/com/android/metadata" to Fx.b("post-sdk-level=28\n"), "boot.img" to Fx.bootImage(0, Fx.arm64Kernel))
        val r = analyze("conflict.zip", zip)
        assertTrue(r.has(FindingCode.VERSION_CONFLICT)); assertEquals(28, r.android!!.apiLevel, "package metadata outranks an embedded build.prop")
    }

    @Test fun unknownVersionStillProducesAReport() {
        val r = analyze("mystery.zip", Fx.zip("readme.txt" to Fx.b("hi")))
        assertNull(r.android); assertTrue(r.has(FindingCode.VERSION_UNKNOWN)); assertEquals(FirmwareKind.UNKNOWN, r.kind)
    }

    @Test fun gzippedTarAndGzippedImageAreUnderstood() {
        val tgz = analyze("rom.tar.gz", Fx.gzip(Fx.tar("system/build.prop" to Fx.b("ro.build.version.sdk=21\nro.product.cpu.abi=armeabi-v7a"), "boot.img" to Fx.bootImage(0, Fx.arm32Kernel))))
        assertEquals(ContainerType.TAR_GZ, tgz.container); assertEquals(21, tgz.android!!.apiLevel)
        val gz = analyze("system.img.gz", Fx.gzip(ext4))
        assertEquals(ContainerType.GZIP, gz.container)
    }

    @Test fun cancellationAbortsAnalysis() {
        val f = File(dir, "cancel.zip"); f.writeBytes(Fx.zip("a" to ByteArray(100)))
        assertFailsWith<AnalysisCancelled> { FirmwareAnalyzer(AnalyzerOptions(workDir = dir), isCancelled = { true }).analyze(f) }
    }

    @Test fun progressIsReported() {
        val f = File(dir, "p.zip"); f.writeBytes(Fx.zip("a" to ByteArray(1000)))
        val stages = ArrayList<String>()
        FirmwareAnalyzer(AnalyzerOptions(workDir = dir), { s, _, _ -> stages.add(s) }).analyze(f)
        assertTrue(stages.any { it.startsWith("Calculating checksums") })
    }

    @Test fun reportSurvivesJsonRoundTrip() {
        val r = analyze("lineage.zip", Fx.zip("system/build.prop" to Fx.b("ro.build.version.sdk=30\nro.product.cpu.abilist=arm64-v8a"), "boot.img" to qcomBoot()))
        val json = Json { encodeDefaults = true }
        assertEquals(r, json.decodeFromString<FirmwareReport>(json.encodeToString(FirmwareReport.serializer(), r)))
    }

    @Test fun tempFilesAreCleanedUp() {
        val before = dir.listFiles()!!.map { it.name }.toSet()
        analyze("AP_clean.tar.md5", samsungAp())
        val leftovers = dir.listFiles()!!.map { it.name }.toSet() - before - setOf("AP_clean.tar.md5")
        assertTrue(leftovers.isEmpty(), "leftover temp files: $leftovers")
    }
}

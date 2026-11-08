package dev.firmwarebooter.analyzer

import java.io.BufferedInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.Base64
import java.util.zip.GZIPInputStream

/** A member of the firmware (possibly inside a nested archive). */
internal class VEntry(val path: String, val size: Long, val crc32: Long?, val opener: () -> InputStream) {
    val base: String = path.trimEnd('/').substringAfterLast('/').lowercase()
    val dir: String = path.trimEnd('/').substringBeforeLast('/', "").lowercase()
    fun open(): InputStream = opener()
}

/**
 * Inspects a firmware file and produces a [FirmwareReport]. Pure Kotlin/JVM; it only reads the
 * given file (plus scratch files in [AnalyzerOptions.workDir]).
 */
class FirmwareAnalyzer(
    private val options: AnalyzerOptions = AnalyzerOptions(),
    private val listener: ProgressListener? = null,
    private val isCancelled: () -> Boolean = { false },
) {
    private val findings = ArrayList<Finding>()
    private val checks = ArrayList<CheckResult>()
    private val tempFiles = ArrayList<File>()
    private val closeables = ArrayList<java.io.Closeable>()

    private fun add(code: FindingCode, sev: Severity, msg: String, detail: String? = null) { findings.add(Finding(code, sev, msg, detail)) }
    private fun progress(stage: String, done: Long = 0, total: Long = 0) {
        if (isCancelled()) throw AnalysisCancelled()
        listener?.onProgress(stage, done, total)
    }

    fun analyze(file: File): FirmwareReport {
        try {
            return doAnalyze(file)
        } finally {
            closeables.forEach { runCatching { it.close() } }
            tempFiles.forEach { runCatching { it.delete() } }
        }
    }

    // ---------------------------------------------------------------------------------------------

    private fun doAnalyze(file: File): FirmwareReport {
        val name = options.originalFileName ?: file.name
        val size = file.length()
        progress("Reading file header")
        val prefix = FileRandomAccess(file).use { it.readAtMost(0, Magic.SNIFF_BYTES) }
        val fmt = Magic.detect(prefix)

        var container = ContainerType.UNSUPPORTED
        var reader: ArchiveReader? = null
        var tarMd5: TarMd5.Trailer? = null
        var isoInfo: Iso9660.Info? = null
        var rawFormat: ImageFormat? = null
        val lname = name.lowercase()
        try {
            when (fmt) {
                ImageFormat.ZIP -> { container = ContainerType.ZIP; reader = ZipArchiveReader(file) }
                ImageFormat.GZIP -> {
                    val inner = runCatching { GZIPInputStream(file.inputStream()).use { it.readUpTo(Magic.SNIFF_BYTES) } }.getOrNull()
                    if (inner != null && Magic.detect(inner) == ImageFormat.TAR) { container = ContainerType.TAR_GZ; reader = TarArchiveReader(file, gzip = true) }
                    else { container = ContainerType.GZIP; reader = SingleFileArchive(file, name.removeSuffix(".gz").removeSuffix(".GZ"), gzip = true); rawFormat = inner?.let { Magic.detect(it) } }
                }
                ImageFormat.TAR -> {
                    tarMd5 = TarMd5.readTrailer(file)
                    container = if (tarMd5 != null || lname.endsWith(".md5")) ContainerType.TAR_MD5 else ContainerType.TAR
                    reader = TarArchiveReader(file, gzip = false)
                }
                ImageFormat.ISO9660 -> {
                    container = ContainerType.ISO9660
                    reader = SingleFileArchive(file, name)
                    isoInfo = FileRandomAccess(file).use { Iso9660.read(it) }
                }
                ImageFormat.PAYLOAD -> { container = ContainerType.PAYLOAD_BIN; reader = SingleFileArchive(file, "payload.bin") }
                ImageFormat.LZ4_FRAME, ImageFormat.LZ4_LEGACY -> {
                    container = ContainerType.LZ4
                    reader = SingleFileArchive(file, name.removeSuffix(".lz4"))
                }
                ImageFormat.XZ, ImageFormat.BZIP2, ImageFormat.ZSTD, ImageFormat.SEVEN_ZIP, ImageFormat.RAR ->
                    add(FindingCode.UNSUPPORTED_CONTAINER, Severity.BLOCKER, "${fmt.label} archives can't be opened directly",
                        "Extract the file on a computer (it should contain .zip/.tar/.img files) and import the extracted result.")
                ImageFormat.SPARSE, ImageFormat.EXT4, ImageFormat.EROFS, ImageFormat.F2FS, ImageFormat.SQUASHFS, ImageFormat.LP_SUPER,
                ImageFormat.BOOT_IMG, ImageFormat.VENDOR_BOOT, ImageFormat.VBMETA, ImageFormat.QCOW2, ImageFormat.VDI,
                ImageFormat.MBR_DISK, ImageFormat.ELF, ImageFormat.CPIO -> {
                    container = ContainerType.RAW_IMAGE; rawFormat = fmt
                    reader = SingleFileArchive(file, name)
                }
                else -> add(FindingCode.UNSUPPORTED_CONTAINER, Severity.BLOCKER, "Unrecognised file format",
                    "Supported: zip, tar, tar.gz, tar.md5, gz, lz4, ISO, payload.bin and raw/sparse images.")
            }
        } catch (e: IOException) {
            add(FindingCode.CORRUPT_ARCHIVE, Severity.BLOCKER, "The archive is damaged or incomplete", e.message)
        }
        reader?.let { closeables.add(it) }
        if (reader?.truncated == true) add(FindingCode.TRUNCATED, Severity.BLOCKER, "The archive ends unexpectedly — the download is probably incomplete")

        val vfs = ArrayList<VEntry>()
        reader?.let { r -> for (e in r.entries) if (!e.isDirectory) vfs.add(VEntry(e.name, e.size, e.crc32) { r.open(e) }) }
        if (container == ContainerType.ZIP) expandNestedZips(vfs)
        val entryNames = vfs.map { it.path }

        // ---- checksums ----
        var digests: FileDigests? = null
        if (container != ContainerType.UNSUPPORTED || reader != null) {
            progress("Calculating checksums", 0, size)
            val (d, prefixMd5) = Checksums.digests(file, tarMd5?.tarBytes, isCancelled) { progress("Calculating checksums", it, size) }
            digests = d
            if (tarMd5 != null) {
                if (prefixMd5 == tarMd5.md5) checks.add(CheckResult("Samsung tar.md5 trailer", "MD5", tarMd5.md5, prefixMd5, CheckStatus.OK))
                else {
                    checks.add(CheckResult("Samsung tar.md5 trailer", "MD5", tarMd5.md5, prefixMd5, CheckStatus.MISMATCH, "The MD5 stored inside the file does not match its contents"))
                    add(FindingCode.CHECKSUM_MISMATCH, Severity.BLOCKER, "tar.md5 checksum mismatch — the file is corrupted", "Re-download the firmware; Odin would refuse this file too.")
                }
            }
            options.expectedChecksum?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }?.let { exp ->
                val algo = Checksums.algorithmFor(exp)
                val actual = when (algo) { "MD5" -> d.md5; "SHA-1" -> d.sha1; "SHA-256" -> d.sha256; else -> null }
                if (algo == null) checks.add(CheckResult("User-supplied checksum", "?", exp, null, CheckStatus.SKIPPED, "Not a 32/40/64 character hex string"))
                else if (actual == exp) checks.add(CheckResult("User-supplied checksum", algo, exp, actual, CheckStatus.OK))
                else {
                    checks.add(CheckResult("User-supplied checksum", algo, exp, actual, CheckStatus.MISMATCH, "Does not match the hash you provided"))
                    add(FindingCode.CHECKSUM_MISMATCH, Severity.BLOCKER, "$algo does not match the checksum you entered — corrupted or different file")
                }
            }
            if (tarMd5 == null && options.expectedChecksum.isNullOrBlank())
                checks.add(CheckResult("File checksum", "SHA-256", null, d.sha256, CheckStatus.NOT_VERIFIED, "No published checksum supplied; paste one in the import dialog to verify."))
        }

        // ---- integrity ----
        if (container == ContainerType.ZIP && reader != null && options.deepVerify) verifyZip(vfs, reader)
        else if (container == ContainerType.ZIP && !options.deepVerify)
            add(FindingCode.DEEP_CHECK_SKIPPED, Severity.INFO, "Per-file CRC verification was skipped (quick mode)")

        // ---- documents & evidence ----
        val ctx = Evidence()
        collectDocuments(vfs, ctx)
        inspectBootAndKernels(vfs, ctx)
        inspectImages(vfs, ctx, container == ContainerType.RAW_IMAGE || container == ContainerType.GZIP || container == ContainerType.LZ4)

        val partitions = buildPartitions(vfs, ctx)
        val kind = classify(name, container, rawFormat, vfs, ctx, isoInfo)
        val version = resolveVersion(name, kind, ctx, isoInfo)
        val abi = resolveAbi(name, vfs, ctx, version?.apiLevel, isoInfo)
        val device = resolveDevice(name, kind, ctx)

        reportStructure(kind, container, vfs, ctx, partitions)
        val hasKernel = ctx.bootImages.any { it.kernelSize > 0 } || ctx.kernelFiles.isNotEmpty()
        val assess = BootAssessor.assess(
            BootAssessor.Input(
                kind = kind, container = container, fileName = name, android = version, abi = abi, device = device,
                partitions = partitions, hasKernel = hasKernel, hasRamdisk = ctx.bootImages.any { it.ramdiskSize > 0 } || ctx.ramdiskFiles.isNotEmpty(),
                payload = ctx.payload, hasMismatch = checks.any { it.status == CheckStatus.MISMATCH } || findings.any { it.code == FindingCode.CORRUPT_ARCHIVE || it.code == FindingCode.TRUNCATED },
                incrementalOta = ctx.incrementalOta, blockOtaNeedsConversion = ctx.blockOta, hostCpu = options.hostCpu,
                isoInfo = isoInfo, rawFormat = rawFormat, hasSystemSource = partitions.any { it.role == PartitionRole.SYSTEM || it.role == PartitionRole.SUPER },
                unreadableErofs = ctx.erofsSeen, unsupportedContainer = container == ContainerType.UNSUPPORTED,
            ),
        )
        findings.addAll(assess.second)
        if (findings.none { it.code == FindingCode.GENERAL_LIMIT }) add(
            FindingCode.GENERAL_LIMIT, Severity.INFO,
            "Emulation is software-only and generic",
            "Generic QEMU provides virtual hardware, not your phone's SoC, modem or sensors. Only images written for generic hardware (Android-x86, some GSIs) are expected to reach the home screen.",
        )

        val notable = vfs.sortedByDescending { it.size }.take(30).map { "${it.path} (${if (it.size >= 0) humanSize(it.size) else "?"})" }
        return FirmwareReport(
            fileName = name, fileSize = size, container = container, kind = kind, entryCount = vfs.size,
            android = version, abi = abi, device = device, partitions = partitions, bootImages = ctx.bootImages,
            payload = ctx.payload, updaterScript = ctx.updaterScript, otaMetadata = ctx.otaMetadata,
            buildProps = BuildProps.interesting(ctx.props), digests = digests, checks = checks,
            findings = findings.sortedByDescending { it.severity.ordinal }, boot = assess.first, notableFiles = notable,
        )
    }

    // ---------------------------------------------------------------------------------------------
    // Evidence gathered from the package

    private class Evidence {
        val props = LinkedHashMap<String, String>()
        val propSources = ArrayList<String>()
        var updaterScript: UpdaterScriptInfo? = null
        var otaMetadata: Map<String, String> = emptyMap()
        var payloadProps: Map<String, String> = emptyMap()
        var androidInfo: Map<String, String> = emptyMap()
        var sourceProps: Map<String, String> = emptyMap()
        var payload: PayloadInfo? = null
        var transfer: TransferList? = null
        val bootImages = ArrayList<BootImageInfo>()
        val kernelFiles = ArrayList<Pair<String, KernelArch>>()
        val ramdiskFiles = ArrayList<String>()
        val imagePartitions = ArrayList<PartitionInfo>()
        var has64Libs: Boolean? = null
        var has32Libs: Boolean? = null
        var incrementalOta = false
        var blockOta = false
        var erofsSeen = false
        val notes = ArrayList<String>()
    }

    private fun expandNestedZips(vfs: MutableList<VEntry>) {
        val nested = vfs.filter { it.base.endsWith(".zip") && it.base.startsWith("image-") && it.size in 1..options.maxMaterializeBytes }
        for (n in nested) {
            progress("Opening nested ${n.base}")
            val tmp = newTemp(".zip")
            try {
                n.open().use { input -> tmp.outputStream().use { input.copyTo(it, 1 shl 20) } }
                val inner = ZipArchiveReader(tmp).also { closeables.add(it) }
                add(FindingCode.FASTBOOT_NESTED, Severity.INFO, "Factory image contains a nested archive (${n.base})")
                for (e in inner.entries) if (!e.isDirectory) vfs.add(VEntry("${n.path}!/${e.name}", e.size, e.crc32) { inner.open(e) })
            } catch (e: IOException) {
                add(FindingCode.CORRUPT_ARCHIVE, Severity.WARNING, "Could not open nested archive ${n.base}", e.message)
            }
        }
    }

    private fun newTemp(suffix: String): File {
        val f = File.createTempFile("fwb", suffix, options.workDir)
        tempFiles.add(f)
        return f
    }

    private fun verifyZip(vfs: List<VEntry>, reader: ArchiveReader) {
        val top = vfs.filter { !it.path.contains("!/") }
        val total = top.sumOf { maxOf(it.size, 0) }
        var done = 0L
        var bad: String? = null
        var checked = 0
        var payloadSha: ByteArray? = null
        val expectedPayloadHash = vfs.firstOrNull { it.base == "payload_properties.txt" }
            ?.let { runCatching { BuildProps.parse(it.open().use { s -> s.readUpTo(65536) }) }.getOrNull() }?.get("FILE_HASH")
        for (e in top) {
            progress("Verifying ${e.base}", done, total)
            val md = if (e.base == "payload.bin" && expectedPayloadHash != null) MessageDigest.getInstance("SHA-256") else null
            try {
                val crc = e.open().use { Checksums.crc32(it, isCancelled, md) { n -> done += n; listener?.onProgress("Verifying ${e.base}", done, total) } }
                checked++
                if (e.crc32 != null && e.crc32 != crc) { bad = "${e.path}: CRC-32 mismatch"; break }
                if (md != null) payloadSha = md.digest()
            } catch (ex: AnalysisCancelled) { throw ex } catch (ex: Exception) {
                bad = "${e.path}: ${ex.message ?: ex.javaClass.simpleName}"; break
            }
        }
        if (bad != null) {
            checks.add(CheckResult("ZIP entry CRC-32", "CRC-32", null, null, CheckStatus.MISMATCH, bad))
            add(FindingCode.CORRUPT_ARCHIVE, Severity.BLOCKER, "Archive integrity check failed", bad)
        } else {
            checks.add(CheckResult("ZIP entry CRC-32", "CRC-32", null, null, CheckStatus.OK, "$checked files decompressed and verified"))
        }
        if (expectedPayloadHash != null && payloadSha != null) {
            val actual = Base64.getEncoder().encodeToString(payloadSha)
            val ok = actual == expectedPayloadHash
            checks.add(CheckResult("payload.bin vs payload_properties.txt", "SHA-256", expectedPayloadHash, actual, if (ok) CheckStatus.OK else CheckStatus.MISMATCH))
            if (!ok) add(FindingCode.CHECKSUM_MISMATCH, Severity.BLOCKER, "payload.bin hash does not match payload_properties.txt")
        }
    }

    private fun collectDocuments(vfs: List<VEntry>, ev: Evidence) {
        progress("Reading metadata files")
        fun text(e: VEntry, max: Int = 4 * 1024 * 1024) = runCatching { e.open().use { s -> String(s.readUpTo(max), Charsets.UTF_8) } }.getOrNull()

        vfs.firstOrNull { it.path.endsWith("META-INF/com/google/android/updater-script", true) }?.let { e ->
            text(e)?.let { ev.updaterScript = UpdaterScript.parse(e.path, it) }
        }
        vfs.firstOrNull { it.path.endsWith("META-INF/com/android/metadata") }?.let { e -> text(e, 65536)?.let { ev.otaMetadata = OtaMetadata.parse(it) } }
        vfs.firstOrNull { it.base == "payload_properties.txt" }?.let { e -> text(e, 65536)?.let { ev.payloadProps = BuildProps.parse(it) } }
        vfs.firstOrNull { it.base == "android-info.txt" }?.let { e ->
            text(e, 65536)?.let { t ->
                ev.androidInfo = t.lineSequence().mapNotNull { l ->
                    val m = Regex("""^(?:require\s+)?([A-Za-z\-]+)\s*=\s*(.+)$""").find(l.trim()); m?.let { it.groupValues[1] to it.groupValues[2] }
                }.toMap()
            }
        }
        vfs.firstOrNull { it.base == "source.properties" }?.let { e -> text(e, 65536)?.let { ev.sourceProps = BuildProps.parse(it) } }

        // build.prop files shipped as plain files (file-based OTAs, SDK images, some dumps)
        val propEntries = vfs.filter { it.base == "build.prop" && it.size in 1..2_000_000 }
            .sortedBy { propPriority(it.path) }
        for (e in propEntries.take(4)) {
            text(e)?.let { t ->
                val p = BuildProps.parse(t)
                p.forEach { (k, v) -> ev.props.putIfAbsent(k, v) }
                ev.propSources.add(e.path)
            }
        }
        // payload.bin
        vfs.firstOrNull { it.base == "payload.bin" }?.let { e ->
            progress("Parsing payload.bin manifest")
            try {
                ev.payload = e.open().use { PayloadParser.parse(it) }
                if (ev.payload!!.isIncremental) ev.incrementalOta = true
            } catch (ex: IOException) {
                add(FindingCode.CORRUPT_ARCHIVE, Severity.WARNING, "payload.bin could not be parsed", ex.message)
            }
        }
        // transfer list
        vfs.firstOrNull { it.base.endsWith(".transfer.list") }?.let { e ->
            text(e, 16 * 1024 * 1024)?.let { ev.transfer = TransferList.parse(it) }
        }
        if (vfs.any { it.base.contains(".new.dat") }) ev.blockOta = true
        if (ev.transfer?.isIncremental == true || ev.updaterScript?.isIncremental == true) ev.incrementalOta = true
        if (ev.otaMetadata.containsKey("pre-build") || ev.otaMetadata.containsKey("pre-build-incremental")) ev.incrementalOta = true
    }

    private fun propPriority(path: String): Int {
        val p = path.lowercase()
        return when {
            p.endsWith("system/system/build.prop") -> 0
            p.endsWith("system/build.prop") -> 1
            p == "build.prop" -> 2
            p.endsWith("vendor/build.prop") -> 5
            else -> 3
        }
    }

    private fun openDecoded(e: VEntry): InputStream {
        val raw = BufferedInputStream(e.open(), 1 shl 16)
        raw.mark(16)
        val head = raw.readUpTo(8)
        raw.reset()
        return when (Magic.detect(head)) {
            ImageFormat.GZIP -> GZIPInputStream(raw, 1 shl 16)
            ImageFormat.LZ4_FRAME, ImageFormat.LZ4_LEGACY -> Lz4InputStream(raw)
            else -> raw
        }
    }

    private fun inspectBootAndKernels(vfs: List<VEntry>, ev: Evidence) {
        val bootLike = vfs.filter { stripCompression(it.base).let { b -> b == "boot.img" || b == "boot_a.img" || b == "recovery.img" || b == "init_boot.img" || b == "boot.bin" || (b.startsWith("boot") && b.endsWith(".img")) } }
            .filter { !stripCompression(it.base).startsWith("bootloader") }
        for (e in bootLike.take(3)) {
            progress("Inspecting ${e.base}")
            try {
                openDecoded(e).use { s ->
                    val peek = BufferedInputStream(s, 1 shl 16); peek.mark(16)
                    val head = peek.readUpTo(8); peek.reset()
                    if (Magic.detect(head) == ImageFormat.BOOT_IMG) {
                        val info = BootImageParser.analyze(e.base, peek)
                        ev.bootImages.add(info)
                        info.ramdiskProps.forEach { (k, v) -> ev.props.putIfAbsent("ramdisk:$k", v) }
                    }
                }
            } catch (ex: IOException) {
                ev.notes.add("${e.base}: ${ex.message}")
            }
        }
        for (e in vfs) {
            val b = stripCompression(e.base)
            if (b in setOf("kernel-ranchu", "kernel", "zimage", "image", "image.gz", "bzimage", "vmlinuz", "kernel-qemu", "kernel-ranchu-64", "vmlinux")) {
                try {
                    openDecoded(e).use { s ->
                        val (arch, _) = KernelSniffer.sniff(s.readUpTo(4096))
                        ev.kernelFiles.add(e.path to arch)
                    }
                } catch (_: IOException) { ev.kernelFiles.add(e.path to KernelArch.UNKNOWN) }
            }
            if (b == "ramdisk.img" || b == "initrd.img" || b == "ramdisk.cpio.gz") ev.ramdiskFiles.add(e.path)
        }
    }

    private fun stripCompression(b: String): String = b.removeSuffix(".lz4").removeSuffix(".gz").removeSuffix(".xz").removeSuffix(".bz2")

    private fun inspectImages(vfs: List<VEntry>, ev: Evidence, loneImage: Boolean) {
        // Candidates: system / super images (prefer super — it covers system+vendor+product)
        val candidates = vfs.filter { e ->
            val b = stripCompression(e.base).removeSuffix(".ext4").removeSuffix(".f2fs").removeSuffix(".erofs")
            loneImage || b == "super.img" || b == "system.img" || b == "system_a.img" || b == "vendor.img" || b == "system.raw.img" || b == "system.simg"
        }.filter { !it.base.startsWith("super_empty") }
            .sortedBy { when { it.base.startsWith("super") -> 0; it.base.startsWith("system") -> 1; else -> 2 } }
        var inspected = 0
        for (e in candidates) {
            if (inspected >= 2 && ev.props.isNotEmpty()) break
            progress("Unpacking ${e.base} to inspect", 0, 0)
            val file = materialize(e) ?: continue
            inspected++
            inspectImageFile(file, e, ev)
            file.delete()
        }
        // EROFS / other images we can only detect by name
        vfs.filter { it.base.contains("erofs") }.forEach { ev.erofsSeen = true }
    }

    private fun materialize(e: VEntry): File? {
        val limit = options.maxMaterializeBytes
        if (e.size > limit) {
            add(FindingCode.IMAGE_TOO_LARGE_TO_INSPECT, Severity.INFO, "${e.base} is too large to unpack for inspection (${humanSize(e.size)})")
            return null
        }
        val tmp = newTemp(".img")
        return try {
            openDecoded(e).use { s0 ->
                val s = BufferedInputStream(s0, 1 shl 16); s.mark(16)
                val head = s.readUpTo(8); s.reset()
                RandomAccessFile(tmp, "rw").use { out ->
                    if (SparseImage.isSparse(head)) {
                        SparseImage.expand(s, out, limit) { progress("Expanding ${e.base}", it, 0) }
                    } else {
                        val buf = ByteArray(1 shl 20); var total = 0L
                        while (true) {
                            val n = s.read(buf); if (n < 0) break
                            total += n
                            if (total > limit) throw IOException("too large")
                            out.write(buf, 0, n)
                            if (total % (64L shl 20) < n) progress("Unpacking ${e.base}", total, e.size)
                        }
                    }
                }
            }
            tmp
        } catch (ex: AnalysisCancelled) { throw ex } catch (ex: IOException) {
            tmp.delete()
            add(FindingCode.IMAGE_TOO_LARGE_TO_INSPECT, Severity.INFO, "Could not look inside ${e.base}", ex.message)
            null
        }
    }

    private fun inspectImageFile(f: File, e: VEntry, ev: Evidence) {
        val ra = FileRandomAccess(f)
        ra.use {
            val fmt = Magic.detect(ra.readAtMost(0, Magic.SNIFF_BYTES))
            when (fmt) {
                ImageFormat.LP_SUPER -> {
                    val parts = try { LpMetadata.parse(ra) } catch (ex: IOException) { ev.notes.add("super: ${ex.message}"); emptyList() }
                    val seen = HashSet<String>()
                    for (p in parts) {
                        if (p.sizeBytes == 0L || !seen.add(p.baseName)) continue
                        if (p.name.endsWith("_b") && parts.any { it.name == p.baseName + "_a" }) continue
                        val pra = LpMetadata.openPartition(ra, p)
                        val pf = Magic.detect(pra.readAtMost(0, 4096))
                        ev.imagePartitions.add(PartitionInfo(p.baseName, roleFor(p.baseName), "${e.base} (LP metadata)", p.sizeBytes, pf.label))
                        if (pf == ImageFormat.EROFS) ev.erofsSeen = true
                        if (pf == ImageFormat.EXT4 && p.baseName in setOf("system", "vendor", "product", "system_ext", "odm")) readExt4(pra, p.baseName, ev)
                    }
                }
                ImageFormat.EXT4 -> {
                    val role = imagePartitionName(e.base)
                    readExt4(ra, role, ev)
                    ev.imagePartitions.add(PartitionInfo(role, roleFor(role), e.base, ra.length, "ext4"))
                }
                ImageFormat.EROFS -> {
                    ev.erofsSeen = true
                    val role = imagePartitionName(e.base)
                    ev.imagePartitions.add(PartitionInfo(role, roleFor(role), e.base, ra.length, "erofs"))
                }
                else -> ev.notes.add("${e.base}: unrecognised image format")
            }
        }
    }

    /** "system-arm64-ab.img" -> "system", "vendor_a.img.lz4" -> "vendor"; unknown names are treated as the system image. */
    private fun imagePartitionName(base: String): String {
        val b = stripCompression(base)
        return listOf("system_ext", "system", "vendor", "product", "odm", "super").firstOrNull { b.startsWith(it) } ?: "system"
    }

    private fun readExt4(dev: RandomAccess, partition: String, ev: Evidence) {
        val fs = try { Ext4Reader(dev) } catch (ex: IOException) { ev.notes.add("$partition: ${ex.message}"); return }
        val propText = listOf("build.prop", "system/build.prop", "etc/build.prop", "vendor/build.prop").firstNotNullOfOrNull { fs.readFile(it, 2_000_000)?.takeIf { b -> b.isNotEmpty() } }
        if (propText != null) {
            BuildProps.parse(propText).forEach { (k, v) -> ev.props.putIfAbsent(k, v) }
            ev.propSources.add("$partition image: build.prop")
        }
        if (partition == "system" || partition == "vendor") {
            val d64 = fs.exists("lib64") || fs.exists("system/lib64") || fs.exists("bin/app_process64") || fs.exists("system/bin/app_process64")
            val d32 = fs.exists("lib") || fs.exists("system/lib") || fs.exists("bin/app_process32") || fs.exists("system/bin/app_process32")
            if (d64) ev.has64Libs = true else if (ev.has64Libs == null) ev.has64Libs = false
            if (d32) ev.has32Libs = true else if (ev.has32Libs == null) ev.has32Libs = false
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Interpretation

    private fun roleFor(n0: String): PartitionRole {
        val n = n0.lowercase().removeSuffix("_a").removeSuffix("_b")
        return when {
            n == "system" || n == "system_root" -> PartitionRole.SYSTEM
            n == "vendor" || n == "vendor_dlkm" -> PartitionRole.VENDOR
            n == "product" -> PartitionRole.PRODUCT
            n == "system_ext" -> PartitionRole.SYSTEM_EXT
            n == "odm" || n == "odm_dlkm" -> PartitionRole.ODM
            n == "boot" -> PartitionRole.BOOT
            n == "init_boot" -> PartitionRole.INIT_BOOT
            n == "vendor_boot" -> PartitionRole.VENDOR_BOOT
            n == "recovery" -> PartitionRole.RECOVERY
            n == "dtbo" || n == "dtb" -> PartitionRole.DTBO
            n.startsWith("vbmeta") -> PartitionRole.VBMETA
            n == "userdata" || n == "data" -> PartitionRole.USERDATA
            n == "cache" -> PartitionRole.CACHE
            n == "super" -> PartitionRole.SUPER
            n.startsWith("bootloader") || n == "sboot" || n == "aboot" || n == "lk" || n == "abl" || n == "xbl" || n == "tz" || n == "param" || n == "up_param" || n == "keystore" -> PartitionRole.BOOTLOADER
            n.startsWith("modem") || n == "cp" || n == "non-hlos" || n == "cp_debug" -> PartitionRole.MODEM
            n.startsWith("radio") -> PartitionRole.RADIO
            n.startsWith("kernel") -> PartitionRole.KERNEL
            n == "ramdisk" || n == "initrd" -> PartitionRole.RAMDISK
            else -> PartitionRole.OTHER
        }
    }

    private fun buildPartitions(vfs: List<VEntry>, ev: Evidence): List<PartitionInfo> {
        val out = LinkedHashMap<String, PartitionInfo>()
        fun put(p: PartitionInfo) {
            val existing = out[p.name]
            if (existing == null || (existing.sizeBytes == null && p.sizeBytes != null) || (existing.format == null && p.format != null)) out[p.name] = p
        }
        ev.imagePartitions.forEach { put(it) }
        ev.payload?.partitions?.forEach { put(PartitionInfo(it.name, roleFor(it.name), "payload.bin manifest", it.sizeBytes, null)) }
        for (e in vfs) {
            val raw = e.base
            val b = stripCompression(raw)
            val comp = when { raw.endsWith(".lz4") -> "lz4"; raw.endsWith(".gz") -> "gzip"; raw.endsWith(".xz") -> "xz"; raw.endsWith(".bz2") -> "bzip2"; else -> null }
            val blockDat = Regex("""^([a-z0-9_\-]+)\.new\.dat(?:\.br|\.xz)?$""").find(raw)
            if (blockDat != null) {
                put(PartitionInfo(blockDat.groupValues[1], roleFor(blockDat.groupValues[1]), e.path, null, "block image (.new.dat)"))
                continue
            }
            val fsHint = Regex("""\.(ext4|f2fs|erofs|raw)(?=\.|$)""").find(b)
            val core = if (fsHint != null) b.removeRange(fsHint.range) else b
            val m = Regex("""^(.+)\.(img|bin|mbn|simg)$""").find(core) ?: continue
            val pname = m.groupValues[1]
            if (pname in setOf("android-info", "source")) continue
            val fmt = fsHint?.groupValues?.get(1)
            val label = listOfNotNull(fmt, comp).joinToString("+").ifEmpty { null }
            put(PartitionInfo(pname, roleFor(pname), e.path, e.size.takeIf { it >= 0 && comp == null }, label))
        }
        ev.updaterScript?.partitionsTouched?.forEach { n ->
            val key = n.lowercase()
            if (key in setOf("system", "vendor", "boot", "product", "odm", "system_ext", "recovery", "userdata", "cache", "data") && out[key] == null)
                put(PartitionInfo(key, roleFor(key), "updater-script", null, null))
        }
        ev.kernelFiles.forEach { (p, _) -> put(PartitionInfo(p.substringAfterLast('/'), PartitionRole.KERNEL, p, null, null)) }
        ev.ramdiskFiles.forEach { p -> put(PartitionInfo(p.substringAfterLast('/'), PartitionRole.RAMDISK, p, null, null)) }
        return out.values.sortedWith(compareBy({ !it.role.essentialForBoot }, { it.role.ordinal }, { it.name }))
    }

    private fun classify(name: String, container: ContainerType, rawFormat: ImageFormat?, vfs: List<VEntry>, ev: Evidence, iso: Iso9660.Info?): FirmwareKind {
        val l = name.lowercase()
        val bases = vfs.map { it.base }.toSet()
        if (container == ContainerType.ISO9660) {
            val hay = (l + " " + (iso?.volumeLabel ?: "") + " " + (iso?.rootEntries?.joinToString(" ") ?: "")).lowercase()
            return if (Regex("""android|bliss|prime|openthos|remix|phoenix|lineage|x86|system\.(sfs|img)|ramdisk\.img|initrd""").containsMatchIn(hay)) FirmwareKind.ANDROID_X86_ISO else FirmwareKind.ISO_OTHER
        }
        if (container == ContainerType.PAYLOAD_BIN) return FirmwareKind.OTA_AB_PAYLOAD
        if (container == ContainerType.RAW_IMAGE) return when (rawFormat) {
            ImageFormat.BOOT_IMG, ImageFormat.VENDOR_BOOT -> FirmwareKind.BOOT_IMAGE_ONLY
            ImageFormat.MBR_DISK, ImageFormat.QCOW2, ImageFormat.VDI -> FirmwareKind.RAW_DISK_IMAGE
            else -> FirmwareKind.GENERIC_SYSTEM_IMAGE
        }
        if (container == ContainerType.GZIP || container == ContainerType.LZ4) return when (rawFormat) {
            ImageFormat.ISO9660 -> FirmwareKind.ANDROID_X86_ISO
            ImageFormat.MBR_DISK -> FirmwareKind.RAW_DISK_IMAGE
            else -> FirmwareKind.GENERIC_SYSTEM_IMAGE
        }
        val lz4Count = vfs.count { it.base.endsWith(".lz4") }
        val odinName = Regex("""^(ap|bl|cp|csc|home_csc|userdata)_""").containsMatchIn(l) || l.endsWith(".tar.md5")
        val odinFiles = bases.any { it in setOf("sboot.bin", "sboot.bin.lz4", "param.bin", "param.bin.lz4", "modem.bin", "cm.bin", "cm.bin.lz4", "up_param.bin", "up_param.bin.lz4", "keystore.bin", "cp.bin") } ||
            vfs.any { it.dir.startsWith("meta-data") }
        if ((container == ContainerType.TAR_MD5 || container == ContainerType.TAR || container == ContainerType.TAR_GZ) && (odinName || odinFiles || lz4Count >= 1)) return FirmwareKind.SAMSUNG_ODIN
        if ("payload.bin" in bases) return FirmwareKind.OTA_AB_PAYLOAD
        if (ev.blockOta || ev.updaterScript?.usesBlockImageUpdate == true) return FirmwareKind.OTA_BLOCK_BASED
        if (ev.updaterScript != null) return FirmwareKind.OTA_FILE_BASED
        if (ev.kernelFiles.any { it.first.contains("ranchu", true) } || ev.sourceProps.keys.any { it.startsWith("SystemImage.") })
            return FirmwareKind.AOSP_EMULATOR_IMAGE
        if ("android-info.txt" in bases || "flash-all.sh" in bases || "flash-all.bat" in bases || bases.any { it.startsWith("bootloader") } && bases.any { it.startsWith("radio") })
            return FirmwareKind.FASTBOOT_FACTORY
        if (bases.any { stripCompression(it) in setOf("system.img", "super.img", "system_a.img", "system.raw.img") }) return FirmwareKind.GENERIC_SYSTEM_IMAGE
        if (bases.any { stripCompression(it).startsWith("boot") && it.endsWith(".img") }) return FirmwareKind.BOOT_IMAGE_ONLY
        if (container == ContainerType.TAR_MD5 || container == ContainerType.TAR || container == ContainerType.TAR_GZ) return FirmwareKind.SAMSUNG_ODIN.takeIf { lz4Count > 0 } ?: FirmwareKind.UNKNOWN
        return FirmwareKind.UNKNOWN
    }

    private fun resolveVersion(name: String, kind: FirmwareKind, ev: Evidence, iso: Iso9660.Info?): AndroidVersionInfo? {
        val evidence = ArrayList<VersionEvidence>()
        fun evid(source: String, api: Int?, release: String?, c: Confidence) {
            val a = api ?: release?.let { AndroidVersions.apiFromRelease(it) }
            if (a != null || release != null) evidence.add(VersionEvidence(source, a, release, c))
        }
        val p = ev.props
        ev.otaMetadata["post-sdk-level"]?.toIntOrNull()?.let { evid("OTA metadata post-sdk-level", it, null, Confidence.HIGH) }
        ev.sourceProps["AndroidVersion.ApiLevel"]?.toIntOrNull()?.let { evid("source.properties", it, null, Confidence.HIGH) }
        BuildProps.first(p, "ro.build.version.sdk", "ro.system.build.version.sdk", "ro.vendor.build.version.sdk")?.toIntOrNull()
            ?.let { evid("build.prop ro.build.version.sdk", it, BuildProps.first(p, "ro.build.version.release", "ro.system.build.version.release"), Confidence.HIGH) }
        BuildProps.first(p, "ro.build.version.release", "ro.system.build.version.release", "ro.build.version.release_or_codename")
            ?.let { evid("build.prop ro.build.version.release", null, it, Confidence.HIGH) }
        ev.otaMetadata["post-build"]?.let { BuildProps.parseFingerprint(it) }?.let { evid("OTA metadata post-build fingerprint", null, it.release, Confidence.MEDIUM) }
        ev.updaterScript?.targetFingerprint?.let { BuildProps.parseFingerprint(it) }?.let { evid("updater-script target fingerprint", null, it.release, Confidence.MEDIUM) }
        BuildProps.first(p, "ro.build.fingerprint", "ro.system.build.fingerprint")?.let { BuildProps.parseFingerprint(it) }?.let { evid("build fingerprint", null, it.release, Confidence.MEDIUM) }
        for (b in ev.bootImages) {
            b.osApiLevel?.let { evid("${b.source} header os_version ${b.osVersion}", it, b.osVersion, Confidence.MEDIUM) }
            b.ramdiskProps["ro.build.version.sdk"]?.toIntOrNull()?.let { evid("${b.source} ramdisk default.prop", it, null, Confidence.MEDIUM) }
        }
        ev.props["ramdisk:ro.build.version.sdk"]?.toIntOrNull()?.let { evid("boot ramdisk properties", it, null, Confidence.MEDIUM) }
        filenameVersion(name + " " + (iso?.volumeLabel ?: ""))?.let { (api, rel) -> evid("file name", api, rel, Confidence.LOW) }
        ev.androidInfo["version-bootloader"]?.let { /* not an Android version */ }

        val chosen = evidence.filter { it.apiLevel != null }.let { list ->
            list.firstOrNull { it.confidence == Confidence.HIGH } ?: list.firstOrNull { it.confidence == Confidence.MEDIUM } ?: list.firstOrNull()
        }
        if (chosen == null) {
            add(FindingCode.VERSION_UNKNOWN, Severity.WARNING, "Could not determine the Android version",
                "No build.prop, OTA metadata or boot image header with a version was readable. You can still add the VM and pick settings manually.")
            return null
        }
        val strong = evidence.filter { it.apiLevel != null && it.confidence != Confidence.LOW }
        if (strong.any { kotlin.math.abs(it.apiLevel!! - chosen.apiLevel!!) > 1 }) {
            val other = strong.first { kotlin.math.abs(it.apiLevel!! - chosen.apiLevel!!) > 1 }
            add(FindingCode.VERSION_CONFLICT, Severity.WARNING, "Version sources disagree",
                "${chosen.source} says API ${chosen.apiLevel}, ${other.source} says API ${other.apiLevel}. Using the more reliable source.")
        }
        val api = chosen.apiLevel!!
        val ver = AndroidVersions.fromApi(api)
        return AndroidVersionInfo(
            apiLevel = api, release = chosen.release ?: ver?.version, displayName = AndroidVersions.displayFor(api, chosen.release),
            confidence = chosen.confidence, basedOn = chosen.source, evidence = evidence,
        )
    }

    private val lineageToApi = mapOf(
        "10" to 16, "10.1" to 17, "10.2" to 17, "11" to 19, "12" to 21, "12.1" to 22, "13" to 23, "14.1" to 25, "15" to 26, "15.0" to 26, "15.1" to 27,
        "16" to 28, "16.0" to 28, "17" to 29, "17.1" to 29, "18" to 30, "18.1" to 30, "19" to 32, "19.1" to 32, "20" to 33, "20.0" to 33, "21" to 34, "21.0" to 34,
        "22" to 35, "22.1" to 35, "22.2" to 35, "23" to 36, "23.0" to 36,
    )

    private fun filenameVersion(s: String): Pair<Int?, String?>? {
        val l = s.lowercase()
        Regex("""(?:lineage(?:os)?|omni|cm)[-_ ]?(\d{1,2}(?:\.\d)?)""").find(l)?.let { m ->
            val key = m.groupValues[1]
            val isCm = l.contains("cm-") || l.contains("cyanogen")
            val isLos = l.contains("lineage")
            if (isLos || isCm) lineageToApi[key]?.let { return it to AndroidVersions.fromApi(it)?.version }
        }
        val noArch = l.replace(Regex("""x86[_-]?64|x86|arm64|armv7|amd64"""), " ")
        Regex("""android[-_ ]*(\d{1,2}(?:\.\d{1,2}){0,2})""").find(noArch)?.let { m ->
            val rel = m.groupValues[1]
            AndroidVersions.apiFromRelease(rel)?.let { return it to rel }
        }
        Regex("""(?:^|[^0-9a-z])(?:a|android|aosp)(1[0-6]|[4-9])(?:[^0-9]|$)""").find(l)?.let { m ->
            AndroidVersions.apiFromRelease(m.groupValues[1])?.let { return it to m.groupValues[1] }
        }
        return null
    }

    private fun resolveAbi(name: String, vfs: List<VEntry>, ev: Evidence, api: Int?, iso: Iso9660.Info?): AbiInfo {
        val evidence = ArrayList<String>()
        val abis = LinkedHashSet<Abi>()
        ev.sourceProps["SystemImage.Abi"]?.let { id -> Abi.parse(id)?.let { abis.add(it); evidence.add("source.properties SystemImage.Abi=$id") } }
        val fromProps = BuildProps.abiList(ev.props).mapNotNull { Abi.parse(it) }
        if (fromProps.isNotEmpty()) { abis.addAll(fromProps); evidence.add("build.prop ABI list: ${fromProps.joinToString { it.id }}") }

        // Paths in file-based packages
        val paths = vfs.map { it.path.lowercase() }
        var has64 = ev.has64Libs
        var has32 = ev.has32Libs
        if (paths.any { it.contains("/lib64/") || it.startsWith("lib64/") || it.endsWith("/app_process64") }) { has64 = true; evidence.add("package contains lib64/") }
        if (paths.any { it.contains("system/lib/") || it.endsWith("/app_process32") }) { has32 = true }
        if (ev.has64Libs == true) evidence.add("system image contains lib64/ or app_process64")
        if (ev.has64Libs == false && ev.has32Libs == true) evidence.add("system image has only 32-bit libraries")

        // Kernel
        val kArch = (ev.bootImages.mapNotNull { it.kernelArch } + ev.kernelFiles.map { it.second }).firstOrNull { it != KernelArch.UNKNOWN }
        if (kArch != null) evidence.add("kernel architecture: $kArch")

        // Name hints (low confidence)
        val l = (name + " " + (iso?.volumeLabel ?: "")).lowercase()
        val hint: Abi? = when {
            Regex("""x86[_-]?64|x64|amd64""").containsMatchIn(l) -> Abi.X86_64
            Regex("""arm64|aarch64|\ba64\b|-a64-|_a64_|arm64-v8a""").containsMatchIn(l) -> Abi.ARM64_V8A
            Regex("""armv7|arm32|armeabi|[-_]arm[-_.]|\barm\b""").containsMatchIn(l) -> Abi.ARMEABI_V7A
            Regex("""x86""").containsMatchIn(l) -> Abi.X86
            else -> null
        }
        if (abis.isEmpty() && hint != null) { abis.add(hint); evidence.add("file name suggests ${hint.id}") }
        if (abis.isEmpty() && kArch != null && kArch != KernelArch.UNKNOWN && kArch != KernelArch.MIPS) {
            val a = when (kArch) { KernelArch.ARM32 -> Abi.ARMEABI_V7A; KernelArch.X86 -> Abi.X86; KernelArch.X86_64 -> Abi.X86_64
                else -> if (has64 == false) Abi.ARMEABI_V7A else Abi.ARM64_V8A }
            abis.add(a); evidence.add("derived from kernel + userspace libraries: ${a.id}")
        }

        var bits: Int? = when {
            abis.any { it.bits == 64 } || has64 == true -> 64
            abis.isNotEmpty() || has32 == true -> 32
            else -> null
        }
        if (bits == null && api != null && api < AndroidVersions.FIRST_64BIT_API) { bits = 32; evidence.add("Android before 5.0 has no 64-bit userspace") }
        if (api != null && api < AndroidVersions.FIRST_64BIT_API && bits == 64) {
            evidence.add("Warning: ABI says 64-bit but Android < 5.0 cannot be 64-bit; treating as 32-bit")
            bits = 32
        }
        if (abis.any { it.family == CpuFamily.MIPS || it.family == CpuFamily.RISCV }) add(FindingCode.ARCH_MIPS_OR_OTHER, Severity.BLOCKER, "This firmware targets MIPS or RISC-V, which the embedded emulator does not support")
        if (abis.isEmpty() && kArch == null) add(FindingCode.ARCH_UNKNOWN, Severity.WARNING, "CPU architecture could not be determined", "Pick the architecture manually in the VM settings.")
        if (bits == 32 && (api == null || api >= 21) && abis.isNotEmpty()) add(FindingCode.ARCH_32BIT_ONLY, Severity.INFO, "32-bit only userspace", "The VM will be limited to 32-bit guests.")
        if (kArch == KernelArch.ARM32 && bits == 64 || kArch == KernelArch.X86 && bits == 64) add(FindingCode.ARCH_KERNEL_USERSPACE_MISMATCH, Severity.WARNING, "32-bit kernel but 64-bit userspace — inconsistent package")
        return AbiInfo(abis.toList(), bits, kArch, has32, has64, evidence)
    }

    private fun resolveDevice(name: String, kind: FirmwareKind, ev: Evidence): DeviceInfo {
        val p = ev.props
        val fp = BuildProps.first(p, "ro.build.fingerprint", "ro.system.build.fingerprint") ?: ev.otaMetadata["post-build"] ?: ev.updaterScript?.targetFingerprint
        val pf = BuildProps.parseFingerprint(fp)
        val cmdlineHw = ev.bootImages.firstNotNullOfOrNull { Regex("""androidboot\.hardware=(\S+)""").find(it.cmdline)?.groupValues?.get(1) }
        val rdHw = ev.bootImages.flatMap { it.ramdiskHints }.firstOrNull { Regex("""^init\.(?!rc|environ|usb|zygote|trace|debug)""").containsMatchIn(it) }
        val platform = BuildProps.first(p, "ro.board.platform", "ro.vendor.board.platform")
        val hardware = BuildProps.first(p, "ro.hardware", "ro.boot.hardware") ?: cmdlineHw ?: ev.bootImages.firstNotNullOfOrNull { it.ramdiskProps["ro.hardware"] }
        val board = BuildProps.first(p, "ro.product.board", "ro.product.vendor.board") ?: ev.androidInfo["board"]
        val device = BuildProps.first(p, "ro.product.device", "ro.product.system.device", "ro.build.product") ?: pf?.device ?: ev.otaMetadata["pre-device"] ?: ev.updaterScript?.assertedDevices?.firstOrNull()
        val rom = when {
            p["ro.lineage.version"] != null -> "LineageOS ${p["ro.lineage.version"]}"
            p["ro.cm.version"] != null -> "CyanogenMod ${p["ro.cm.version"]}"
            p["ro.crdroid.version"] != null -> "crDroid ${p["ro.crdroid.version"]}"
            p["ro.pixelexperience.version"] != null -> "PixelExperience ${p["ro.pixelexperience.version"]}"
            p["ro.evolution.version"] != null -> "Evolution X ${p["ro.evolution.version"]}"
            p["ro.build.version.oneui"] != null -> "Samsung One UI"
            p["ro.miui.ui.version.name"] != null -> "MIUI ${p["ro.miui.ui.version.name"]}"
            else -> Regex("""(lineage|pixelexperience|crdroid|evolution|paranoid|havoc|bliss|primeos|gsi|aosp)""", RegexOption.IGNORE_CASE).find(name)?.value?.replaceFirstChar { it.uppercase() }
        }
        val soc = BuildProps.classifySoc(
            platform, hardware, board, rdHw, if (kind == FirmwareKind.AOSP_EMULATOR_IMAGE) "ranchu" else null,
            if (kind == FirmwareKind.ANDROID_X86_ISO) "android-x86" else null,
            if (kind == FirmwareKind.GENERIC_SYSTEM_IMAGE && device == null) "gsi" else device?.takeIf { it.startsWith("generic") || it.startsWith("gsi") || it.startsWith("aosp") },
        )
        return DeviceInfo(
            brand = BuildProps.first(p, "ro.product.brand", "ro.product.system.brand", "ro.product.vendor.brand") ?: pf?.brand,
            manufacturer = BuildProps.first(p, "ro.product.manufacturer", "ro.product.system.manufacturer"),
            model = BuildProps.first(p, "ro.product.model", "ro.product.system.model", "ro.product.vendor.model"),
            device = device, board = board, platform = platform, hardware = hardware, fingerprint = fp,
            buildId = BuildProps.first(p, "ro.build.id") ?: pf?.buildId,
            displayId = BuildProps.first(p, "ro.build.display.id"),
            securityPatch = BuildProps.first(p, "ro.build.version.security_patch") ?: ev.otaMetadata["post-security-patch-level"]
                ?: ev.payload?.securityPatchLevel ?: ev.bootImages.firstNotNullOfOrNull { it.patchLevel },
            romHint = rom, socFamily = soc,
        )
    }

    private fun reportStructure(kind: FirmwareKind, container: ContainerType, vfs: List<VEntry>, ev: Evidence, partitions: List<PartitionInfo>) {
        val roles = partitions.map { it.role }.toSet()
        if (container == ContainerType.UNSUPPORTED) return
        if (ev.payload != null || vfs.any { it.base == "payload.bin" }) {
            if (ev.payload?.isIncremental == true)
                add(FindingCode.PAYLOAD_INCREMENTAL, Severity.BLOCKER, "Incremental OTA — contains only a delta against a previous build",
                    "payload.bin uses delta operations (needs the exact source images). Download the *full* OTA or factory image instead.")
            else add(FindingCode.PAYLOAD_BIN_NEEDS_EXTRACTION, Severity.WARNING, "A/B OTA: partitions are inside payload.bin",
                "The images must be extracted from payload.bin before booting. Full OTAs can be unpacked; the app does this on boot preparation.")
            if (ev.payload?.isPartial == true) add(FindingCode.OTA_PARTIAL, Severity.WARNING, "Partial OTA: only some partitions are included")
        }
        if (ev.blockOta) add(FindingCode.BLOCK_OTA_NEEDS_CONVERSION, Severity.WARNING, "Block-based OTA: system is stored as system.new.dat(.br)",
            "It must be converted to a raw system.img (sdat2img) before it can boot.")
        if (ev.incrementalOta && ev.payload == null)
            add(FindingCode.OTA_INCREMENTAL, Severity.BLOCKER, "Incremental OTA — it patches an existing installation and contains no complete system")
        if (partitions.any { it.format?.contains("sparse") == true } || vfs.any { it.base.contains("sparse") })
            add(FindingCode.SPARSE_NEEDS_CONVERSION, Severity.INFO, "Android sparse images detected — they are converted to raw images when the VM is prepared")
        if (ev.erofsSeen) add(FindingCode.EROFS_NOT_READABLE, Severity.INFO, "Some partitions use EROFS", "They can be mounted by a Linux guest but this tool cannot read inside them to extract build.prop.")
        if (roles.none { it == PartitionRole.SYSTEM || it == PartitionRole.SUPER } && kind != FirmwareKind.ANDROID_X86_ISO && kind != FirmwareKind.ISO_OTHER && kind != FirmwareKind.RAW_DISK_IMAGE && kind != FirmwareKind.BOOT_IMAGE_ONLY && kind != FirmwareKind.UNKNOWN && ev.payload == null)
            add(FindingCode.NO_SYSTEM_IMAGE, Severity.BLOCKER, "No system partition found in this package")
        if (kind == FirmwareKind.SAMSUNG_ODIN) {
            if (roles.none { it == PartitionRole.SYSTEM || it == PartitionRole.SUPER })
                add(FindingCode.MULTIPLE_PACKAGES_NEEDED, Severity.BLOCKER, "This Odin package has no system/super image",
                    "Samsung splits firmware into AP (Android), BL (bootloader), CP (modem) and CSC (carrier) files. Import the AP file — it holds boot and system/super.")
            else if (roles.any { it == PartitionRole.BOOTLOADER || it == PartitionRole.MODEM })
                add(FindingCode.SAMSUNG_EXTRA_FILES, Severity.INFO, "Bootloader/modem blobs are ignored", "They only matter on real hardware.")
        }
        if (roles.none { it == PartitionRole.BOOT || it == PartitionRole.KERNEL || it == PartitionRole.INIT_BOOT } &&
            kind in setOf(FirmwareKind.SAMSUNG_ODIN, FirmwareKind.FASTBOOT_FACTORY, FirmwareKind.OTA_BLOCK_BASED, FirmwareKind.OTA_FILE_BASED, FirmwareKind.OTA_AB_PAYLOAD) &&
            ev.updaterScript?.partitionsTouched?.contains("boot") != true && ev.payload == null && !vfs.any { it.base.startsWith("boot") })
            add(FindingCode.NO_BOOT_IMAGE, Severity.WARNING, "No boot image found — there is no kernel to start")
        if (partitions.any { it.role == PartitionRole.VBMETA })
            add(FindingCode.VERITY_AVB, Severity.INFO, "Android Verified Boot (vbmeta) present",
                "Boot is attempted with verifiedbootstate=orange so verification failures don't stop init.")
    }
}

package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.BootImageParser
import dev.firmwarebooter.analyzer.BootStrategy
import dev.firmwarebooter.analyzer.FileRandomAccess
import dev.firmwarebooter.analyzer.FirmwareReport
import dev.firmwarebooter.analyzer.GuestArch
import dev.firmwarebooter.analyzer.ImageFormat
import dev.firmwarebooter.analyzer.LpMetadata
import dev.firmwarebooter.analyzer.Magic
import dev.firmwarebooter.analyzer.AnalysisCancelled
import dev.firmwarebooter.analyzer.alignUpPublic
import dev.firmwarebooter.analyzer.readUpToPublic
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile

/**
 * Turns an imported firmware file into the raw files QEMU can boot: kernel, ramdisk, one raw image per
 * partition and a sparse user-data disk. Work is cached in `<vmDir>/runtime` and redone only when the firmware changes.
 */
class ImagePreparer(
    private val progress: (stage: String, done: Long, total: Long) -> Unit = { _, _, _ -> },
    private val isCancelled: () -> Boolean = { false },
) {
    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true; encodeDefaults = true }

    fun fingerprint(report: FirmwareReport, cfg: VmConfig) =
        "${report.fileSize}:${report.digests?.sha256 ?: report.fileName}:${cfg.arch}"

    /** Returns the cached preparation if it still matches the firmware and all files exist. */
    fun cached(report: FirmwareReport, cfg: VmConfig, vmDir: File): PreparedBoot? {
        val f = File(vmDir, "runtime/prepared.json")
        if (!f.exists()) return null
        val p = runCatching { json.decodeFromString<PreparedBoot>(f.readText()) }.getOrNull() ?: return null
        if (p.sourceFingerprint != fingerprint(report, cfg)) return null
        val files = listOfNotNull(p.kernel, p.ramdisk, p.cdrom) + p.drives.map { it.path }
        return p.takeIf { files.all { File(it).exists() } }
    }

    fun prepare(report: FirmwareReport, firmwareFile: File, vmDir: File, cfg: VmConfig): PreparedBoot {
        cached(report, cfg, vmDir)?.let { c ->
            // user data size may have been raised in settings
            ensureUserData(File(vmDir, "runtime/data.img"), cfg.storageGb)
            return c
        }
        val runtime = File(vmDir, "runtime").also { it.mkdirs() }
        val strategy = report.boot.strategy
        if (strategy == BootStrategy.NONE) {
            throw PrepareException("This firmware can't be started: " + (report.boot.reasons.firstOrNull() ?: report.boot.summary))
        }
        val result = try {
            when (strategy) {
                BootStrategy.ISO_CDROM -> prepareIso(firmwareFile, runtime, cfg)
                BootStrategy.DISK_IMAGE -> prepareDisk(firmwareFile, runtime)
                BootStrategy.KERNEL_DIRECT -> prepareKernel(report, firmwareFile, runtime, cfg)
                BootStrategy.NONE -> error("unreachable")
            }
        } catch (e: PrepareException) { throw e }
        catch (e: AnalysisCancelled) { throw e }
        catch (e: IOException) { throw PrepareException("Preparing images failed: ${e.message}", e) }
        val withFp = result.copy(sourceFingerprint = fingerprint(report, cfg))
        File(runtime, "prepared.json").writeText(json.encodeToString(PreparedBoot.serializer(), withFp))
        return withFp
    }

    private fun check() { if (isCancelled()) throw AnalysisCancelled() }

    private fun ensureUserData(file: File, gb: Int): File {
        file.parentFile?.mkdirs()
        RandomAccessFile(file, "rw").use { if (it.length() < gb * 1024L * 1024 * 1024) it.setLength(gb * 1024L * 1024 * 1024) }
        return file
    }

    private fun prepareIso(fw: File, runtime: File, cfg: VmConfig): PreparedBoot {
        val iso = if (Magic.detect(FileRandomAccess(fw).use { it.readAtMost(0, Magic.SNIFF_BYTES) }) == ImageFormat.ISO9660) fw else {
            // gz/lz4 wrapped ISO: unpack once
            val dest = File(runtime, "boot.iso")
            progress("Unpacking ISO", 0, 0)
            fw.inputStream().use { Extractors.materialize(it, dest) }
            dest
        }
        val data = ensureUserData(File(runtime, "data.img"), cfg.storageGb)
        return PreparedBoot(BootStrategy.ISO_CDROM, cdrom = iso.absolutePath, drives = listOf(DriveSpec(data.absolutePath, "data")),
            notes = listOf("Choose the live/installer entry in the boot menu. Installing to the data disk makes changes persistent."))
    }

    private fun prepareDisk(fw: File, runtime: File): PreparedBoot {
        val head = FileRandomAccess(fw).use { it.readAtMost(0, Magic.SNIFF_BYTES) }
        val (path, fmt) = when (Magic.detect(head)) {
            ImageFormat.QCOW2 -> fw to "qcow2"
            ImageFormat.VDI -> fw to "vdi"
            ImageFormat.GZIP, ImageFormat.LZ4_FRAME, ImageFormat.LZ4_LEGACY -> {
                val dest = File(runtime, "disk.img"); progress("Unpacking disk image", 0, 0)
                fw.inputStream().use { Extractors.materialize(it, dest) }; dest to "raw"
            }
            else -> fw to "raw"
        }
        return PreparedBoot(BootStrategy.DISK_IMAGE, drives = listOf(DriveSpec(path.absolutePath, "disk", format = fmt)),
            notes = listOf("The imported disk image is used directly; changes are written to it."))
    }

    // ---------------------------------------------------------------------------------------------

    private val partitionNames = listOf("system", "system_ext", "product", "vendor", "odm", "vendor_dlkm", "odm_dlkm", "system_dlkm")

    private fun prepareKernel(report: FirmwareReport, fw: File, runtime: File, cfg: VmConfig): PreparedBoot {
        val work = File(runtime, "work").also { it.deleteRecursively(); it.mkdirs() }
        val images = File(runtime, "images").also { it.deleteRecursively(); it.mkdirs() }
        val notes = ArrayList<String>()
        FirmwareSource.open(fw, report.fileName, work).use { src ->
            // 1. Normalise exotic inputs (payload.bin, block OTA) into plain image entries.
            val raw = LinkedHashMap<String, File>() // base partition name -> raw image
            src.find("payload.bin")?.let { e ->
                progress("Copying payload.bin", 0, e.size)
                val payload = File(work, "payload.bin")
                e.open().use { i -> payload.outputStream().use { o -> i.copyTo(o, 1 shl 20) } }
                check()
                val extracted = Extractors.extractPayload(payload, images, { it in partitionNames || it == "boot" || it == "init_boot" || it == "vendor_boot" }) { p, d, t -> check(); progress("Extracting $p from payload.bin", d, t) }
                extracted.forEach { raw[it.nameWithoutExtension] = it }
                payload.delete()
            }
            for (dat in src.findAll { it.base.contains(".new.dat") }) {
                val part = dat.base.substringBefore(".new.dat")
                val tl = src.find("$part.transfer.list") ?: throw PrepareException("Missing $part.transfer.list next to ${dat.base}")
                progress("Converting ${dat.base}", 0, 0)
                val dest = File(images, "$part.img")
                dat.open().use { d ->
                    Extractors.convertBlockOta(tl.open().use { String(it.readAllBytes()) }, d, dat.base.endsWith(".br"), dest) { check(); progress("Converting ${dat.base}", it, 0) }
                }
                raw[part] = dest
            }

            // 2. Partition images from explicit files
            fun stripped(b: String) = b.removeSuffix(".lz4").removeSuffix(".gz").removeSuffix(".br")
            for (e in src.entries) {
                val core = stripped(e.base).replace(Regex("""\.(ext4|f2fs|erofs|raw)(?=\.|$)"""), "")
                val m = Regex("""^([a-z_]+?)(?:_a)?\.(?:img|simg)$""").find(core) ?: continue
                val name = m.groupValues[1]
                if (name in partitionNames && name !in raw) {
                    progress("Unpacking ${e.base}", 0, e.size); check()
                    val dest = File(images, "$name.img")
                    e.open().use { Extractors.materialize(it, dest) { n -> check(); progress("Unpacking ${e.base}", n, 0) } }
                    raw[name] = dest
                }
            }
            // 3. Dynamic partitions
            if (raw["system"] == null) {
                src.entries.firstOrNull { stripped(it.base).replace(Regex("""\.(ext4|f2fs|erofs|raw)(?=\.|$)"""), "") == "super.img" }?.let { e ->
                    progress("Unpacking ${e.base}", 0, e.size)
                    val superRaw = File(work, "super.raw")
                    e.open().use { Extractors.materialize(it, superRaw) { n -> check(); progress("Unpacking ${e.base}", n, 0) } }
                    FileRandomAccess(superRaw).use { ra ->
                        val parts = LpMetadata.parse(ra)
                        for (p in parts) {
                            val base = p.baseName
                            if (base !in partitionNames || p.sizeBytes == 0L || base in raw) continue
                            if (p.name.endsWith("_b") && parts.any { it.name == base + "_a" }) continue
                            val dest = File(images, "$base.img")
                            progress("Splitting $base from super", 0, p.sizeBytes); check()
                            Extractors.copyRegion(LpMetadata.openPartition(ra, p), dest)
                            raw[base] = dest
                        }
                    }
                    superRaw.delete()
                }
            }
            val system = raw["system"] ?: throw PrepareException(
                if (report.kind == dev.firmwarebooter.analyzer.FirmwareKind.OTA_FILE_BASED || src.entries.any { it.path.startsWith("system/") })
                    "This is a file-based OTA (a system/ folder inside the zip). It must be packed into a partition image first, which this app can't do on-device."
                else "No system image could be unpacked from this firmware.",
            )

            // 4. Kernel + ramdisk
            val boot = extractKernel(src, raw, images, work)
            val kernel = boot.kernel ?: throw PrepareException("No kernel found (no boot.img or kernel file in the firmware). Without a kernel the system can't start.")
            if (boot.ramdisk == null) notes.add("No ramdisk found; the kernel will try to mount a root filesystem directly.")

            // 5. Assemble drives (order matters for /dev/vdX)
            val drives = ArrayList<DriveSpec>()
            for (n in partitionNames) raw[n]?.let { drives.add(DriveSpec(it.absolutePath, n, readOnly = true)) }
            val data = ensureUserData(File(runtime, "data.img"), cfg.storageGb)
            drives.add(DriveSpec(data.absolutePath, "userdata"))
            notes.add("Phone ROMs expect their original hardware; this boot uses generic virtual hardware.")
            work.deleteRecursively()
            return PreparedBoot(
                BootStrategy.KERNEL_DIRECT, kernel = kernel.absolutePath, ramdisk = boot.ramdisk?.absolutePath,
                kernelCmdline = QemuCommandBuilder.androidCmdline(cfg.arch, boot.cmdline), drives = drives, notes = notes,
            )
        }
    }

    private class BootParts(val kernel: File?, val ramdisk: File?, val cmdline: String)

    private fun extractKernel(src: FirmwareSource, raw: Map<String, File>, images: File, work: File): BootParts {
        // Explicit kernel/ramdisk files (AOSP emulator system images, Android-x86 installs)
        val kernelEntry = src.find("kernel-ranchu", "kernel-ranchu-64", "kernel-qemu", "kernel", "zimage", "image", "image.gz", "bzimage", "vmlinuz", "vmlinux")
        val rdEntry = src.find("ramdisk.img", "initrd.img")
        if (kernelEntry != null) {
            val k = File(images, "kernel"); kernelEntry.open().use { i -> k.outputStream().use { o -> i.copyTo(o, 1 shl 20) } }
            val r = rdEntry?.let { e -> File(images, "ramdisk.img").also { f -> e.open().use { i -> f.outputStream().use { o -> i.copyTo(o, 1 shl 20) } } } }
            return BootParts(k, r, "")
        }
        // boot.img / init_boot.img / vendor_boot.img — from payload extraction or the archive
        fun streamOf(name: String): InputStream? = raw[name]?.inputStream()
            ?: src.entries.firstOrNull { it.base.removeSuffix(".lz4").removeSuffix(".gz") in setOf("$name.img", "${name}_a.img") }?.open?.invoke()
        val bootStream = streamOf("boot") ?: return BootParts(null, rdEntry?.let { e -> File(images, "ramdisk.img").also { f -> e.open().use { i -> f.outputStream().use { o -> i.copyTo(o, 1 shl 20) } } } }, "")
        var cmdline = ""
        val kernelFile = File(images, "kernel")
        var bootRamdisk: File? = null
        Extractors.decode(bootStream).use { s ->
            val head = s.readUpToPublic(1664)
            val lay = try { BootImageParser.parseLayout(head) } catch (e: IOException) { throw PrepareException("boot.img is not a valid Android boot image") }
            cmdline = lay.cmdline.trim()
            var pos = head.size.toLong()
            s.skipPublic(lay.kernelOffset - pos); pos = lay.kernelOffset
            copyN(s, kernelFile, lay.kernelSize); pos += lay.kernelSize
            if (lay.ramdiskSize > 0) {
                s.skipPublic(lay.ramdiskOffset - pos)
                bootRamdisk = File(images, "ramdisk-boot.img").also { copyN(s, it, lay.ramdiskSize) }
            }
        }
        // If the kernel is wrapped (lz4), unwrap so QEMU can load it.
        val kHead = kernelFile.inputStream().use { it.readUpToPublic(8) }
        if (Magic.detect(kHead) == ImageFormat.LZ4_FRAME || Magic.detect(kHead) == ImageFormat.LZ4_LEGACY) {
            val unwrapped = File(images, "kernel.raw")
            kernelFile.inputStream().use { Extractors.decode(it).use { d -> unwrapped.outputStream().use { o -> d.copyTo(o, 1 shl 20) } } }
            unwrapped.copyTo(kernelFile, overwrite = true); unwrapped.delete()
        }
        // Generic ramdisk lives in init_boot on Android 13+; vendor ramdisk in vendor_boot. Concatenated cpio archives are valid initramfs.
        val pieces = ArrayList<File>()
        streamOf("vendor_boot")?.let { vs -> extractVendorRamdisk(vs, File(images, "ramdisk-vendor.img"))?.let { pieces.add(it) } }
        val initBoot = streamOf("init_boot")?.let { s ->
            Extractors.decode(s).use { d ->
                val h = d.readUpToPublic(1664)
                val l = BootImageParser.parseLayout(h)
                d.skipPublic(l.ramdiskOffset - h.size)
                File(images, "ramdisk-init.img").also { copyN(d, it, l.ramdiskSize) }
            }
        }
        (initBoot ?: bootRamdisk)?.let { pieces.add(it) }
        val ramdisk = when (pieces.size) {
            0 -> rdEntry?.let { e -> File(images, "ramdisk.img").also { f -> e.open().use { i -> f.outputStream().use { o -> i.copyTo(o, 1 shl 20) } } } }
            1 -> pieces[0]
            else -> File(images, "ramdisk.img").also { out -> out.outputStream().use { o -> pieces.forEach { p -> p.inputStream().use { it.copyTo(o, 1 shl 20) } } } }
        }
        return BootParts(kernelFile, ramdisk, cmdline)
    }

    /** vendor_boot header v3/v4: returns the vendor ramdisk (all fragments) as a file. */
    private fun extractVendorRamdisk(input: InputStream, dest: File): File? = try {
        Extractors.decode(input).use { s ->
            val h = s.readUpToPublic(2112)
            if (h.size < 2112 || String(h, 0, 8) != "VNDRBOOT") return null
            fun le32(o: Int) = (h[o].toLong() and 0xff) or ((h[o + 1].toLong() and 0xff) shl 8) or ((h[o + 2].toLong() and 0xff) shl 16) or ((h[o + 3].toLong() and 0xff) shl 24)
            val page = le32(12); val rdSize = le32(24); val headerSize = le32(2096)
            val start = alignUpPublic(headerSize, page)
            s.skipPublic(start - h.size)
            copyN(s, dest, rdSize)
            dest
        }
    } catch (e: IOException) { null }

    private fun copyN(s: InputStream, dest: File, n: Long) {
        dest.outputStream().buffered().use { o ->
            val buf = ByteArray(1 shl 16); var left = n
            while (left > 0) {
                val r = s.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
                if (r < 0) throw IOException("boot image truncated")
                o.write(buf, 0, r); left -= r
            }
        }
    }

    private fun InputStream.skipPublic(n: Long) {
        var left = n
        if (left < 0) throw IOException("negative skip")
        val buf = ByteArray(1 shl 16)
        while (left > 0) { val r = read(buf, 0, minOf(buf.size.toLong(), left).toInt()); if (r < 0) throw IOException("unexpected end of image"); left -= r }
    }
}

package dev.firmwarebooter.analyzer

import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.util.zip.GZIPInputStream

/** Parses Android boot.img (header v0–v4): OS version, cmdline, kernel arch and ramdisk contents. */
object BootImageParser {
    private const val MAX_RAMDISK = 96L * 1024 * 1024

    /** Raw header facts, used both for analysis and for extracting kernel/ramdisk later. */
    data class Layout(
        val headerVersion: Int, val pageSize: Int, val kernelSize: Long, val ramdiskSize: Long,
        val kernelOffset: Long, val ramdiskOffset: Long, val osVersionRaw: Long, val cmdline: String,
    )

    fun parseLayout(h: ByteArray): Layout {
        if (h.size < 48 || !h.startsWith(ascii("ANDROID!"))) throw IOException("Not a boot.img")
        val hv = h.le32(40).toInt().let { if (it in 0..8) it else 0 }
        return if (hv >= 3) {
            val kernel = h.le32(8); val ramdisk = h.le32(12)
            val page = 4096
            val cmd = h.cString(44, 1536)
            Layout(hv, page, kernel, ramdisk, page.toLong(), page + alignUp(kernel, page.toLong()), h.le32(16), cmd)
        } else {
            val kernel = h.le32(8); val ramdisk = h.le32(16)
            var page = h.le32(36).toInt()
            if (page < 512 || page > 1 shl 20 || (page and (page - 1)) != 0) page = 2048
            val cmd = h.cString(64, 512) + (if (h.size >= 608 + 1024) h.cString(608, 1024) else "")
            Layout(hv, page, kernel, ramdisk, page.toLong(), page + alignUp(kernel, page.toLong()), h.le32(44), cmd)
        }
    }

    fun decodeOsVersion(raw: Long): Triple<String?, Int?, String?> {
        if (raw == 0L) return Triple(null, null, null)
        val v = (raw ushr 11).toInt()
        val a = (v ushr 14) and 0x7f; val b = (v ushr 7) and 0x7f; val c = v and 0x7f
        val patch = (raw and 0x7ff).toInt()
        val year = (patch ushr 4) + 2000; val month = patch and 0xf
        if (a == 0 || a > 40) return Triple(null, null, null)
        val patchStr = if (month in 1..12) "%04d-%02d".format(year, month) else null
        return Triple("$a.$b.$c", AndroidVersions.apiFromBootOsVersion(a, b, c), patchStr)
    }

    /** Streams [input] (a boot.img) and extracts what analysis needs. Does not buffer the kernel. */
    fun analyze(source: String, input: InputStream): BootImageInfo {
        // Headers v0-v4 all fit in 1664 bytes; the kernel starts at the next page boundary (>= 2048 in practice).
        val head = input.readUpTo(1664)
        val lay = parseLayout(head)
        val (osv, api, patch) = decodeOsVersion(lay.osVersionRaw)
        // Skip to the kernel and sniff its first bytes.
        var pos = head.size.toLong()
        val toKernel = lay.kernelOffset - pos
        if (toKernel < 0) throw IOException("Unsupported boot image page size ${lay.pageSize}")
        if (toKernel > 0) { input.skipFully(toKernel); pos += toKernel }
        val kernelPrefix = input.readUpTo(minOf(lay.kernelSize, 4096).toInt())
        pos += kernelPrefix.size
        val (karch, kcomp) = KernelSniffer.sniff(kernelPrefix)
        var props = emptyMap<String, String>()
        var hints = emptyList<String>()
        var rdComp: String? = null
        if (lay.ramdiskSize in 1..MAX_RAMDISK) {
            val toRd = lay.ramdiskOffset - pos
            if (toRd >= 0) {
                input.skipFully(toRd)
                val rd = input.readUpTo(lay.ramdiskSize.toInt())
                if (rd.size.toLong() == lay.ramdiskSize) {
                    val r = Ramdisk.inspect(rd)
                    props = r.props; hints = r.hints; rdComp = r.compression
                }
            }
        }
        return BootImageInfo(
            source = source, headerVersion = lay.headerVersion, kernelSize = lay.kernelSize, ramdiskSize = lay.ramdiskSize,
            pageSize = lay.pageSize, osVersion = osv, osApiLevel = api, patchLevel = patch, cmdline = lay.cmdline.trim(),
            kernelArch = karch, kernelCompression = kcomp, ramdiskCompression = rdComp, ramdiskProps = props, ramdiskHints = hints,
            offsetKernel = lay.kernelOffset, offsetRamdisk = lay.ramdiskOffset,
        )
    }
}

object KernelSniffer {
    /** Returns (architecture, compression) from the first bytes of a kernel image. */
    fun sniff(p: ByteArray): Pair<KernelArch, String?> {
        when (Magic.detect(p)) {
            ImageFormat.GZIP -> return try { sniff(GZIPInputStream(ByteArrayInputStream(p)).readUpTo(128)).first to "gzip" } catch (e: Exception) { KernelArch.UNKNOWN to "gzip" }
            ImageFormat.LZ4_LEGACY, ImageFormat.LZ4_FRAME -> return try { sniff(Lz4InputStream(ByteArrayInputStream(p)).readUpTo(128)).first to "lz4" } catch (e: Exception) { KernelArch.UNKNOWN to "lz4" }
            ImageFormat.BZIP2 -> return KernelArch.UNKNOWN to "bzip2"
            ImageFormat.XZ -> return KernelArch.UNKNOWN to "xz"
            else -> {}
        }
        if (p.size < 64) return KernelArch.UNKNOWN to null
        if (p.startsWith(ascii("ARMd"), 56)) return KernelArch.ARM64 to null
        if (p.le32(36) == 0x016F2818L) return KernelArch.ARM32 to null
        if (p.size > 0x206 && p.startsWith(ascii("HdrS"), 0x202)) {
            // 64-bit entry point flag (xloadflags bit0) lives at 0x236 in protocol ≥ 2.12
            val x64 = p.size > 0x237 && (p.u8(0x236) and 1) != 0
            return (if (x64) KernelArch.X86_64 else KernelArch.X86) to null
        }
        if (p.u8(0) == 0x7f && p.startsWith(ascii("ELF"), 1)) {
            val machine = p.le16(18)
            return when (machine) {
                3 -> KernelArch.X86; 62 -> KernelArch.X86_64; 40 -> KernelArch.ARM32; 183 -> KernelArch.ARM64
                8, 10 -> KernelArch.MIPS; else -> KernelArch.UNKNOWN
            } to null
        }
        // MediaTek wraps kernels in a 512-byte header (0x88168858).
        if (p.le32(0) == 0x88168858L && p.size >= 520) return sniff(p.copyOfRange(512, p.size)).let { it.first to (it.second ?: "mtk-wrapped") }
        return KernelArch.UNKNOWN to null
    }
}

object Ramdisk {
    class Result(val props: Map<String, String>, val hints: List<String>, val compression: String?)

    private val propFiles = setOf("default.prop", "prop.default", "system/etc/prop.default", "system/build.prop", "vendor/build.prop", "build.prop", "boot.prop")

    fun inspect(data: ByteArray): Result {
        val fmt = Magic.detect(data.copyOf(minOf(data.size, 8)))
        val (stream, comp) = when (fmt) {
            ImageFormat.GZIP -> GZIPInputStream(ByteArrayInputStream(data)) to "gzip"
            ImageFormat.LZ4_LEGACY, ImageFormat.LZ4_FRAME -> Lz4InputStream(ByteArrayInputStream(data)) to "lz4"
            ImageFormat.CPIO -> ByteArrayInputStream(data) to "none"
            ImageFormat.BZIP2 -> return Result(emptyMap(), emptyList(), "bzip2")
            ImageFormat.XZ -> return Result(emptyMap(), emptyList(), "xz")
            ImageFormat.ZSTD -> return Result(emptyMap(), emptyList(), "zstd")
            else -> return Result(emptyMap(), emptyList(), "unknown")
        }
        val props = LinkedHashMap<String, String>()
        val hints = LinkedHashSet<String>()
        try {
            stream.use { s ->
                while (true) {
                    val hdr = s.readUpTo(110)
                    if (hdr.size < 110 || !hdr.startsWith(ascii("070701"))) break
                    fun hex(o: Int) = String(hdr, o, 8, Charsets.US_ASCII).toLong(16)
                    val mode = hex(14); val size = hex(54); val nameLen = hex(94).toInt()
                    val nameBytes = ByteArray(nameLen); s.readFully(nameBytes)
                    val name = String(nameBytes, 0, nameLen - 1, Charsets.UTF_8).removePrefix("./")
                    s.skipFully((4 - (110 + nameLen) % 4) % 4L)
                    if (name == "TRAILER!!!") break
                    val isFile = (mode and 0xF000L) == 0x8000L
                    if (isFile && name in propFiles && size < 256 * 1024) {
                        val content = ByteArray(size.toInt()); s.readFully(content)
                        props.putAll(BuildProps.parse(content))
                    } else if (size > 0) {
                        s.skipFully(size)
                    }
                    s.skipFully((4 - size % 4) % 4)
                    val base = name.substringAfterLast('/')
                    if (Regex("""^(init|fstab|ueventd)\.[A-Za-z0-9_.-]+(\.rc)?$""").matches(base) || name.startsWith("first_stage_ramdisk") && base.startsWith("fstab"))
                        hints.add(base)
                    if (hints.size > 60) break
                }
            }
        } catch (_: IOException) {
            // Truncated or corrupt ramdisk: keep whatever we found.
        }
        return Result(props, hints.toList(), comp)
    }
}

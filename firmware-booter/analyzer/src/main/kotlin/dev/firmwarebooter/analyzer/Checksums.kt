package dev.firmwarebooter.analyzer

import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest

object Checksums {
    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    /**
     * Streams [file] once, computing MD5/SHA-1/SHA-256, plus the MD5 of the first [md5PrefixLength] bytes
     * (used to verify Samsung .tar.md5 files, whose hash excludes the appended hash line).
     */
    fun digests(
        file: File,
        md5PrefixLength: Long? = null,
        cancelled: () -> Boolean = { false },
        progress: (Long) -> Unit = {},
    ): Pair<FileDigests, String?> {
        val md5 = MessageDigest.getInstance("MD5")
        val sha1 = MessageDigest.getInstance("SHA-1")
        val sha256 = MessageDigest.getInstance("SHA-256")
        var prefixMd5: String? = null
        val buf = ByteArray(1 shl 20)
        var pos = 0L
        FileInputStream(file).use { s ->
            if (md5PrefixLength == 0L) prefixMd5 = hex(MessageDigest.getInstance("MD5").digest())
            while (true) {
                if (cancelled()) throw AnalysisCancelled()
                val n = s.read(buf)
                if (n < 0) break
                val before = pos
                if (md5PrefixLength != null && prefixMd5 == null && before + n >= md5PrefixLength) {
                    // Snapshot MD5 exactly at the prefix boundary.
                    val cut = (md5PrefixLength - before).toInt()
                    val snap = md5.clone() as MessageDigest
                    snap.update(buf, 0, cut)
                    prefixMd5 = hex(snap.digest())
                }
                md5.update(buf, 0, n); sha1.update(buf, 0, n); sha256.update(buf, 0, n)
                pos += n
                progress(pos)
            }
        }
        return FileDigests(hex(md5.digest()), hex(sha1.digest()), hex(sha256.digest())) to prefixMd5
    }

    /** Streams [s] fully, returning the CRC-32 and (optionally) feeding extra digests. */
    fun crc32(s: InputStream, cancelled: () -> Boolean, extra: MessageDigest? = null, progress: (Int) -> Unit = {}): Long {
        val crc = java.util.zip.CRC32()
        val buf = ByteArray(256 * 1024)
        while (true) {
            if (cancelled()) throw AnalysisCancelled()
            val n = s.read(buf)
            if (n < 0) break
            crc.update(buf, 0, n)
            extra?.update(buf, 0, n)
            progress(n)
        }
        return crc.value
    }

    /** Which algorithm a user-pasted hex string most likely is. */
    fun algorithmFor(hex: String): String? = when (hex.trim().length) { 32 -> "MD5"; 40 -> "SHA-1"; 64 -> "SHA-256"; else -> null }
}

class AnalysisCancelled : RuntimeException("Analysis cancelled")

fun interface ProgressListener {
    fun onProgress(stage: String, done: Long, total: Long)
}

enum class HostCpu { ARM64, ARM32, X86_64, X86, UNKNOWN;
    val family: CpuFamily? get() = when (this) { ARM64, ARM32 -> CpuFamily.ARM; X86_64, X86 -> CpuFamily.X86; UNKNOWN -> null }
}

data class AnalyzerOptions(
    /** Fully decompress every archive member to check CRC-32s (slower, catches truncated/corrupt downloads). */
    val deepVerify: Boolean = true,
    /** Optional hash (MD5/SHA-1/SHA-256 hex) supplied by the user from the download page. */
    val expectedChecksum: String? = null,
    /** Scratch directory for decompressed images; defaults to the system temp dir. */
    val workDir: File? = null,
    /** Largest image (after decompression) the analyzer will unpack to look inside. */
    val maxMaterializeBytes: Long = 4L shl 30,
    val hostCpu: HostCpu = HostCpu.UNKNOWN,
    /** Name shown/used for heuristics when the file on disk has a generated name (e.g. a cache copy). */
    val originalFileName: String? = null,
)

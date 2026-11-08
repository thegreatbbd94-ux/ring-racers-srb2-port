package dev.firmwarebooter.analyzer

import java.io.IOException
import java.io.InputStream

/** Tiny protobuf wire-format reader — just enough for the update_engine manifest. */
internal class ProtoReader(private val buf: ByteArray, private var pos: Int = 0, private val end: Int = buf.size) {
    fun hasMore() = pos < end

    fun readVarint(): Long {
        var shift = 0
        var result = 0L
        while (true) {
            if (pos >= end) throw IOException("Truncated protobuf varint")
            val b = buf[pos++].toInt() and 0xff
            result = result or ((b and 0x7f).toLong() shl shift)
            if (b and 0x80 == 0) return result
            shift += 7
            if (shift > 63) throw IOException("Varint too long")
        }
    }

    /** Returns (fieldNumber, wireType). */
    fun readTag(): Pair<Int, Int> {
        val t = readVarint()
        return (t ushr 3).toInt() to (t and 7).toInt()
    }

    fun readBytesField(): Pair<Int, Int> {
        val len = readVarint().toInt()
        if (len < 0 || pos + len > end) throw IOException("Truncated protobuf field")
        val start = pos
        pos += len
        return start to len
    }

    fun readString(): String { val (s, l) = readBytesField(); return String(buf, s, l, Charsets.UTF_8) }
    fun sub(start: Int, len: Int) = ProtoReader(buf, start, start + len)

    fun skip(wireType: Int) {
        when (wireType) {
            0 -> readVarint()
            1 -> pos += 8
            2 -> readBytesField()
            5 -> pos += 4
            else -> throw IOException("Unsupported protobuf wire type $wireType")
        }
        if (pos > end) throw IOException("Truncated protobuf data")
    }
}

/** Parser for A/B OTA `payload.bin` headers and `DeltaArchiveManifest`. */
object PayloadParser {
    const val MAGIC = "CrAU"
    const val MAX_MANIFEST = 96L * 1024 * 1024

    private val opNames = mapOf(
        0 to "REPLACE", 1 to "REPLACE_BZ", 2 to "MOVE", 3 to "BSDIFF", 4 to "SOURCE_COPY", 5 to "SOURCE_BSDIFF",
        6 to "ZERO", 7 to "DISCARD", 8 to "REPLACE_XZ", 9 to "PUFFDIFF", 10 to "BROTLI_BSDIFF", 11 to "ZUCCHINI",
        12 to "LZ4DIFF_BSDIFF", 13 to "LZ4DIFF_PUFFDIFF", 14 to "REPLACE_ZSTD",
    )
    private val deltaOps = setOf(2, 3, 4, 5, 9, 10, 11, 12, 13)

    /** Reads the header and manifest from the start of [input]. Throws IOException if it is not a payload. */
    fun parse(input: InputStream): PayloadInfo {
        val head = input.readUpTo(24)
        if (head.size < 20 || !head.startsWith(ascii(MAGIC))) throw IOException("Missing CrAU magic")
        val version = head.be64(4)
        val manifestSize = head.be64(12)
        if (version != 2L && version != 1L) throw IOException("Unsupported payload version $version")
        if (manifestSize <= 0 || manifestSize > MAX_MANIFEST) throw IOException("Implausible manifest size $manifestSize")
        // Version 2 has a 4-byte metadata signature size after the manifest size (header = 24 bytes).
        val manifest = if (head.size >= 24) {
            val m = ByteArray(manifestSize.toInt()); input.readFully(m); m
        } else throw IOException("Truncated payload header")
        return parseManifest(version, manifestSize, manifest)
    }

    fun parseManifest(version: Long, manifestSize: Long, m: ByteArray): PayloadInfo {
        val r = ProtoReader(m)
        var blockSize = 4096L
        var minor = 0L
        var maxTs: Long? = null
        var partial = false
        var spl: String? = null
        var vabc = false
        val parts = ArrayList<PayloadPartition>()
        val dyn = ArrayList<String>()
        val opCounts = java.util.TreeMap<String, Int>()
        while (r.hasMore()) {
            val (f, w) = r.readTag()
            when {
                f == 3 && w == 0 -> blockSize = r.readVarint()
                f == 12 && w == 0 -> minor = r.readVarint()
                f == 14 && w == 0 -> maxTs = r.readVarint()
                f == 16 && w == 0 -> partial = r.readVarint() != 0L
                f == 18 && w == 2 -> spl = r.readString()
                f == 13 && w == 2 -> {
                    val (s, l) = r.readBytesField()
                    parts.add(parsePartition(r.sub(s, l), m, opCounts))
                }
                f == 15 && w == 2 -> {
                    val (s, l) = r.readBytesField()
                    val dr = r.sub(s, l)
                    while (dr.hasMore()) {
                        val (df, dw) = dr.readTag()
                        when {
                            df == 1 && dw == 2 -> { // DynamicPartitionGroup
                                val (gs, gl) = dr.readBytesField()
                                val gr = dr.sub(gs, gl)
                                while (gr.hasMore()) {
                                    val (gf, gw) = gr.readTag()
                                    if (gf == 3 && gw == 2) dyn.add(gr.readString()) else gr.skip(gw)
                                }
                            }
                            df == 3 && dw == 0 -> vabc = dr.readVarint() != 0L
                            else -> dr.skip(dw)
                        }
                    }
                }
                else -> r.skip(w)
            }
        }
        val incremental = parts.any { it.isIncremental } || opCounts.keys.any { n -> opNames.entries.any { (k, v) -> v == n && k in deltaOps } }
        return PayloadInfo(
            formatVersion = version, manifestSize = manifestSize, blockSize = blockSize, minorVersion = minor,
            isIncremental = incremental, isPartial = partial, securityPatchLevel = spl, maxTimestamp = maxTs,
            partitions = parts, dynamicPartitions = dyn, operationTypes = opCounts, vabc = vabc,
        )
    }

    private fun parsePartition(r: ProtoReader, all: ByteArray, opCounts: MutableMap<String, Int>): PayloadPartition {
        var name = ""
        var size: Long? = null
        var hasOld = false
        var ops = 0
        while (r.hasMore()) {
            val (f, w) = r.readTag()
            when {
                f == 1 && w == 2 -> name = r.readString()
                f == 6 && w == 2 -> { hasOld = true; r.readBytesField() }
                f == 7 && w == 2 -> {
                    val (s, l) = r.readBytesField()
                    val pr = r.sub(s, l)
                    while (pr.hasMore()) {
                        val (pf, pw) = pr.readTag()
                        if (pf == 1 && pw == 0) size = pr.readVarint() else pr.skip(pw)
                    }
                }
                f == 8 && w == 2 -> {
                    ops++
                    val (s, l) = r.readBytesField()
                    val or = r.sub(s, l)
                    while (or.hasMore()) {
                        val (of, ow) = or.readTag()
                        if (of == 1 && ow == 0) {
                            val t = or.readVarint().toInt()
                            val n = opNames[t] ?: "TYPE_$t"
                            opCounts[n] = (opCounts[n] ?: 0) + 1
                            if (t in deltaOps) hasOld = true
                        } else or.skip(ow)
                    }
                }
                else -> r.skip(w)
            }
        }
        return PayloadPartition(name, size, hasOld, ops)
    }
}

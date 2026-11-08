package dev.firmwarebooter.analyzer

import java.io.IOException

/** Android dynamic-partition ("super") LP metadata reader. */
object LpMetadata {
    const val GEOMETRY_OFFSET = 4096L
    private const val GEOMETRY_MAGIC = 0x616c4467L
    private const val HEADER_MAGIC = 0x414C5030L

    data class Partition(val name: String, val sizeBytes: Long, val extents: List<ExtentsRandomAccess.Extent>, val group: String?) {
        /** Name without the A/B slot suffix. */
        val baseName: String get() = name.removeSuffix("_a").removeSuffix("_b")
    }

    /** Parses LP metadata from a *raw* (de-sparsed) super image. Returns the partitions in slot 0. */
    fun parse(super_: RandomAccess): List<Partition> {
        val geo = super_.readFullyAt(GEOMETRY_OFFSET, 52)
        if (geo.le32(0) != GEOMETRY_MAGIC) throw IOException("No LP geometry")
        val maxMetadata = geo.le32(40)
        val slotCount = geo.le32(44)
        // Primary metadata follows the two geometry copies.
        val metaStart = GEOMETRY_OFFSET + 2 * 4096
        val header = super_.readFullyAt(metaStart, 256)
        if (header.le32(0) != HEADER_MAGIC) throw IOException("No LP metadata header")
        val headerSize = header.le32(8).toInt()
        val tablesSize = header.le32(44).toInt()
        if (tablesSize <= 0 || tablesSize > maxMetadata || slotCount < 1) throw IOException("Implausible LP metadata")
        val tables = super_.readFullyAt(metaStart + headerSize, tablesSize)
        fun desc(o: Int) = Triple(header.le32(o).toInt(), header.le32(o + 4).toInt(), header.le32(o + 8).toInt())
        val (pOff, pNum, pSz) = desc(80)
        val (eOff, eNum, eSz) = desc(92)
        val (gOff, gNum, gSz) = desc(104)
        val groups = (0 until gNum).map { tables.cString(gOff + it * gSz, 36) }
        val extentsAll = (0 until eNum).map {
            val o = eOff + it * eSz
            Triple(tables.le64(o), tables.le32(o + 8).toInt(), tables.le64(o + 12))
        }
        return (0 until pNum).map { i ->
            val o = pOff + i * pSz
            val name = tables.cString(o, 36)
            val first = tables.le32(o + 40).toInt()
            val count = tables.le32(o + 44).toInt()
            val group = tables.le32(o + 48).toInt()
            val ex = (first until first + count).map { k ->
                val (sectors, type, data) = extentsAll[k]
                if (type == 0) ExtentsRandomAccess.Extent(data * 512, sectors * 512)
                else ExtentsRandomAccess.Extent(0, sectors * 512, zero = true)
            }
            Partition(name, ex.sumOf { it.length }, ex, groups.getOrNull(group))
        }
    }

    fun openPartition(base: RandomAccess, p: Partition): RandomAccess = ExtentsRandomAccess(base, p.extents)
}

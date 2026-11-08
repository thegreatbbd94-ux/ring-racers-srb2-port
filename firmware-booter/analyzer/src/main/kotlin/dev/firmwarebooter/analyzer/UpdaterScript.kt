package dev.firmwarebooter.analyzer

/** Heuristic parser for Edify `updater-script` files found in recovery-flashable zips. */
object UpdaterScript {
    private val deviceAssert = Regex("""getprop\("ro\.(?:product\.device|build\.product|product\.name|product\.model|product\.board|board\.platform)"\)\s*==\s*"([^"]+)"""")
    private val fingerprintEq = Regex("""(?:getprop\("ro\.build\.fingerprint"\)|file_getprop\("[^"]*",\s*"ro\.build\.fingerprint"\))\s*==\s*"([^"]+)"""")
    private val target = Regex("""ui_print\("\s*Target:\s*([^"]+?)\s*"\)""")
    private val blockUpdate = Regex("""block_image_update\(\s*"([^"]+)"""")
    private val byName = Regex("""by-name/([A-Za-z0-9_]+)""")
    private val mount = Regex("""mount\(\s*"[^"]*"\s*,\s*"[^"]*"\s*,\s*"([^"]+)"""")
    private val extractFile = Regex("""package_extract_file\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)""")
    private val writeRaw = Regex("""write_raw_image\(\s*package_extract_file\(\s*"([^"]+)"\s*\)\s*,\s*"([^"]+)"""")
    private val extractDir = Regex("""package_extract_dir\(\s*"([^"]+)"\s*,\s*"([^"]+)"""")
    private val uiPrint = Regex("""ui_print\("([^"]*)"\)""")

    fun parse(path: String, text: String): UpdaterScriptInfo {
        val devices = LinkedHashSet<String>()
        deviceAssert.findAll(text).forEach { devices.add(it.groupValues[1]) }
        val src = LinkedHashSet<String>()
        fingerprintEq.findAll(text).forEach { src.add(it.groupValues[1]) }
        val tgt = target.find(text)?.groupValues?.get(1)
        val parts = LinkedHashSet<String>()
        byName.findAll(text).forEach { parts.add(it.groupValues[1]) }
        blockUpdate.findAll(text).forEach { m -> m.groupValues[1].substringAfterLast('/').takeIf { it.isNotBlank() }?.let { parts.add(it) } }
        mount.findAll(text).forEach { m -> m.groupValues[1].substringAfterLast('/').takeIf { it.isNotBlank() }?.let { parts.add(it) } }
        writeRaw.findAll(text).forEach { parts.add(it.groupValues[2].substringAfterLast('/')) }
        extractFile.findAll(text).forEach { m ->
            if (m.groupValues[1].endsWith(".img")) parts.add(m.groupValues[2].substringAfterLast('/'))
        }
        extractDir.findAll(text).forEach { parts.add(it.groupValues[1].trim('/')) }
        val usesBlock = text.contains("block_image_update") || text.contains("block_image_verify")
        val usesPatch = text.contains("apply_patch") || text.contains("range_sha1") || text.contains("block_image_verify") || text.contains("imgdiff") || text.contains("bsdiff")
        val banner = uiPrint.findAll(text).map { it.groupValues[1].trim() }.filter { it.isNotEmpty() && it.any(Char::isLetter) }.take(6).toList()
        val incremental = src.isNotEmpty() && (usesPatch || text.contains("apply_patch"))
        return UpdaterScriptInfo(
            path = path, lineCount = text.lineSequence().count(),
            assertedDevices = devices.toList(), targetFingerprint = tgt, sourceFingerprints = src.toList(),
            partitionsTouched = parts.filter { it.isNotBlank() }, usesBlockImageUpdate = usesBlock,
            usesApplyPatch = usesPatch, isIncremental = incremental || text.contains("block_image_verify"), banner = banner,
        )
    }
}

/** Parser for `system.transfer.list` (block-based OTA). */
data class TransferList(val version: Int, val totalBlocks: Long, val commands: Map<String, Int>, val newBlocks: Long) {
    val isIncremental: Boolean get() = commands.keys.any { it in setOf("bsdiff", "imgdiff", "move", "stash", "diff") }

    companion object {
        fun parse(text: String): TransferList? {
            val lines = text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
            if (lines.size < 4) return null
            val version = lines[0].toIntOrNull() ?: return null
            val total = lines[1].toLongOrNull() ?: return null
            var idx = 2
            if (version >= 2) idx = 4
            val counts = LinkedHashMap<String, Int>()
            var newBlocks = 0L
            for (i in idx until lines.size) {
                val parts = lines[i].split(' ')
                val cmd = parts[0]
                counts[cmd] = (counts[cmd] ?: 0) + 1
                if (cmd == "new" && parts.size >= 2) newBlocks += rangeSetBlocks(parts[1])
            }
            return TransferList(version, total, counts, newBlocks)
        }

        /** Parses "2,10,20" style range sets, returning the number of blocks covered. */
        fun rangeSetBlocks(s: String): Long {
            val nums = s.split(',').mapNotNull { it.toLongOrNull() }
            if (nums.isEmpty()) return 0
            var total = 0L
            var i = 1
            while (i + 1 < nums.size) { total += nums[i + 1] - nums[i]; i += 2 }
            return total
        }
    }
}

object OtaMetadata {
    fun parse(text: String): Map<String, String> = BuildProps.parse(text)
}

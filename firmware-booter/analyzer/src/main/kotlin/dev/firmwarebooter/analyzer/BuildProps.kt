package dev.firmwarebooter.analyzer

/** Parser for Android `build.prop` / `default.prop` / `prop.default` style files. */
object BuildProps {
    fun parse(text: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("import ")) continue
            val idx = line.indexOf('=')
            if (idx <= 0) continue
            val key = line.substring(0, idx).trim().removeSuffix("?")
            val value = line.substring(idx + 1).trim()
            if (key.isNotEmpty()) out[key] = value
        }
        return out
    }

    fun parse(bytes: ByteArray): Map<String, String> = parse(String(bytes, Charsets.UTF_8))

    /** Keys worth keeping in a report (full property dumps can be thousands of lines). */
    fun interesting(all: Map<String, String>): Map<String, String> =
        all.filterKeys { k ->
            k.startsWith("ro.build.") || k.startsWith("ro.product.") || k.startsWith("ro.system.build.") ||
                k.startsWith("ro.vendor.build.") || k.startsWith("ro.board.") || k.startsWith("ro.hardware") ||
                k.startsWith("ro.soc.") || k in setOf("ro.bootimage.build.fingerprint", "ro.treble.enabled", "ro.zygote",
                "ro.config.low_ram", "ro.lineage.version", "ro.modversion", "ro.cm.version", "ro.crdroid.version",
                "ro.pixelexperience.version", "ro.evolution.version", "ro.miui.ui.version.name", "ro.build.version.oneui")
        }

    /** Build fingerprint decomposition: brand/product/device:release/buildId/incremental:type/tags */
    data class Fingerprint(val brand: String, val product: String, val device: String, val release: String, val buildId: String, val incremental: String, val type: String, val tags: String)

    fun parseFingerprint(fp: String?): Fingerprint? {
        if (fp.isNullOrBlank()) return null
        val m = Regex("""^([^/]+)/([^/]+)/([^:/]+):([^/]+)/([^/]+)/([^:]+):([^/]+)/(.+)$""").find(fp.trim()) ?: return null
        val g = m.groupValues
        return Fingerprint(g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8])
    }

    /** Return the first non-blank value among [keys]. */
    fun first(props: Map<String, String>, vararg keys: String): String? =
        keys.firstNotNullOfOrNull { props[it]?.takeIf { v -> v.isNotBlank() } }

    fun abiList(props: Map<String, String>): List<String> {
        val ids = LinkedHashSet<String>()
        for (k in listOf("ro.product.cpu.abilist", "ro.system.product.cpu.abilist", "ro.product.cpu.abilist64", "ro.product.cpu.abilist32",
            "ro.vendor.product.cpu.abilist", "ro.product.cpu.abi", "ro.product.cpu.abi2")) {
            props[k]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.let { ids.addAll(it) }
        }
        return ids.toList()
    }

    fun classifySoc(vararg hints: String?): SocFamily? {
        val h = hints.filterNotNull().joinToString(" ").lowercase()
        if (h.isBlank()) return null
        return when {
            Regex("""goldfish|ranchu|vsoc|cuttlefish|\bcf_|virtio|emulator""").containsMatchIn(h) -> SocFamily.EMULATOR
            Regex("""android[_-]?x86|\bx86_64\b|bliss|primeos|intel|baytrail|cherrytrail|\bgeneric_x86""").containsMatchIn(h) -> SocFamily.INTEL
            Regex("""qcom|msm\d|sdm\d|sm\d{4}|apq|kona|lahaina|taro|kalama|lito|bengal|trinket|msmnile|sdm845|snapdragon|\bsm8|\bsm7|\bsm6|\bsm4""").containsMatchIn(h) -> SocFamily.QUALCOMM
            Regex("""exynos|universal\d{3,4}|samsungexynos|s5e\d|erd\d""").containsMatchIn(h) -> SocFamily.EXYNOS
            Regex("""\bgs101\b|\bgs201\b|\bzuma\b|\bzumapro\b|tensor|slider|whitechapel""").containsMatchIn(h) -> SocFamily.TENSOR
            Regex("""\bmt\d{3,4}|mediatek|\bmtk""").containsMatchIn(h) -> SocFamily.MEDIATEK
            Regex("""kirin|hi\d{4}|hisilicon|\bhi3\d+""").containsMatchIn(h) -> SocFamily.HISILICON
            Regex("""sp\d{4}|sc\d{4}|ums\d|unisoc|spreadtrum|sprd""").containsMatchIn(h) -> SocFamily.UNISOC
            Regex("""tegra|grouper|shieldtablet""").containsMatchIn(h) -> SocFamily.TEGRA
            Regex("""rk\d{3,4}|rockchip""").containsMatchIn(h) -> SocFamily.ROCKCHIP
            Regex("""omap|tuna|maguro|panda""").containsMatchIn(h) -> SocFamily.TI_OMAP
            Regex("""\bgsi\b|treble|generic|aosp_|mainline""").containsMatchIn(h) -> SocFamily.GENERIC
            else -> SocFamily.OTHER
        }
    }
}

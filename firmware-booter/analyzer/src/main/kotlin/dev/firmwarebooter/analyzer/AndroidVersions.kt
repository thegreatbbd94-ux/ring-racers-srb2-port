package dev.firmwarebooter.analyzer

import kotlinx.serialization.Serializable

/** One row of the Android version history (API level -> marketing version). */
@Serializable
public data class AndroidVersion(val apiLevel: Int, val version: String, val codename: String) {
    public val displayName: String get() = "Android $version ($codename, API $apiLevel)"
}

/** Maps API levels, release strings and codenames to Android versions 1.0 .. 16. */
public object AndroidVersions {
    public val all: List<AndroidVersion> = listOf(
        AndroidVersion(1, "1.0", "Base"),
        AndroidVersion(2, "1.1", "Base 1.1"),
        AndroidVersion(3, "1.5", "Cupcake"),
        AndroidVersion(4, "1.6", "Donut"),
        AndroidVersion(5, "2.0", "Eclair"),
        AndroidVersion(6, "2.0.1", "Eclair"),
        AndroidVersion(7, "2.1", "Eclair"),
        AndroidVersion(8, "2.2", "Froyo"),
        AndroidVersion(9, "2.3", "Gingerbread"),
        AndroidVersion(10, "2.3.3", "Gingerbread"),
        AndroidVersion(11, "3.0", "Honeycomb"),
        AndroidVersion(12, "3.1", "Honeycomb"),
        AndroidVersion(13, "3.2", "Honeycomb"),
        AndroidVersion(14, "4.0", "Ice Cream Sandwich"),
        AndroidVersion(15, "4.0.3", "Ice Cream Sandwich"),
        AndroidVersion(16, "4.1", "Jelly Bean"),
        AndroidVersion(17, "4.2", "Jelly Bean"),
        AndroidVersion(18, "4.3", "Jelly Bean"),
        AndroidVersion(19, "4.4", "KitKat"),
        AndroidVersion(20, "4.4W", "KitKat Watch"),
        AndroidVersion(21, "5.0", "Lollipop"),
        AndroidVersion(22, "5.1", "Lollipop"),
        AndroidVersion(23, "6.0", "Marshmallow"),
        AndroidVersion(24, "7.0", "Nougat"),
        AndroidVersion(25, "7.1", "Nougat"),
        AndroidVersion(26, "8.0", "Oreo"),
        AndroidVersion(27, "8.1", "Oreo"),
        AndroidVersion(28, "9", "Pie"),
        AndroidVersion(29, "10", "Q"),
        AndroidVersion(30, "11", "R"),
        AndroidVersion(31, "12", "S"),
        AndroidVersion(32, "12L", "Sv2"),
        AndroidVersion(33, "13", "Tiramisu"),
        AndroidVersion(34, "14", "Upside Down Cake"),
        AndroidVersion(35, "15", "Vanilla Ice Cream"),
        AndroidVersion(36, "16", "Baklava"),
    )

    public const val MIN_API: Int = 1
    public const val MAX_API: Int = 36

    /** First API level that has 64-bit userspace (Android 5.0). Everything older is 32-bit only. */
    public const val FIRST_64BIT_API: Int = 21

    public fun fromApi(api: Int): AndroidVersion? = all.firstOrNull { it.apiLevel == api }

    /**
     * Parses `ro.build.version.release`-style text ("4.4.2", "9", "12L", "14", "Tiramisu").
     * Returns the API level that most closely matches, or null if unrecognised.
     */
    public fun apiFromRelease(release: String): Int? {
        val r = release.trim()
        if (r.isEmpty()) return null
        codenames[r.lowercase().replace(" ", "")]?.let { return it }
        if (r.equals("12L", true) || r.equals("12.1", true)) return 32
        val m = Regex("""^(\d+)(?:\.(\d+))?(?:\.(\d+))?""").find(r) ?: return null
        val major = m.groupValues[1].toInt()
        val minor = m.groupValues[2].toIntOrNull() ?: 0
        val patch = m.groupValues[3].toIntOrNull() ?: 0
        return when {
            major >= 9 -> all.firstOrNull { it.version == major.toString() }?.apiLevel
            major == 8 -> if (minor >= 1) 27 else 26
            major == 7 -> if (minor >= 1) 25 else 24
            major == 6 -> 23
            major == 5 -> if (minor >= 1) 22 else 21
            major == 4 -> when (minor) {
                4 -> 19
                3 -> 18
                2 -> 17
                1 -> 16
                0 -> if (patch >= 3) 15 else 14
                else -> null
            }
            major == 3 -> when (minor) { 0 -> 11; 1 -> 12; 2 -> 13; else -> null }
            major == 2 -> when (minor) {
                0 -> if (patch >= 1) 6 else 5
                1 -> 7
                2 -> 8
                3 -> if (patch >= 3) 10 else 9
                else -> null
            }
            major == 1 -> when (minor) { 0 -> 1; 1 -> 2; 5 -> 3; 6 -> 4; else -> null }
            else -> null
        }
    }

    private val codenames: Map<String, Int> = mapOf(
        "tiramisu" to 33, "upsidedowncake" to 34, "vanillaicecream" to 35, "baklava" to 36,
    )

    /** Android version from the boot.img header OS version field (A.B.C packed). */
    public fun apiFromBootOsVersion(major: Int, minor: Int, patch: Int): Int? =
        apiFromRelease(if (major >= 9) "$major" else "$major.$minor.$patch")

    public fun displayFor(api: Int?, release: String?): String = when {
        api != null && fromApi(api) != null -> fromApi(api)!!.displayName
        api != null -> "Android API $api (newer than this tool knows)"
        release != null -> "Android $release"
        else -> "Unknown Android version"
    }
}

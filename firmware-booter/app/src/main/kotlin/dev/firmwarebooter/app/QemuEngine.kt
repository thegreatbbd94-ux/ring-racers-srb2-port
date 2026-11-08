package dev.firmwarebooter.app

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import android.os.StatFs
import dev.firmwarebooter.analyzer.GuestArch
import dev.firmwarebooter.analyzer.HostCpu
import dev.firmwarebooter.vmcore.HostInfo
import dev.firmwarebooter.vmcore.QemuCommandBuilder
import java.io.File

/**
 * Locates the embedded QEMU. Android only lets an app execute files from its native library directory, so the
 * emulator binaries are packaged as `lib<name>.so` (e.g. `libqemu-system-aarch64.so`) under `src/main/jniLibs/<abi>/`.
 * The repository does NOT ship QEMU binaries — see qemu-engine/README.md.
 */
class QemuEngine(private val ctx: Context) {
    private val nativeDir = File(ctx.applicationInfo.nativeLibraryDir)

    fun binaryFor(arch: GuestArch): File? =
        QemuCommandBuilder.binaryNames(arch).firstNotNullOfOrNull { n -> File(nativeDir, "lib$n.so").takeIf { it.isFile } }

    /** Which guest architectures can actually be started with the packaged binaries. */
    fun supportedArchs(): List<GuestArch> = GuestArch.entries.filter { binaryFor(it) != null }

    val isInstalled: Boolean get() = supportedArchs().isNotEmpty()

    /** Directory with BIOS / VGA ROMs (bundled under assets/qemu-share), copied out of the APK once. */
    fun shareDir(): File? {
        val dst = File(ctx.filesDir, "qemu-share")
        val names = ctx.assets.list("qemu-share").orEmpty()
        if (names.isEmpty()) return dst.takeIf { it.isDirectory }
        val marker = File(dst, ".version")
        val version = names.size.toString() + ":" + ctx.packageManager.getPackageInfo(ctx.packageName, 0).lastUpdateTime
        if (!marker.exists() || marker.readText() != version) {
            dst.deleteRecursively(); dst.mkdirs()
            for (n in names) ctx.assets.open("qemu-share/$n").use { i -> File(dst, n).outputStream().use { o -> i.copyTo(o) } }
            marker.writeText(version)
        }
        return dst
    }

    fun hostCpu(): HostCpu = when (Build.SUPPORTED_ABIS.firstOrNull()) {
        "arm64-v8a" -> HostCpu.ARM64
        "armeabi-v7a" -> HostCpu.ARM32
        "x86_64" -> HostCpu.X86_64
        "x86" -> HostCpu.X86
        else -> HostCpu.UNKNOWN
    }

    fun hostInfo(): HostInfo {
        val mi = ActivityManager.MemoryInfo()
        ctx.getSystemService(ActivityManager::class.java).getMemoryInfo(mi)
        val free = StatFs(ctx.filesDir.path).availableBytes / (1024L * 1024 * 1024)
        return HostInfo(hostCpu(), Runtime.getRuntime().availableProcessors(), mi.totalMem / (1024 * 1024), free)
    }

    val libraryPath: String get() = nativeDir.path
}

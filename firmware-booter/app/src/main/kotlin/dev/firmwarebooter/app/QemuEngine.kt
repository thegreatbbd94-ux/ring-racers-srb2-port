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

    /** Directory with BIOS / VGA ROMs and keymaps (bundled under assets/qemu-share), copied out of the APK once per app update. */
    fun shareDir(): File? {
        val dst = File(ctx.filesDir, "qemu-share")
        if (ctx.assets.list("qemu-share").orEmpty().isEmpty()) return dst.takeIf { it.isDirectory }
        val marker = File(dst, ".version")
        val version = ctx.packageManager.getPackageInfo(ctx.packageName, 0).lastUpdateTime.toString()
        if (!marker.exists() || marker.readText() != version) {
            dst.deleteRecursively(); dst.mkdirs()
            copyAssetDir("qemu-share", dst)
            marker.writeText(version)
        }
        return dst
    }

    private fun copyAssetDir(assetPath: String, dst: File) {
        val children = ctx.assets.list(assetPath).orEmpty()
        if (children.isEmpty()) { // a file
            ctx.assets.open(assetPath).use { i -> dst.outputStream().use { o -> i.copyTo(o) } }
            return
        }
        dst.mkdirs()
        for (c in children) copyAssetDir("$assetPath/$c", File(dst, c))
    }

    /**
     * Android only extracts files called lib*.so, but the QEMU executables were linked against versioned names such as
     * `libz.so.1`. The packaging step ships those under mangled names and lists them in `assets/qemu-libs-<abi>.map`;
     * here we recreate the original names as symlinks so the dynamic linker finds them (via LD_LIBRARY_PATH).
     */
    private fun linkDir(): File? {
        val abi = Build.SUPPORTED_ABIS.firstOrNull { ctx.assets.list("")?.contains("qemu-libs-$it.map") == true } ?: return null
        val dir = File(ctx.filesDir, "qemu-lib").also { it.mkdirs() }
        val wanted = HashMap<String, File>()
        ctx.assets.open("qemu-libs-$abi.map").bufferedReader().useLines { ls ->
            for (l in ls) {
                val parts = l.split('\t')
                if (parts.size == 2) wanted[parts[0]] = File(nativeDir, parts[1])
            }
        }
        for (old in dir.listFiles().orEmpty()) if (old.name !in wanted) old.delete()
        for ((name, target) in wanted) {
            val link = File(dir, name).toPath()
            val current = runCatching { java.nio.file.Files.readSymbolicLink(link).toFile() }.getOrNull()
            if (current == target) continue
            runCatching { java.nio.file.Files.deleteIfExists(link) }
            java.nio.file.Files.createSymbolicLink(link, target.toPath())
        }
        return dir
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

    /** Value for LD_LIBRARY_PATH when launching QEMU. */
    val libraryPath: String get() = listOfNotNull(linkDir()?.path, nativeDir.path).joinToString(":")
}

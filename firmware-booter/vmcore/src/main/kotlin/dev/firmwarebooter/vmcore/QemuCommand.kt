package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.BootStrategy
import dev.firmwarebooter.analyzer.GuestArch
import kotlinx.serialization.Serializable
import java.io.File

/** One block device handed to the guest. */
@Serializable
data class DriveSpec(val path: String, val label: String, val readOnly: Boolean = false, val format: String = "raw")

/** Everything the emulator needs to start, produced by [ImagePreparer]. Paths are absolute. */
@Serializable
data class PreparedBoot(
    val strategy: BootStrategy,
    val kernel: String? = null,
    val ramdisk: String? = null,
    val kernelCmdline: String = "",
    val cdrom: String? = null,
    val drives: List<DriveSpec> = emptyList(),
    val notes: List<String> = emptyList(),
    /** Fingerprint of the firmware file this was prepared from, used to detect stale preparations. */
    val sourceFingerprint: String = "",
)

/** Host-side runtime parameters for one emulator run. */
data class QemuRuntime(
    val binary: File,
    /** Directory with BIOS/VGA ROM files for x86 guests (qemu's "share" dir); null if not bundled. */
    val dataDir: File?,
    val vncPort: Int,
    val vncPasswordFile: File?,
    val serialLog: File,
)

/** Builds QEMU argument lists. Pure function: the same inputs always give the same argv. */
object QemuCommandBuilder {
    const val VNC_BASE_PORT = 5900
    const val GUEST_ADB_PORT = 5555

    /** QEMU's option parser treats ',' as a separator; a literal comma is written ",,". */
    fun esc(path: String): String = path.replace(",", ",,")

    /** Binary file names (without lib prefix) that can run a guest of [arch], best match first. */
    fun binaryNames(arch: GuestArch): List<String> = when (arch) {
        GuestArch.ARM32 -> listOf("qemu-system-arm", "qemu-system-aarch64")
        GuestArch.ARM64 -> listOf("qemu-system-aarch64")
        GuestArch.X86 -> listOf("qemu-system-i386", "qemu-system-x86_64")
        GuestArch.X86_64 -> listOf("qemu-system-x86_64")
    }

    fun build(cfg: VmConfig, boot: PreparedBoot, rt: QemuRuntime): List<String> {
        val api = cfg.firmware.apiLevel
        val isX86 = cfg.arch == GuestArch.X86 || cfg.arch == GuestArch.X86_64
        val a = ArrayList<String>()
        a += rt.binary.path
        a += listOf("-name", cfg.name.filter { !it.isISOControl() && it != ',' }.take(64).ifBlank { "vm" })
        a += listOf("-m", cfg.ramMb.toString(), "-smp", cfg.cpuCores.toString())
        a += listOf("-rtc", "base=utc", "-no-reboot", "-display", "none")
        if (isX86) rt.dataDir?.let { a += listOf("-L", it.path) }

        // ---- machine / CPU ----
        val tcg = if (cfg.cpuCores > 1) "tcg,thread=multi" else "tcg"
        when (cfg.arch) {
            GuestArch.X86_64, GuestArch.X86 -> {
                a += listOf("-machine", if ((api ?: 99) < 19) "pc" else "q35", "-accel", tcg, "-cpu", "max")
            }
            GuestArch.ARM64 -> {
                a += listOf("-machine", "virt", "-accel", tcg, "-cpu", if ((api ?: 99) >= 28) "cortex-a72" else "cortex-a57")
            }
            GuestArch.ARM32 -> {
                a += listOf("-machine", "virt,highmem=off", "-accel", tcg, "-cpu", "cortex-a15")
            }
        }

        // ---- display & input (rendered by the in-app VNC viewer) ----
        val w = cfg.resolution.width
        val h = cfg.resolution.height
        if (isX86) {
            if ((api ?: 99) >= 25) a += listOf("-device", "virtio-vga,xres=$w,yres=$h")
            else a += listOf("-device", "VGA,vgamem_mb=64,edid=on,xres=$w,yres=$h")
            if ((api ?: 99) < 19) a += listOf("-usb") else a += listOf("-device", "qemu-xhci")
            a += listOf("-device", "usb-tablet", "-device", "usb-kbd")
        } else {
            a += listOf("-device", "virtio-gpu-pci,xres=$w,yres=$h", "-device", "virtio-keyboard-pci", "-device", "virtio-tablet-pci")
        }
        a += listOf("-object", "rng-random,filename=/dev/urandom,id=rng0", "-device", "virtio-rng-pci,rng=rng0")

        // ---- boot media ----
        when (boot.strategy) {
            BootStrategy.ISO_CDROM -> {
                a += listOf("-cdrom", esc(requireNotNull(boot.cdrom) { "ISO path missing" }), "-boot", "order=dc,menu=on")
                boot.drives.forEach { a += listOf("-drive", "file=${esc(it.path)},format=${it.format},if=ide") }
            }
            BootStrategy.DISK_IMAGE -> {
                boot.drives.forEachIndexed { i, d ->
                    a += listOf("-drive", "file=${esc(d.path)},format=${d.format},if=${if (isX86) "ide" else "none,id=disk$i"}" + (if (d.readOnly) ",readonly=on" else ""))
                    if (!isX86) a += listOf("-device", "virtio-blk-pci,drive=disk$i")
                }
            }
            BootStrategy.KERNEL_DIRECT -> {
                a += listOf("-kernel", esc(requireNotNull(boot.kernel) { "kernel missing" }))
                boot.ramdisk?.let { a += listOf("-initrd", esc(it)) }
                a += listOf("-append", boot.kernelCmdline)
                boot.drives.forEachIndexed { i, d ->
                    a += listOf("-drive", "file=${esc(d.path)},format=${d.format},if=none,id=drv$i" + (if (d.readOnly) ",readonly=on" else ""))
                    a += listOf("-device", "virtio-blk-pci,drive=drv$i")
                }
            }
            BootStrategy.NONE -> throw IllegalArgumentException("Nothing to boot")
        }

        // ---- network ----
        when (cfg.network) {
            NetworkMode.NONE -> a += listOf("-nic", "none")
            NetworkMode.NAT, NetworkMode.NAT_ADB -> {
                val fwd = if (cfg.network == NetworkMode.NAT_ADB) ",hostfwd=tcp:127.0.0.1:${cfg.adbHostPort}-:$GUEST_ADB_PORT" else ""
                a += listOf("-netdev", "user,id=net0$fwd")
                a += listOf("-device", "${if (isX86 && (api ?: 99) < 19) "e1000" else "virtio-net-pci"},netdev=net0" + (if (!(isX86 && (api ?: 99) < 19)) ",romfile=" else ""))
            }
        }

        // ---- control channels ----
        val display = rt.vncPort - VNC_BASE_PORT
        require(display in 0..59000) { "VNC port out of range" }
        rt.vncPasswordFile?.let { a += listOf("-object", "secret,id=vncsec,file=${esc(it.path)}") }
        a += listOf("-vnc", "127.0.0.1:$display" + (if (rt.vncPasswordFile != null) ",password-secret=vncsec" else ""))
        a += listOf("-serial", "file:${esc(rt.serialLog.path)}")
        a += listOf("-monitor", "stdio")
        return a
    }

    /** Android-ish kernel command line for direct kernel boots (appended to the boot image's own, minus device-specific bits). */
    fun androidCmdline(arch: GuestArch, original: String): String {
        val drop = listOf("console=", "androidboot.hardware=", "androidboot.bootloader=", "androidboot.serialno=", "androidboot.selinux=", "androidboot.console=",
            "earlycon=", "earlyprintk", "androidboot.verifiedbootstate=", "androidboot.veritymode=", "root=", "androidboot.slot_suffix=")
        val kept = original.split(' ').filter { t -> t.isNotBlank() && drop.none { t.startsWith(it) } }
        val console = if (arch == GuestArch.X86 || arch == GuestArch.X86_64) "ttyS0" else "ttyAMA0"
        return (kept + listOf("console=$console", "androidboot.console=$console", "androidboot.hardware=ranchu", "androidboot.selinux=permissive",
            "androidboot.verifiedbootstate=orange", "androidboot.veritymode=disabled", "loglevel=7")).joinToString(" ")
    }
}

package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.BootStrategy
import dev.firmwarebooter.analyzer.Fx
import dev.firmwarebooter.analyzer.GuestArch
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Real end-to-end check of the display pipeline: command line from [QemuCommandBuilder] -> QEMU process
 * -> VNC with a per-boot password -> [RfbClient] -> framebuffer. Skipped when no qemu-system-x86_64 is installed.
 */
class QemuIntegrationTest {
    private fun which(name: String): File? = System.getenv("PATH").orEmpty().split(File.pathSeparator).map { File(it, name) }.firstOrNull { it.canExecute() }

    /** 512-byte boot sector that switches to text mode and prints a message through the BIOS. */
    private fun bootSector(msg: String): ByteArray {
        val code = byteArrayOf(
            0xB8.toByte(), 0x03, 0x00, 0xCD.toByte(), 0x10, 0xBE.toByte(), 0x18, 0x7C,
            0xAC.toByte(), 0x08, 0xC0.toByte(), 0x74, 0x09, 0xB4.toByte(), 0x0E, 0xBB.toByte(), 0x07, 0x00, 0xCD.toByte(), 0x10, 0xEB.toByte(), 0xF2.toByte(),
            0xEB.toByte(), 0xFE.toByte(),
        )
        val sector = ByteArray(512)
        System.arraycopy(code, 0, sector, 0, code.size)
        val m = (msg + "\u0000").toByteArray(); System.arraycopy(m, 0, sector, code.size, m.size)
        sector[510] = 0x55; sector[511] = 0xAA.toByte()
        return sector
    }

    @Test fun bootsAGuestAndShowsItsScreenOverVncWithPassword() {
        val qemu = which("qemu-system-x86_64")
        assumeTrue(qemu != null, "qemu-system-x86_64 not installed; skipping real-QEMU test")
        // Distros scatter QEMU's firmware over several directories; assemble one self-contained share dir (as the app bundles).
        val sources = listOf("/usr/share/qemu", "/usr/share/seabios", "/usr/lib/ipxe/qemu").map(::File).filter { it.isDirectory }
        assumeTrue(sources.any { File(it, "bios-256k.bin").exists() }, "SeaBIOS not installed; skipping")
        val dataDir = T.tmp("qemushare")
        for (src in sources) for (f in src.listFiles().orEmpty()) if (f.isFile) runCatching { java.nio.file.Files.createSymbolicLink(File(dataDir, f.name).toPath(), f.toPath()) }

        val dir = T.tmp("qemuit")
        val disk = File(dir, "boot.img").also { it.writeBytes(bootSector("FIRMWARE BOOTER OK") + ByteArray(512 * 100)) }
        val password = VncPassword.random()
        val pwFile = File(dir, "vnc.pw").also { it.writeText(password) }
        val port = Ports.freeVncPort()
        val cfg = VmConfig("it1", "Integration", 128, 1, 1, Resolution(800, 600, 160), GuestArch.X86_64, NetworkMode.NONE, 5555,
            FirmwareRef("boot.img", "boot.img", disk.length(), apiLevel = 28))
        val boot = PreparedBoot(BootStrategy.DISK_IMAGE, drives = listOf(DriveSpec(disk.absolutePath, "disk")))
        val argv = QemuCommandBuilder.build(cfg, boot, QemuRuntime(qemu!!, dataDir, port, pwFile, File(dir, "serial.log")))

        val proc = ProcessBuilder(argv).redirectErrorStream(true).redirectOutput(File(dir, "qemu.out")).start()
        try {
            val client = RfbClient("127.0.0.1", port, password, object : RfbClient.Listener {})
            try { client.connect(timeoutMs = 30_000, cancelled = { !proc.isAlive }) }
            catch (e: Exception) { throw AssertionError("could not connect; qemu said:\n" + File(dir, "qemu.out").readText() + "\nargv=$argv", e) }
            assertTrue(client.serverName.isNotBlank(), "server name")

            // The BIOS text must show up as light pixels on a dark background.
            T.awaitTrue(30_000) {
                client.framebuffer.withPixels { w, h, px ->
                    var light = 0
                    for (i in 0 until w * h) { val c = px[i]; if ((c shr 16 and 0xff) > 0xA0 && (c shr 8 and 0xff) > 0xA0 && (c and 0xff) > 0xA0) light++ }
                    light > 40
                }
            }
            val (w, h, _) = client.framebuffer.snapshot()
            assertTrue(w >= 640 && h >= 400, "framebuffer is $w x $h")

            // input must not break the connection
            client.sendPointer(10, 10, 1); client.sendPointer(10, 10, 0); client.typeText("x"); Thread.sleep(300)
            assertTrue(client.isConnected)

            // a client with the wrong password is refused
            val bad = RfbClient("127.0.0.1", port, "WRONGPW1", object : RfbClient.Listener {})
            kotlin.test.assertFailsWith<RfbClient.RfbAuthException> { bad.connect(timeoutMs = 5000) }

            // graceful shutdown through the stdio monitor
            proc.outputStream.write("quit\n".toByteArray()); proc.outputStream.flush()
            assertTrue(proc.waitFor(20, TimeUnit.SECONDS), "qemu should exit after 'quit'")
            client.close()
        } finally {
            if (proc.isAlive) proc.destroyForcibly()
        }
        assertEquals(0, proc.exitValue())
    }

    private fun shareDir(): File? {
        val sources = listOf("/usr/share/qemu", "/usr/share/seabios", "/usr/lib/ipxe/qemu").map(::File).filter { it.isDirectory }
        if (sources.none { File(it, "bios-256k.bin").exists() }) return null
        val d = T.tmp("qemushare2")
        for (src in sources) for (f in src.listFiles().orEmpty()) if (f.isFile) runCatching { java.nio.file.Files.createSymbolicLink(File(d, f.name).toPath(), f.toPath()) }
        return d
    }

    private class Case(val label: String, val arch: GuestArch, val api: Int, val binary: String, val boot: (File) -> PreparedBoot, val net: NetworkMode = NetworkMode.NAT_ADB, val cores: Int = 2)

    /** Every machine profile the builder can produce must be accepted by real QEMU (checked paused with -S, so no guest is needed). */
    @Test fun everyMachineProfileIsAcceptedByRealQemu() {
        val share = shareDir()
        assumeTrue(share != null && which("qemu-system-x86_64") != null, "QEMU/SeaBIOS not installed; skipping")
        val iso = { d: File -> PreparedBoot(BootStrategy.ISO_CDROM, cdrom = File(d, "a.iso").also { it.writeBytes(Fx.iso("Android-x86", listOf("KERNEL"))) }.path, drives = listOf(DriveSpec(File(d, "data.img").also { it.writeBytes(ByteArray(1 shl 20)) }.path, "data"))) }
        val kernelBoot = { kernel: ByteArray -> { d: File ->
            PreparedBoot(BootStrategy.KERNEL_DIRECT, kernel = File(d, "kernel").also { it.writeBytes(kernel) }.path, ramdisk = File(d, "rd.img").also { it.writeBytes(Fx.gzip(Fx.cpioNewc("init" to Fx.b("x")))) }.path,
                kernelCmdline = QemuCommandBuilder.androidCmdline(GuestArch.ARM64, "buildvariant=user"),
                drives = listOf(DriveSpec(File(d, "system.img").also { it.writeBytes(ByteArray(1 shl 20)) }.path, "system", true), DriveSpec(File(d, "data.img").also { it.writeBytes(ByteArray(1 shl 20)) }.path, "userdata"))) } }
        val cases = listOf(
            Case("x86_64 ISO, modern (q35 + virtio-vga + xhci)", GuestArch.X86_64, 33, "qemu-system-x86_64", iso),
            Case("x86 ISO, ancient (pc + VGA + UHCI + e1000)", GuestArch.X86, 10, "qemu-system-x86_64", iso, cores = 1),
            Case("x86 ISO, mid (q35 + VGA)", GuestArch.X86, 22, "qemu-system-i386", iso),
            Case("arm64 direct kernel", GuestArch.ARM64, 34, "qemu-system-aarch64", kernelBoot(Fx.arm64Kernel)),
            Case("arm64 direct kernel, no network", GuestArch.ARM64, 28, "qemu-system-aarch64", kernelBoot(Fx.arm64Kernel), NetworkMode.NONE),
            Case("arm32 via the aarch64 emulator", GuestArch.ARM32, 19, "qemu-system-aarch64", kernelBoot(Fx.arm64Kernel)),
            Case("arm32 via qemu-system-arm", GuestArch.ARM32, 19, "qemu-system-arm", kernelBoot(Fx.arm32Kernel)),
        )
        val failures = ArrayList<String>()
        for (c in cases) {
            val bin = which(c.binary)
            if (bin == null) { println("skip ${c.label}: ${c.binary} missing"); continue }
            val dir = T.tmp("qprof")
            val pw = VncPassword.random(); val pwFile = File(dir, "pw").also { it.writeText(pw) }
            val port = Ports.freeVncPort()
            val cfg = VmConfig("p", "Profile", 512, c.cores, 1, Resolution(720, 1280, 320), c.arch, c.net, 5599 + (0..300).random(), FirmwareRef("x", "x", 1, apiLevel = c.api))
            val argv = QemuCommandBuilder.build(cfg, c.boot(dir), QemuRuntime(bin, share, port, pwFile, File(dir, "serial.log"))) + "-S"
            val out = File(dir, "out.txt")
            val proc = ProcessBuilder(argv).redirectErrorStream(true).redirectOutput(out).start()
            try {
                val client = RfbClient("127.0.0.1", port, pw, object : RfbClient.Listener {})
                try { client.connect(timeoutMs = 20_000, cancelled = { !proc.isAlive }) ; client.close() }
                catch (e: Exception) { failures.add("${c.label}: ${out.readText().lines().take(6).joinToString(" | ")}") }
                proc.outputStream.write("quit\n".toByteArray()); proc.outputStream.flush()
                proc.waitFor(10, TimeUnit.SECONDS)
            } finally { if (proc.isAlive) proc.destroyForcibly() }
        }
        assertTrue(failures.isEmpty(), "QEMU rejected:\n" + failures.joinToString("\n"))
    }
}

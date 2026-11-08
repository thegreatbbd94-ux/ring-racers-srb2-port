package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.BootStrategy
import dev.firmwarebooter.analyzer.Fx
import dev.firmwarebooter.analyzer.GuestArch
import dev.firmwarebooter.analyzer.HostCpu
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class VmPolicyTest {
    private val dir = T.tmp()
    private val host = HostInfo(HostCpu.ARM64, cores = 8, totalRamMb = 8192, freeStorageGb = 100)

    private fun oldAndroid() = T.analyze(dir, "cm-7.zip", Fx.zip(
        "system/build.prop" to Fx.b("ro.build.version.sdk=10\nro.build.version.release=2.3.7\nro.product.cpu.abi=armeabi\nro.board.platform=qsd8k"),
        "boot.img" to Fx.bootImage(0, Fx.arm32Kernel), "META-INF/com/google/android/updater-script" to Fx.b("package_extract_dir(\"system\", \"/system\");"),
    )).second

    private fun modern() = T.analyze(dir, "gsi.zip", Fx.zip(
        "system/build.prop" to Fx.b("ro.build.version.sdk=34\nro.build.version.release=14\nro.product.cpu.abilist=arm64-v8a,armeabi-v7a"),
        "boot.img" to Fx.bootImage(4, Fx.arm64Kernel, os = Fx.osVersion(14, 0, 0, 2024, 1)), "META-INF/com/google/android/updater-script" to Fx.b("x"),
    )).second

    @Test fun oldAndroidForces32BitSingleCoreAndSmallRam() {
        val lim = VmPolicy.limitsFor(oldAndroid(), host)
        assertTrue(lim.forced32); assertEquals(listOf(GuestArch.ARM32), lim.allowedArchs)
        assertTrue(lim.forcedReason!!.contains("5.0")); assertEquals(1, lim.maxCores); assertTrue(lim.maxRamMb <= VmPolicy.MAX_32BIT_RAM_MB)
        assertTrue(lim.recommendedRamMb < 1024)
    }

    @Test fun modernArm64FirmwareAllows64BitOnly() {
        val lim = VmPolicy.limitsFor(modern(), host)
        assertFalse(lim.forced32); assertEquals(listOf(GuestArch.ARM64), lim.allowedArchs)
        assertTrue(lim.recommendedRamMb >= 3072); assertEquals(8, lim.maxCores)
    }

    @Test fun unknownFirmwareOffersEveryArchitecture() {
        val lim = VmPolicy.limitsFor(null, host)
        assertEquals(setOf(GuestArch.ARM64, GuestArch.ARM32, GuestArch.X86_64, GuestArch.X86), lim.allowedArchs.toSet())
    }

    @Test fun hostResourcesCapTheSliders() {
        val lim = VmPolicy.limitsFor(modern(), HostInfo(HostCpu.ARM64, cores = 2, totalRamMb = 3000, freeStorageGb = 10))
        assertEquals(2, lim.maxCores); assertTrue(lim.maxRamMb <= 2100); assertTrue(lim.maxStorageGb <= 9)
    }

    @Test fun validationCatchesBadSettings() {
        val r = oldAndroid(); val lim = VmPolicy.limitsFor(r, host)
        val ok = T.config(r)
        assertTrue(VmPolicy.isValid(ok, lim), VmPolicy.validate(ok, lim).toString())
        fun errs(c: VmConfig) = VmPolicy.validate(c, lim).filter { it.level == IssueLevel.ERROR }.map { it.field }
        assertEquals(listOf("name"), errs(ok.copy(name = "  ")))
        assertEquals(listOf("arch", "arch"), errs(ok.copy(arch = GuestArch.ARM64)))
        assertEquals(listOf("cpu"), errs(ok.copy(cpuCores = 4)))
        assertEquals(listOf("ram"), errs(ok.copy(ramMb = 64)))
        assertEquals(listOf("ram"), errs(ok.copy(ramMb = 8000)))
        assertEquals(listOf("storage"), errs(ok.copy(storageGb = 0)))
        assertEquals(listOf("resolution"), errs(ok.copy(resolution = Resolution(100, 100, 160))))
        assertEquals(listOf("resolution"), errs(ok.copy(resolution = Resolution(480, 800, 5))))
        assertEquals(listOf("network"), errs(ok.copy(network = NetworkMode.NAT_ADB, adbHostPort = 80)))
        assertTrue(VmPolicy.validate(ok.copy(ramMb = lim.minRamMb), lim).any { it.level == IssueLevel.WARNING && it.field == "ram" })
    }

    @Test fun defaultsAreValidAndEraAppropriate() {
        val old = T.config(oldAndroid()); val new = T.config(modern())
        assertEquals(Resolution(320, 480, 160), old.resolution); assertEquals(Resolution(720, 1280, 320), new.resolution)
        assertEquals(GuestArch.ARM32, old.arch); assertEquals(GuestArch.ARM64, new.arch)
        assertTrue(VmPolicy.isValid(old, VmPolicy.limitsFor(oldAndroid(), host)))
        assertTrue(VmPolicy.isValid(new, VmPolicy.limitsFor(modern(), host)))
    }

    @Test fun clampPullsEverythingIntoRange() {
        val r = oldAndroid(); val lim = VmPolicy.limitsFor(r, host)
        val c = VmPolicy.clamp(T.config(r).copy(arch = GuestArch.X86_64, ramMb = 99999, cpuCores = 16, storageGb = 9999, resolution = Resolution(5000, 10, 9999)), lim)
        assertTrue(VmPolicy.isValid(c, lim), VmPolicy.validate(c, lim).toString())
    }

    @Test fun densitySuggestions() {
        assertEquals(160, Resolutions.suggestDensity(320, 480)); assertEquals(320, Resolutions.suggestDensity(720, 1280)); assertEquals(420, Resolutions.suggestDensity(1080, 1920))
    }
}

class QemuCommandTest {
    private val dir = T.tmp()
    private val rt = QemuRuntime(File("/data/libqemu-system-aarch64.so"), File("/data/share"), 5901, File("/data/vnc.pw"), File("/data/serial.log"))

    private fun cfg(arch: GuestArch, api: Int?, net: NetworkMode = NetworkMode.NAT) = VmConfig(
        "id1", "My VM", 2048, 4, 8, Resolution(720, 1280, 320), arch, net, 5555,
        FirmwareRef("f.zip", "firmware/f.zip", 1, apiLevel = api),
    )

    private val kernelBoot = PreparedBoot(BootStrategy.KERNEL_DIRECT, kernel = "/k/kernel", ramdisk = "/k/ramdisk.img", kernelCmdline = "console=ttyAMA0 foo=bar",
        drives = listOf(DriveSpec("/k/system.img", "system", true), DriveSpec("/k/data.img", "userdata")))

    @Test fun arm64DirectKernelBoot() {
        val a = QemuCommandBuilder.build(cfg(GuestArch.ARM64, 34), kernelBoot, rt)
        fun after(flag: String) = a[a.indexOf(flag) + 1]
        assertEquals("/data/libqemu-system-aarch64.so", a[0])
        assertEquals("2048", after("-m")); assertEquals("4", after("-smp")); assertEquals("virt", after("-machine")); assertEquals("cortex-a72", after("-cpu"))
        assertEquals("tcg,thread=multi", after("-accel")); assertEquals("/k/kernel", after("-kernel")); assertEquals("/k/ramdisk.img", after("-initrd"))
        assertEquals("console=ttyAMA0 foo=bar", after("-append"))
        assertTrue(a.contains("file=/k/system.img,format=raw,if=none,id=drv0,readonly=on")); assertTrue(a.contains("virtio-blk-pci,drive=drv1"))
        assertTrue(a.contains("virtio-gpu-pci,xres=720,yres=1280")); assertEquals("none", after("-display"))
        assertEquals("127.0.0.1:1,password-secret=vncsec", after("-vnc")); assertTrue(a.contains("secret,id=vncsec,file=/data/vnc.pw"))
        assertEquals("stdio", after("-monitor")); assertEquals("file:/data/serial.log", after("-serial"))
        assertFalse(a.contains("-L"), "ARM guests need no BIOS directory")
    }

    @Test fun arm32UsesVirtWithoutHighMem() {
        val a = QemuCommandBuilder.build(cfg(GuestArch.ARM32, 19), kernelBoot, rt)
        assertEquals("virt,highmem=off", a[a.indexOf("-machine") + 1]); assertEquals("cortex-a15", a[a.indexOf("-cpu") + 1])
    }

    @Test fun x86IsoBootUsesCdromAndBiosDir() {
        val boot = PreparedBoot(BootStrategy.ISO_CDROM, cdrom = "/vm/boot.iso", drives = listOf(DriveSpec("/vm/data.img", "data")))
        val a = QemuCommandBuilder.build(cfg(GuestArch.X86_64, 28).copy(cpuCores = 1), boot, rt.copy(binary = File("/data/libqemu-system-x86_64.so")))
        fun after(flag: String) = a[a.indexOf(flag) + 1]
        assertEquals("/vm/boot.iso", after("-cdrom")); assertEquals("order=dc,menu=on", after("-boot")); assertEquals("/data/share", after("-L"))
        assertEquals("q35", after("-machine")); assertEquals("tcg", after("-accel")); assertEquals("max", after("-cpu"))
        assertTrue(a.contains("virtio-vga,xres=720,yres=1280")); assertTrue(a.contains("usb-tablet")); assertTrue(a.contains("file=/vm/data.img,format=raw,if=ide"))
    }

    @Test fun ancientX86UsesLegacyDevices() {
        val boot = PreparedBoot(BootStrategy.ISO_CDROM, cdrom = "/vm/boot.iso")
        val a = QemuCommandBuilder.build(cfg(GuestArch.X86, 10), boot, rt)
        assertEquals("pc", a[a.indexOf("-machine") + 1]); assertTrue(a.any { it.startsWith("VGA,") }); assertTrue(a.contains("-usb"))
        assertTrue(a.contains("e1000,netdev=net0"))
    }

    @Test fun networkModes() {
        val none = QemuCommandBuilder.build(cfg(GuestArch.ARM64, 34, NetworkMode.NONE), kernelBoot, rt)
        assertEquals("none", none[none.indexOf("-nic") + 1]); assertFalse(none.contains("-netdev"))
        val adb = QemuCommandBuilder.build(cfg(GuestArch.ARM64, 34, NetworkMode.NAT_ADB).copy(adbHostPort = 6000), kernelBoot, rt)
        assertEquals("user,id=net0,hostfwd=tcp:127.0.0.1:6000-:5555", adb[adb.indexOf("-netdev") + 1])
        val nat = QemuCommandBuilder.build(cfg(GuestArch.ARM64, 34), kernelBoot, rt)
        assertEquals("user,id=net0", nat[nat.indexOf("-netdev") + 1])
    }

    @Test fun commasInPathsAreEscapedAndNamesSanitised() {
        val boot = kernelBoot.copy(drives = listOf(DriveSpec("/x/a,b/system.img", "system")))
        val a = QemuCommandBuilder.build(cfg(GuestArch.ARM64, 34).copy(name = "Evil,name\nwith=stuff"), boot, rt)
        assertTrue(a.contains("file=/x/a,,b/system.img,format=raw,if=none,id=drv0"))
        assertFalse(a[a.indexOf("-name") + 1].contains(","))
        assertFalse(a[a.indexOf("-name") + 1].contains("\n"))
    }

    @Test fun noPasswordMeansNoSecret() {
        val a = QemuCommandBuilder.build(cfg(GuestArch.ARM64, 34), kernelBoot, rt.copy(vncPasswordFile = null))
        assertEquals("127.0.0.1:1", a[a.indexOf("-vnc") + 1]); assertFalse(a.any { it.startsWith("secret,") })
    }

    @Test fun vncAlwaysBindsToLoopback() {
        assertTrue(QemuCommandBuilder.build(cfg(GuestArch.ARM64, 34), kernelBoot, rt).first { it.startsWith("127.0.0.1:") }.isNotEmpty())
    }

    @Test fun nothingToBootIsRejected() {
        assertFailsWith<IllegalArgumentException> { QemuCommandBuilder.build(cfg(GuestArch.ARM64, 34), PreparedBoot(BootStrategy.NONE), rt) }
    }

    @Test fun androidCmdlineDropsDeviceSpecificBitsAndAddsEmulatorOnes() {
        val c = QemuCommandBuilder.androidCmdline(GuestArch.ARM64, "console=ttyMSM0,115200 androidboot.hardware=qcom androidboot.selinux=enforcing buildvariant=user root=/dev/mmcblk0 maxcpus=4")
        assertTrue(c.contains("buildvariant=user") && c.contains("maxcpus=4"))
        assertFalse(c.contains("ttyMSM0") || c.contains("hardware=qcom") || c.contains("enforcing") || c.contains("mmcblk0"))
        assertTrue(c.contains("console=ttyAMA0") && c.contains("androidboot.verifiedbootstate=orange"))
        assertTrue(QemuCommandBuilder.androidCmdline(GuestArch.X86_64, "").contains("console=ttyS0"))
    }

    @Test fun binaryNamesPreferNativeButFallBackTo64BitEmulators() {
        assertEquals(listOf("qemu-system-arm", "qemu-system-aarch64"), QemuCommandBuilder.binaryNames(GuestArch.ARM32))
        assertEquals(listOf("qemu-system-x86_64"), QemuCommandBuilder.binaryNames(GuestArch.X86_64))
    }
}

package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.BootStrategy
import dev.firmwarebooter.analyzer.Fx
import dev.firmwarebooter.analyzer.ImageFormat
import dev.firmwarebooter.analyzer.Magic
import dev.firmwarebooter.analyzer.PayloadOp
import org.itadaki.bzip2.BZip2OutputStream
import org.tukaani.xz.LZMA2Options
import org.tukaani.xz.XZOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ImagePreparerTest {
    private val ext4 = Fx.resource("fx-ext4.img.gz")
    private fun fmt(f: File) = Magic.detect(f.inputStream().use { it.readNBytes(Magic.SNIFF_BYTES) })

    private fun xz(data: ByteArray) = ByteArrayOutputStream().also { o -> XZOutputStream(o, LZMA2Options()).use { it.write(data) } }.toByteArray()
    private fun bz2(data: ByteArray) = ByteArrayOutputStream().also { o -> BZip2OutputStream(o).use { it.write(data) } }.toByteArray()

    private val ramdisk = Fx.gzip(Fx.cpioNewc("init" to Fx.b("#!/init")))
    private val bootV0 = Fx.bootImage(0, Fx.arm64Kernel, ramdisk, Fx.osVersion(9, 0, 0, 2019, 1), "console=ttyMSM0 buildvariant=user")

    @Test fun zipWithSparseSystemAndBootImage() {
        val dir = T.tmp(); val vm = T.tmp()
        val (file, report) = T.analyze(dir, "rom.zip", Fx.zip(
            "boot.img" to bootV0, "system.img" to Fx.sparseOf(ext4), "vendor.img" to Fx.sparse(listOf(Fx.Raw(ext4))),
            "META-INF/com/google/android/updater-script" to Fx.b("package_extract_file(\"boot.img\", \"/dev/block/by-name/boot\");"),
        ))
        assertEquals(BootStrategy.KERNEL_DIRECT, report.boot.strategy)
        val stages = ArrayList<String>()
        val prepared = ImagePreparer({ s, _, _ -> stages.add(s) }).prepare(report, file, vm, T.config(report, 1))
        assertEquals(BootStrategy.KERNEL_DIRECT, prepared.strategy)
        assertContentEquals(Fx.arm64Kernel, File(prepared.kernel!!).readBytes())
        assertContentEquals(ramdisk, File(prepared.ramdisk!!).readBytes())
        assertEquals(listOf("system", "vendor", "userdata"), prepared.drives.map { it.label })
        assertEquals(listOf(true, true, false), prepared.drives.map { it.readOnly })
        prepared.drives.take(2).forEach { assertEquals(ImageFormat.EXT4, fmt(File(it.path)), "${it.label} must be a raw ext4 image, not sparse") }
        assertContentEquals(ext4, File(prepared.drives[0].path).readBytes())
        assertEquals(1024L * 1024 * 1024, File(prepared.drives.last().path).length())
        assertTrue(prepared.kernelCmdline.contains("buildvariant=user") && !prepared.kernelCmdline.contains("ttyMSM0") && prepared.kernelCmdline.contains("console=ttyAMA0"))
        assertTrue(File(vm, "runtime/work").exists().not(), "scratch files are removed")
    }

    @Test fun samsungApWithLz4SuperIsSplitIntoPartitions() {
        val dir = T.tmp(); val vm = T.tmp()
        val boot = Fx.bootImage(4, Fx.arm64Kernel, ramdisk, Fx.osVersion(13, 0, 0, 2023, 9), "androidboot.hardware=qcom")
        val sup = Fx.lpSuper(listOf("system_a" to ext4, "vendor_a" to ext4, "product_a" to ByteArray(8192) { 3 }))
        val (file, report) = T.analyze(dir, "AP_X.tar.md5", Fx.tarMd5("AP_X.tar", "boot.img.lz4" to Fx.lz4Frame(boot), "super.img.lz4" to Fx.lz4Frame(Fx.sparseOf(sup)), "vbmeta.img.lz4" to Fx.lz4Frame(Fx.b("AVB0"))))
        val p = ImagePreparer().prepare(report, file, vm, T.config(report, 1))
        assertEquals(listOf("system", "product", "vendor", "userdata"), p.drives.map { it.label })
        assertContentEquals(ext4, File(p.drives.first { it.label == "system" }.path).readBytes())
        assertContentEquals(ByteArray(8192) { 3 }, File(p.drives.first { it.label == "product" }.path).readBytes())
        assertContentEquals(Fx.arm64Kernel, File(p.kernel!!).readBytes()); assertContentEquals(ramdisk, File(p.ramdisk!!).readBytes())
    }

    @Test fun fullAbOtaPayloadIsUnpackedFromXzBz2AndRawOps() {
        val dir = T.tmp(); val vm = T.tmp()
        val boot = Fx.bootImage(4, Fx.arm64Kernel, ramdisk, Fx.osVersion(14, 0, 0, 2024, 1))
        val half = ext4.size / 2
        val payload = Fx.payloadWithOps(
            listOf(
                "boot" to listOf(Fx.TestOp(PayloadOp.REPLACE, boot, 0, boot.size / 4096L)),
                "system" to listOf(
                    Fx.TestOp(PayloadOp.REPLACE_XZ, xz(ext4.copyOfRange(0, half)), 0, half / 4096L),
                    Fx.TestOp(PayloadOp.REPLACE_BZ, bz2(ext4.copyOfRange(half, ext4.size)), half / 4096L, (ext4.size - half) / 4096L),
                ),
                "vendor" to listOf(Fx.TestOp(PayloadOp.ZERO, ByteArray(0), 0, 4)),
            ),
            mapOf("boot" to boot.size.toLong(), "system" to ext4.size.toLong(), "vendor" to 16384L),
        )
        val (file, report) = T.analyze(dir, "ota.zip", Fx.zip("payload.bin" to payload, "META-INF/com/android/metadata" to Fx.b("post-sdk-level=34\nota-type=AB\n")))
        val p = ImagePreparer().prepare(report, file, vm, T.config(report, 1))
        assertContentEquals(ext4, File(p.drives.first { it.label == "system" }.path).readBytes())
        assertEquals(16384L, File(p.drives.first { it.label == "vendor" }.path).length())
        assertContentEquals(Fx.arm64Kernel, File(p.kernel!!).readBytes())
    }

    @Test fun incrementalPayloadIsRefused() {
        val dir = T.tmp(); val vm = T.tmp()
        val (file, report) = T.analyze(dir, "inc.zip", Fx.zip("payload.bin" to Fx.payloadBin(listOf(Triple("system", 4096L, true)), minor = 7)))
        val e = assertFailsWith<PrepareException> { ImagePreparer().prepare(report, file, vm, T.config(report, 1)) }
        assertTrue(e.message!!.contains("can't be started"), e.message)
    }

    @Test fun blockOtaIsConvertedToRawSystemImage() {
        val dir = T.tmp(); val vm = T.tmp()
        val blocks = ext4.size / 4096
        // two ranges, data in file order
        val tl = "4\n$blocks\n0\n0\nnew 4,0,10,20,$blocks\nzero 2,10,20\n"
        val dat = ext4.copyOfRange(0, 10 * 4096) + ext4.copyOfRange(20 * 4096, ext4.size)
        val script = """block_image_update("/dev/block/bootdevice/by-name/system", package_extract_file("system.transfer.list"), "system.new.dat", "system.patch.dat");
            package_extract_file("boot.img", "/dev/block/bootdevice/by-name/boot");"""
        val (file, report) = T.analyze(dir, "rom.zip", Fx.zip("system.new.dat" to dat, "system.transfer.list" to Fx.b(tl), "system.patch.dat" to ByteArray(0),
            "boot.img" to bootV0, "META-INF/com/google/android/updater-script" to Fx.b(script)))
        val p = ImagePreparer().prepare(report, file, vm, T.config(report, 1))
        val sys = File(p.drives.first { it.label == "system" }.path).readBytes()
        // the zero range (blocks 10..20) was skipped in the data stream and stays zero
        assertContentEquals(ext4.copyOfRange(0, 10 * 4096), sys.copyOfRange(0, 10 * 4096))
        assertContentEquals(ext4.copyOfRange(20 * 4096, ext4.size), sys.copyOfRange(20 * 4096, ext4.size))
        assertTrue(sys.copyOfRange(10 * 4096, 20 * 4096).all { it == 0.toByte() })
    }

    @Test fun fileBasedOtaCannotBePackedOnDevice() {
        val dir = T.tmp(); val vm = T.tmp()
        val (file, report) = T.analyze(dir, "cm.zip", Fx.zip("system/build.prop" to Fx.b("ro.build.version.sdk=19"), "boot.img" to bootV0,
            "META-INF/com/google/android/updater-script" to Fx.b("package_extract_dir(\"system\", \"/system\");")))
        val e = assertFailsWith<PrepareException> { ImagePreparer().prepare(report, file, vm, T.config(report, 1)) }
        assertTrue(e.message!!.contains("file-based OTA"), e.message)
    }

    @Test fun isoIsUsedInPlaceWithAWritableDataDisk() {
        val dir = T.tmp(); val vm = T.tmp()
        val (file, report) = T.analyze(dir, "android-x86_64-9.0-r2.iso", Fx.iso("Android-x86", listOf("KERNEL")))
        val p = ImagePreparer().prepare(report, file, vm, T.config(report, 1))
        assertEquals(BootStrategy.ISO_CDROM, p.strategy); assertEquals(file.absolutePath, p.cdrom)
        assertEquals(listOf("data"), p.drives.map { it.label }); assertEquals(1024L * 1024 * 1024, File(p.drives[0].path).length())
    }

    @Test fun preparationIsCachedAndInvalidatedWhenFirmwareChanges() {
        val dir = T.tmp(); val vm = T.tmp()
        val (file, report) = T.analyze(dir, "rom.zip", Fx.zip("boot.img" to bootV0, "system.img" to Fx.sparseOf(ext4), "META-INF/com/google/android/updater-script" to Fx.b("x")))
        val cfg = T.config(report, 1)
        val prep = ImagePreparer()
        assertNull(prep.cached(report, cfg, vm))
        val first = prep.prepare(report, file, vm, cfg)
        assertNotNull(prep.cached(report, cfg, vm))
        File(first.drives[0].path).setLastModified(1000)
        prep.prepare(report, file, vm, cfg.copy(storageGb = 2)) // grows user data without redoing the unpacking
        assertEquals(1000L, File(first.drives[0].path).lastModified() / 1000 * 1000, "cached images were not rewritten")
        assertEquals(2048L * 1024 * 1024, File(first.drives.last().path).length())
        assertNull(prep.cached(report, cfg.copy(arch = dev.firmwarebooter.analyzer.GuestArch.ARM32), vm), "changing architecture invalidates the preparation")
        File(first.drives[0].path).delete()
        assertNull(prep.cached(report, cfg, vm), "missing files invalidate the preparation")
    }

    @Test fun cancellationStopsPreparation() {
        val dir = T.tmp(); val vm = T.tmp()
        val (file, report) = T.analyze(dir, "rom.zip", Fx.zip("boot.img" to bootV0, "system.img" to Fx.sparseOf(ext4), "META-INF/com/google/android/updater-script" to Fx.b("x")))
        assertFailsWith<dev.firmwarebooter.analyzer.AnalysisCancelled> { ImagePreparer(isCancelled = { true }).prepare(report, file, vm, T.config(report, 1)) }
    }

    @Test fun kernelAndRamdiskFilesFromAospEmulatorZip() {
        val dir = T.tmp(); val vm = T.tmp()
        val (file, report) = T.analyze(dir, "x86_64.zip", Fx.zip("x86_64/kernel-ranchu" to Fx.x8664Kernel, "x86_64/ramdisk.img" to ramdisk, "x86_64/system.img" to Fx.sparseOf(ext4),
            "source.properties" to Fx.b("AndroidVersion.ApiLevel=34\nSystemImage.Abi=x86_64")))
        val p = ImagePreparer().prepare(report, file, vm, T.config(report, 1))
        assertContentEquals(Fx.x8664Kernel, File(p.kernel!!).readBytes()); assertContentEquals(ramdisk, File(p.ramdisk!!).readBytes())
    }
}

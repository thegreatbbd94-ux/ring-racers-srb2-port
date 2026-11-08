package dev.firmwarebooter.analyzer

import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AndroidVersionsTest {
    @Test fun tableCoversApi1To36WithoutGaps() {
        assertEquals((1..36).toList(), AndroidVersions.all.map { it.apiLevel })
        assertEquals("1.0", AndroidVersions.fromApi(1)!!.version)
        assertEquals("16", AndroidVersions.fromApi(36)!!.version)
        assertNull(AndroidVersions.fromApi(37))
    }

    @Test fun releaseStringsMapToApiLevels() {
        val cases = mapOf(
            "1.0" to 1, "1.5" to 3, "1.6" to 4, "2.1" to 7, "2.2.3" to 8, "2.3" to 9, "2.3.7" to 10, "3.2" to 13, "4.0.1" to 14, "4.0.4" to 15,
            "4.1.2" to 16, "4.2.2" to 17, "4.3" to 18, "4.4.4" to 19, "5.0.2" to 21, "5.1.1" to 22, "6.0.1" to 23, "7.0" to 24, "7.1.2" to 25,
            "8.0.0" to 26, "8.1.0" to 27, "9" to 28, "10" to 29, "11" to 30, "12" to 31, "12L" to 32, "13" to 33, "14" to 34, "15" to 35, "16" to 36,
            "Tiramisu" to 33, "VanillaIceCream" to 35,
        )
        for ((rel, api) in cases) assertEquals(api, AndroidVersions.apiFromRelease(rel), "release $rel")
        assertNull(AndroidVersions.apiFromRelease(""))
        assertNull(AndroidVersions.apiFromRelease("banana"))
    }

    @Test fun displayNameIncludesCodename() {
        assertEquals("Android 9 (Pie, API 28)", AndroidVersions.displayFor(28, null))
        assertTrue(AndroidVersions.displayFor(99, null).contains("API 99"))
    }
}

class Lz4Test {
    @Test fun uncompressedBlocksAcrossFrames() {
        val data = ByteArray(200_000) { (it * 31).toByte() }
        val out = Lz4InputStream(ByteArrayInputStream(Fx.lz4Frame(data))).readBytes()
        assertContentEquals(data, out)
        val two = Lz4InputStream(ByteArrayInputStream(Fx.lz4Frame(data) + Fx.lz4Frame(byteArrayOf(1, 2, 3)))).readBytes()
        assertEquals(data.size + 3, two.size)
    }

    @Test fun compressedBlockWithOverlappingMatch() {
        // sequence 1: literals "abcd", match offset 4 length 8; final sequence: literals "xyz"
        val block = byteArrayOf(0x44, 'a'.code.toByte(), 'b'.code.toByte(), 'c'.code.toByte(), 'd'.code.toByte(), 4, 0, 0x30, 'x'.code.toByte(), 'y'.code.toByte(), 'z'.code.toByte())
        val frame = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0) + Fx.le32(block.size.toLong()) + block + Fx.le32(0)
        assertEquals("abcdabcdabcdxyz", String(Lz4InputStream(ByteArrayInputStream(frame)).readBytes()))
    }

    @Test fun longLiteralAndMatchLengthsUseExtensionBytes() {
        val lit = "q".repeat(300).toByteArray()
        // token: literal len 15 + ext (300-15=285 -> 255, 30), match len 15 (-> 19 + ext 6 => 25)
        val block = byteArrayOf(0xFF.toByte(), 255.toByte(), 30) + lit + byteArrayOf(1, 0, 6) + byteArrayOf(0x10, 'Z'.code.toByte())
        val out = ByteArray(1000)
        val end = Lz4InputStream.decodeBlock(block, block.size, out, 0)
        assertEquals(300 + 25 + 1, end)
        assertTrue(out.copyOf(end).take(325).all { it == 'q'.code.toByte() })
        assertEquals('Z'.code.toByte(), out[325])
    }

    @Test fun legacyFrameFormat() {
        val block = byteArrayOf(0x30, 'a'.code.toByte(), 'b'.code.toByte(), 'c'.code.toByte())
        val legacy = Fx.le32(0x184C2102) + Fx.le32(block.size.toLong()) + block + Fx.le32(block.size.toLong()) + block
        assertEquals("abcabc", String(Lz4InputStream(ByteArrayInputStream(legacy)).readBytes()))
    }

    @Test fun corruptDataThrowsIoException() {
        val bad = byteArrayOf(0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0) + Fx.le32(3) + byteArrayOf(0x1F, 9, 9) + Fx.le32(0)
        assertFailsWith<IOException> { Lz4InputStream(ByteArrayInputStream(bad)).readBytes() }
        assertFailsWith<IOException> { Lz4InputStream(ByteArrayInputStream(byteArrayOf(1, 2, 3, 4, 5))).readBytes() }
    }
}

class SparseImageTest {
    private val dir = java.nio.file.Files.createTempDirectory("sparse").toFile()

    @Test fun expandsRawFillAndHoles() {
        val raw = ByteArray(4096) { 7 }
        val img = Fx.sparse(listOf(Fx.Raw(raw), Fx.Fill(0x01020304, 1), Fx.DontCare(2), Fx.Raw(ByteArray(10) { 9 })))
        val out = File(dir, "out.img")
        val logical = RandomAccessFile(out, "rw").use { SparseImage.expand(ByteArrayInputStream(img), it) }
        assertEquals(5L * 4096, logical)
        val bytes = out.readBytes()
        assertEquals(5 * 4096, bytes.size)
        assertTrue(bytes.copyOfRange(0, 4096).all { it == 7.toByte() })
        assertEquals(4.toByte(), bytes[4096]); assertEquals(1.toByte(), bytes[4099])
        assertTrue(bytes.copyOfRange(8192, 16384).all { it == 0.toByte() })
        assertEquals(9.toByte(), bytes[16384])
    }

    @Test fun streamViewMatchesExpand() {
        val img = Fx.sparse(listOf(Fx.Raw(ByteArray(5000) { it.toByte() }), Fx.Fill(0x0A0B0C0D, 2), Fx.DontCare(1)))
        val viaStream = SparseImage.openStream(ByteArrayInputStream(img)).readBytes()
        val f = File(dir, "x.img")
        RandomAccessFile(f, "rw").use { SparseImage.expand(ByteArrayInputStream(img), it) }
        assertContentEquals(f.readBytes(), viaStream)
    }

    @Test fun limitIsEnforced() {
        val img = Fx.sparse(listOf(Fx.DontCare(1000)))
        RandomAccessFile(File(dir, "big.img"), "rw").use { assertFailsWith<IOException> { SparseImage.expand(ByteArrayInputStream(img), it, limit = 4096) } }
    }
}

class MagicTest {
    private fun pad(n: Int = Magic.SNIFF_BYTES) = ByteArray(n)

    @Test fun detectsCommonFormats() {
        assertEquals(ImageFormat.ZIP, Magic.detect(Fx.zip("a" to byteArrayOf(1))))
        assertEquals(ImageFormat.GZIP, Magic.detect(Fx.gzip(byteArrayOf(1, 2))))
        assertEquals(ImageFormat.LZ4_FRAME, Magic.detect(Fx.lz4Frame(byteArrayOf(1))))
        assertEquals(ImageFormat.PAYLOAD, Magic.detect(Fx.payloadBin(listOf(Triple("system", 1L, false)))))
        assertEquals(ImageFormat.BOOT_IMG, Magic.detect(Fx.bootImage(0, Fx.arm64Kernel)))
        assertEquals(ImageFormat.SPARSE, Magic.detect(Fx.sparse(listOf(Fx.DontCare(1)))))
        assertEquals(ImageFormat.TAR, Magic.detect(Fx.tar("x" to byteArrayOf(1))))
        assertEquals(ImageFormat.EXT4, Magic.detect(Fx.resource("fx-ext4.img.gz").copyOf(Magic.SNIFF_BYTES)))
        assertEquals(ImageFormat.ISO9660, Magic.detect(Fx.iso("X", emptyList())))
        assertEquals(ImageFormat.LP_SUPER, Magic.detect(Fx.lpSuper(listOf("system" to ByteArray(4096))).copyOf(Magic.SNIFF_BYTES)))
        assertEquals(ImageFormat.XZ, Magic.detect(byteArrayOf(0xFD.toByte(), '7'.code.toByte(), 'z'.code.toByte(), 'X'.code.toByte(), 'Z'.code.toByte(), 0, 0, 0)))
        assertEquals(ImageFormat.UNKNOWN, Magic.detect(pad()))
    }

    @Test fun erofsAndF2fsMagicAtOffset1024() {
        val e = pad(); e[1024] = 0xE2.toByte(); e[1025] = 0xE1.toByte(); e[1026] = 0xF5.toByte(); e[1027] = 0xE0.toByte()
        assertEquals(ImageFormat.EROFS, Magic.detect(e))
        val f = pad(); f[1024] = 0x10; f[1025] = 0x20; f[1026] = 0xF5.toByte(); f[1027] = 0xF2.toByte()
        assertEquals(ImageFormat.F2FS, Magic.detect(f))
    }
}

class BuildPropsTest {
    @Test fun parsesKeyValuesAndIgnoresComments() {
        val p = BuildProps.parse("# comment\nro.a=1\n  ro.b = two words \nimport /x/y\nro.c?=3\n\nbroken line\nro.d=")
        assertEquals("1", p["ro.a"]); assertEquals("two words", p["ro.b"]); assertEquals("3", p["ro.c"]); assertEquals("", p["ro.d"])
        assertEquals(4, p.size)
    }

    @Test fun fingerprintParsing() {
        val fp = BuildProps.parseFingerprint("samsung/g991bxx/g991b:13/TP1A.220624.014/G991BXXU5:user/release-keys")!!
        assertEquals("samsung", fp.brand); assertEquals("13", fp.release); assertEquals("TP1A.220624.014", fp.buildId); assertEquals("user", fp.type)
        assertNull(BuildProps.parseFingerprint("nonsense")); assertNull(BuildProps.parseFingerprint(null))
    }

    @Test fun abiListCombinesAllKeys() {
        val l = BuildProps.abiList(mapOf("ro.product.cpu.abilist" to "arm64-v8a,armeabi-v7a", "ro.product.cpu.abi" to "arm64-v8a", "ro.product.cpu.abi2" to "armeabi"))
        assertEquals(listOf("arm64-v8a", "armeabi-v7a", "armeabi"), l)
    }

    @Test fun socClassification() {
        assertEquals(SocFamily.QUALCOMM, BuildProps.classifySoc("kona", "qcom"))
        assertEquals(SocFamily.EXYNOS, BuildProps.classifySoc("exynos2100"))
        assertEquals(SocFamily.MEDIATEK, BuildProps.classifySoc("mt6765"))
        assertEquals(SocFamily.EMULATOR, BuildProps.classifySoc("ranchu"))
        assertEquals(SocFamily.INTEL, BuildProps.classifySoc("android-x86"))
        assertEquals(SocFamily.TENSOR, BuildProps.classifySoc("gs101"))
        assertNull(BuildProps.classifySoc(null, null))
    }
}

class UpdaterScriptTest {
    private val script = """
        ui_print("Welcome to FooROM 17.1");
        assert(getprop("ro.product.device") == "beyond1" || getprop("ro.build.product") == "beyond1lte");
        ui_print("Target: samsung/beyond1/beyond1:10/QP1A.190711.020/eng:user/release-keys");
        mount("ext4", "EMMC", "/dev/block/platform/soc/by-name/system", "/system");
        block_image_update("/dev/block/bootdevice/by-name/system", package_extract_file("system.transfer.list"), "system.new.dat.br", "system.patch.dat") || abort("fail");
        package_extract_file("boot.img", "/dev/block/bootdevice/by-name/boot");
    """.trimIndent()

    @Test fun extractsDevicesTargetAndPartitions() {
        val i = UpdaterScript.parse("META-INF/com/google/android/updater-script", script)
        assertEquals(listOf("beyond1", "beyond1lte"), i.assertedDevices)
        assertEquals("samsung/beyond1/beyond1:10/QP1A.190711.020/eng:user/release-keys", i.targetFingerprint)
        assertTrue(i.usesBlockImageUpdate)
        assertTrue("system" in i.partitionsTouched && "boot" in i.partitionsTouched)
        assertFalse(i.isIncremental)
        assertEquals("Welcome to FooROM 17.1", i.banner.first())
    }

    @Test fun detectsIncrementalUpdates() {
        val inc = """assert(file_getprop("/system/build.prop", "ro.build.fingerprint") == "a/b/c:9/X/1:user/release-keys");
            assert(apply_patch_check("EMMC:boot:123:abc", "def"));
            block_image_verify("/dev/block/by-name/system", package_extract_file("system.transfer.list"), "system.new.dat", "system.patch.dat");"""
        val i = UpdaterScript.parse("u", inc)
        assertTrue(i.isIncremental); assertEquals(1, i.sourceFingerprints.size)
    }

    @Test fun transferListParsing() {
        val full = "4\n2000\n0\n0\nnew 2,0,1000\nnew 2,1000,2000\nerase 2,5,6\n"
        val t = TransferList.parse(full)!!
        assertEquals(4, t.version); assertEquals(2000, t.newBlocks); assertFalse(t.isIncremental)
        assertTrue(TransferList.parse("4\n10\n0\n0\nstash abc 2,0,1\nbsdiff 0 1 a b c d e")!!.isIncremental)
        assertNull(TransferList.parse("garbage"))
    }
}

class PayloadTest {
    @Test fun parsesFullOtaManifest() {
        val bin = Fx.payloadBin(listOf(Triple("boot", 67108864L, false), Triple("system", 3_000_000_000L, false), Triple("vendor", 800_000_000L, false)),
            dynamic = listOf("system", "vendor"))
        val info = PayloadParser.parse(ByteArrayInputStream(bin))
        assertEquals(2, info.formatVersion); assertFalse(info.isIncremental)
        assertEquals(listOf("boot", "system", "vendor"), info.partitions.map { it.name })
        assertEquals(3_000_000_000L, info.partitions[1].sizeBytes)
        assertEquals("2024-01-05", info.securityPatchLevel); assertEquals(listOf("system", "vendor"), info.dynamicPartitions)
        assertEquals(3, info.operationTypes["REPLACE_XZ"]); assertTrue(info.vabc)
    }

    @Test fun detectsIncrementalViaOldPartitionInfoOrDeltaOps() {
        assertTrue(PayloadParser.parse(ByteArrayInputStream(Fx.payloadBin(listOf(Triple("system", 10L, true))))).isIncremental)
        assertTrue(PayloadParser.parse(ByteArrayInputStream(Fx.payloadBin(listOf(Triple("system", 10L, false)), deltaOps = true))).isIncremental)
    }

    @Test fun detailedParseExposesOperations() {
        val bin = Fx.payloadWithOps(
            listOf("system" to listOf(Fx.TestOp(PayloadOp.REPLACE, ByteArray(4096) { 1 }, 0, 1), Fx.TestOp(PayloadOp.ZERO, ByteArray(0), 1, 3))),
            mapOf("system" to 16384L),
        )
        val d = PayloadParser.parseDetailed(ByteArrayInputStream(bin))
        assertEquals(1, d.partitions.size); assertEquals(16384L, d.partitions[0].sizeBytes)
        val ops = d.partitions[0].ops
        assertEquals(listOf(PayloadOp.REPLACE, PayloadOp.ZERO), ops.map { it.type })
        assertEquals(listOf(0L to 1L), ops[0].dstExtents); assertEquals(listOf(1L to 3L), ops[1].dstExtents)
        assertContentEquals(ByteArray(4096) { 1 }, bin.copyOfRange((d.dataStart + ops[0].dataOffset).toInt(), (d.dataStart + ops[0].dataOffset + ops[0].dataLength).toInt()))
    }

    @Test fun rejectsGarbage() {
        assertFailsWith<IOException> { PayloadParser.parse(ByteArrayInputStream(ByteArray(100))) }
        assertFailsWith<IOException> { PayloadParser.parse(ByteArrayInputStream(Fx.b("CrAU") + Fx.be64(2) + Fx.be64(1L shl 40) + Fx.be32(0))) }
    }
}

class BootImageTest {
    @Test fun osVersionDecoding() {
        val (v, api, patch) = BootImageParser.decodeOsVersion(Fx.osVersion(13, 0, 0, 2023, 9))
        assertEquals("13.0.0", v); assertEquals(33, api); assertEquals("2023-09", patch)
        assertEquals(19, BootImageParser.decodeOsVersion(Fx.osVersion(4, 4, 2, 2014, 3)).second)
        assertNull(BootImageParser.decodeOsVersion(0).first)
    }

    @Test fun parsesV0WithRamdiskProps() {
        val rd = Fx.gzip(Fx.cpioNewc("default.prop" to Fx.b("ro.build.version.sdk=24\nro.hardware=qcom\n"), "init.qcom.rc" to Fx.b("x"), "fstab.qcom" to Fx.b("y")))
        val img = Fx.bootImage(0, Fx.arm64Kernel, rd, Fx.osVersion(7, 0, 0, 2017, 1), "console=ttyMSM0 androidboot.hardware=qcom")
        val info = BootImageParser.analyze("boot.img", ByteArrayInputStream(img))
        assertEquals(KernelArch.ARM64, info.kernelArch); assertEquals(24, info.osApiLevel); assertEquals("2017-01", info.patchLevel)
        assertEquals("24", info.ramdiskProps["ro.build.version.sdk"]); assertTrue("init.qcom.rc" in info.ramdiskHints)
        assertEquals("gzip", info.ramdiskCompression); assertTrue(info.cmdline.contains("androidboot.hardware=qcom"))
    }

    @Test fun parsesV4AndKernelVariants() {
        val img = Fx.bootImage(4, Fx.x8664Kernel, Fx.cpioNewc("prop.default" to Fx.b("ro.x=1")), Fx.osVersion(14, 0, 0, 2024, 2), "console=ttyS0")
        val info = BootImageParser.analyze("boot.img", ByteArrayInputStream(img))
        assertEquals(4, info.headerVersion); assertEquals(KernelArch.X86_64, info.kernelArch); assertEquals(34, info.osApiLevel)
        assertEquals("1", info.ramdiskProps["ro.x"]); assertEquals("none", info.ramdiskCompression)
        assertEquals(KernelArch.ARM32, KernelSniffer.sniff(Fx.arm32Kernel).first)
        assertEquals(KernelArch.X86, KernelSniffer.sniff(Fx.x86Kernel).first)
        assertEquals(KernelArch.ARM64, KernelSniffer.sniff(Fx.gzip(Fx.arm64Kernel)).first)
        assertEquals(KernelArch.ARM64, KernelSniffer.sniff(Fx.lz4Frame(Fx.arm64Kernel)).first)
    }

    @Test fun lz4WrappedBootImageStreams() {
        val img = Fx.bootImage(2, Fx.arm32Kernel, ByteArray(0), Fx.osVersion(5, 1, 1, 2016, 6))
        val info = BootImageParser.analyze("boot.img", Lz4InputStream(ByteArrayInputStream(Fx.lz4Frame(img))))
        assertEquals(KernelArch.ARM32, info.kernelArch); assertEquals(22, info.osApiLevel)
    }
}

class Ext4Test {
    private fun open(res: String): Ext4Reader {
        val f = File.createTempFile("ext", ".img"); f.deleteOnExit(); f.writeBytes(Fx.resource(res))
        return Ext4Reader(FileRandomAccess(f))
    }

    @Test fun readsFilesAndDirectoriesFromExtentFilesystem() {
        val fs = open("fx-ext4.img.gz")
        assertEquals("system", fs.volumeName)
        val props = BuildProps.parse(fs.readFile("system/build.prop")!!)
        assertEquals("33", props["ro.build.version.sdk"])
        assertTrue(fs.exists("system/lib64")); assertTrue(fs.exists("/system/bin/app_process64")); assertFalse(fs.exists("system/nothing"))
        assertEquals(3000, fs.readFile("system/lib64/libc.so")!!.size)
    }

    @Test fun readsLargeMultiBlockDirectories() {
        val names = open("fx-ext4.img.gz").list("system/etc")!!.map { it.name }
        assertEquals(400, names.size); assertTrue("file_with_a_long_name_number_400.conf" in names)
    }

    @Test fun followsSymlinks() {
        val fs = open("fx-ext4.img.gz")
        assertEquals(fs.readFile("system/build.prop")!!.size, fs.readFile("system/build.prop.link")!!.size)
        assertNotNull(fs.readFile("system/bin/app_process")) // absolute symlink -> /system/bin/app_process64
    }

    @Test fun readsClassicBlockMapFilesystem() {
        val fs = open("fx-ext2.img.gz")
        assertEquals("oldsys", fs.volumeName)
        assertEquals(2000, fs.readFile("system/lib/libc.so")!!.size)
        assertEquals("33", BuildProps.parse(fs.readFile("system/build.prop")!!)["ro.build.version.sdk"])
    }

    @Test fun rejectsNonExt() {
        assertFailsWith<IOException> { Ext4Reader(ByteArrayRandomAccess(ByteArray(8192))) }
    }
}

class LpMetadataTest {
    @Test fun parsesPartitionsAndExposesThemAsDevices() {
        val ext4 = Fx.resource("fx-ext4.img.gz")
        val superImg = Fx.lpSuper(listOf("system_a" to ext4, "vendor_a" to ByteArray(8192) { 1 }))
        val ra = ByteArrayRandomAccess(superImg)
        val parts = LpMetadata.parse(ra)
        assertEquals(listOf("system", "vendor"), parts.map { it.baseName })
        assertEquals(ext4.size.toLong(), parts[0].sizeBytes)
        val sys = LpMetadata.openPartition(ra, parts[0])
        assertEquals("33", BuildProps.parse(Ext4Reader(sys).readFile("system/build.prop")!!)["ro.build.version.sdk"])
    }

    @Test fun rejectsPlainFiles() { assertFailsWith<IOException> { LpMetadata.parse(ByteArrayRandomAccess(ByteArray(40000))) } }
}

class ArchiveTest {
    private val dir = java.nio.file.Files.createTempDirectory("arch").toFile()

    @Test fun tarReaderListsEntriesAndReadsContent() {
        val f = Fx.write(dir, "a.tar", Fx.tar("boot.img.lz4" to ByteArray(1000) { 1 }, "meta-data/x.txt" to Fx.b("hello"), "super.img.lz4" to ByteArray(5000) { 2 }))
        val r = TarArchiveReader(f, gzip = false)
        assertEquals(listOf("boot.img.lz4", "meta-data/x.txt", "super.img.lz4"), r.entries.map { it.name })
        assertEquals("hello", String(r.open(r.entries[1]).readBytes()))
        assertEquals(5000, r.open(r.entries[2]).readBytes().size)
    }

    @Test fun tarGzWorks() {
        val f = Fx.write(dir, "a.tar.gz", Fx.gzip(Fx.tar("x" to Fx.b("one"), "y" to Fx.b("two"))))
        val r = TarArchiveReader(f, gzip = true)
        assertEquals("two", String(r.open(r.entries[1]).readBytes()))
    }

    @Test fun nonTarIsRejected() {
        assertFailsWith<IOException> { TarArchiveReader(Fx.write(dir, "junk.tar", ByteArray(4096) { 5 }), false) }
    }

    @Test fun truncatedTarIsFlagged() {
        val full = Fx.tar("a" to ByteArray(10_000))
        val r = TarArchiveReader(Fx.write(dir, "cut.tar", full.copyOf(5000)), false)
        assertTrue(r.truncated)
    }

    @Test fun tarMd5TrailerParsing() {
        val f = Fx.write(dir, "AP.tar.md5", Fx.tarMd5("AP.tar", "boot.img" to ByteArray(100)))
        val t = TarMd5.readTrailer(f)!!
        assertEquals("AP.tar", t.name); assertEquals(32, t.md5.length)
        assertEquals(t.md5, Checksums.digests(f, t.tarBytes).second)
        assertNull(TarMd5.readTrailer(Fx.write(dir, "plain.tar", Fx.tar("a" to ByteArray(3)))))
    }

    @Test fun zipReaderExposesCrc() {
        val r = ZipArchiveReader(Fx.write(dir, "z.zip", Fx.zip("a.txt" to Fx.b("data"))))
        assertEquals(1, r.entries.size); assertNotNull(r.entries[0].crc32)
        assertFailsWith<IOException> { ZipArchiveReader(Fx.write(dir, "bad.zip", ByteArray(100))) }
    }

    @Test fun isoReaderListsRoot() {
        val info = Iso9660.read(ByteArrayRandomAccess(Fx.iso("Android-x86", listOf("KERNEL", "INITRD.IMG", "SYSTEM.SFS"))))!!
        assertEquals("Android-x86", info.volumeLabel); assertEquals(listOf("KERNEL", "INITRD.IMG", "SYSTEM.SFS"), info.rootEntries)
    }

    @Test fun digestsMatchJdk() {
        val data = ByteArray(3_000_000) { (it % 251).toByte() }
        val f = Fx.write(dir, "d.bin", data)
        val (d, prefix) = Checksums.digests(f, 1_000_000)
        assertEquals(Fx.md5Hex(data), d.md5); assertEquals(Fx.sha256Hex(data), d.sha256)
        assertEquals(Fx.md5Hex(data.copyOf(1_000_000)), prefix)
    }
}

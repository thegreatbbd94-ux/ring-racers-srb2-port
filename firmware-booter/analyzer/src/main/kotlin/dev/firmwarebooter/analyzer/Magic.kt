package dev.firmwarebooter.analyzer

/** Identifies file/image formats from leading bytes. Needs ~34 KiB of prefix for the ISO check, 4.2 KiB for most others. */
enum class ImageFormat(val label: String) {
    ZIP("zip"), GZIP("gzip"), LZ4_FRAME("lz4"), LZ4_LEGACY("lz4 (legacy)"), XZ("xz"), BZIP2("bzip2"), ZSTD("zstd"),
    SEVEN_ZIP("7z"), RAR("rar"), TAR("tar"),
    SPARSE("sparse"), EXT4("ext4"), EROFS("erofs"), F2FS("f2fs"), SQUASHFS("squashfs"), LP_SUPER("super (LP)"),
    BOOT_IMG("boot.img"), VENDOR_BOOT("vendor_boot.img"), VBMETA("vbmeta"), ELF("ELF"), PAYLOAD("payload.bin"),
    ISO9660("iso9660"), CPIO("cpio"), QCOW2("qcow2"), VDI("vdi"), MBR_DISK("disk image (MBR/GPT)"), UNKNOWN("unknown"),
}

object Magic {
    const val SNIFF_BYTES = 34 * 1024

    fun detect(p: ByteArray): ImageFormat {
        fun at(o: Int, s: String) = p.startsWith(ascii(s), o)
        return when {
            p.size >= 4 && p[0] == 'P'.code.toByte() && p[1] == 'K'.code.toByte() && (p[2].toInt() == 3 || p[2].toInt() == 5) -> ImageFormat.ZIP
            p.size >= 2 && p.u8(0) == 0x1f && p.u8(1) == 0x8b -> ImageFormat.GZIP
            p.size >= 4 && p.le32(0) == 0x184D2204L -> ImageFormat.LZ4_FRAME
            p.size >= 4 && p.le32(0) == 0x184C2102L -> ImageFormat.LZ4_LEGACY
            p.size >= 6 && p.startsWith(byteArrayOf(0xFD.toByte(), '7'.code.toByte(), 'z'.code.toByte(), 'X'.code.toByte(), 'Z'.code.toByte(), 0)) -> ImageFormat.XZ
            at(0, "BZh") -> ImageFormat.BZIP2
            p.size >= 4 && p.le32(0) == 0xFD2FB528L -> ImageFormat.ZSTD
            p.size >= 6 && p.startsWith(byteArrayOf('7'.code.toByte(), 'z'.code.toByte(), 0xBC.toByte(), 0xAF.toByte(), 0x27, 0x1C)) -> ImageFormat.SEVEN_ZIP
            at(0, "Rar!") -> ImageFormat.RAR
            at(0, "CrAU") -> ImageFormat.PAYLOAD
            at(0, "ANDROID!") -> ImageFormat.BOOT_IMG
            at(0, "VNDRBOOT") -> ImageFormat.VENDOR_BOOT
            at(0, "AVB0") -> ImageFormat.VBMETA
            p.size >= 4 && p.le32(0) == SparseImage.MAGIC -> ImageFormat.SPARSE
            p.size >= 4 && p.u8(0) == 0x7f && at(1, "ELF") -> ImageFormat.ELF
            at(0, "hsqs") -> ImageFormat.SQUASHFS
            at(0, "QFI") && p.size > 3 && p.u8(3) == 0xfb -> ImageFormat.QCOW2
            at(0x40, "<<< Oracle VM VirtualBox Disk Image >>>") || at(0, "<<<") && at(0x20, "VirtualBox") -> ImageFormat.VDI
            p.size >= 1088 && p.le16(1080) == 0xEF53 -> ImageFormat.EXT4
            p.size >= 1028 && p.le32(1024) == 0xE0F5E1E2L -> ImageFormat.EROFS
            p.size >= 1028 && p.le32(1024) == 0xF2F52010L -> ImageFormat.F2FS
            p.size >= 4100 && p.le32(4096) == 0x616c4467L -> ImageFormat.LP_SUPER
            p.size >= 32774 && at(32769, "CD001") -> ImageFormat.ISO9660
            at(0, "070701") || at(0, "070702") -> ImageFormat.CPIO
            p.size >= 512 && TarHeader.isValid(p) -> ImageFormat.TAR
            p.size >= 512 && p.u8(510) == 0x55 && p.u8(511) == 0xAA -> ImageFormat.MBR_DISK
            else -> ImageFormat.UNKNOWN
        }
    }
}

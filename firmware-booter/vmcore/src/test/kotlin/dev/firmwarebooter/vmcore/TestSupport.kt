package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.AnalyzerOptions
import dev.firmwarebooter.analyzer.FirmwareAnalyzer
import dev.firmwarebooter.analyzer.FirmwareReport
import java.io.File
import java.nio.file.Files

object T {
    fun tmp(prefix: String = "vmc"): File = Files.createTempDirectory(prefix).toFile().also { it.deleteOnExit() }

    fun analyze(dir: File, name: String, bytes: ByteArray): Pair<File, FirmwareReport> {
        val f = File(dir, name); f.writeBytes(bytes)
        return f to FirmwareAnalyzer(AnalyzerOptions(workDir = dir)).analyze(f)
    }

    fun config(report: FirmwareReport, storageGb: Int? = null, id: String = "t1", name: String = "Test"): VmConfig {
        val ref = FirmwareRef(report.fileName, "firmware/${report.fileName}", report.fileSize, report.digests?.sha256, report.android?.displayName, report.android?.apiLevel)
        val base = VmPolicy.defaults(report, HostInfo(cores = 8, totalRamMb = 8192, freeStorageGb = 100), id, name, ref)
        return if (storageGb != null) base.copy(storageGb = storageGb) else base
    }

    fun awaitTrue(timeoutMs: Long = 5000, cond: () -> Boolean) {
        val end = System.currentTimeMillis() + timeoutMs
        while (!cond()) {
            if (System.currentTimeMillis() > end) throw AssertionError("condition not met within ${timeoutMs}ms")
            Thread.sleep(10)
        }
    }
}

package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.FirmwareReport
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.security.SecureRandom
import java.util.UUID

data class VmEntry(val config: VmConfig, val report: FirmwareReport?)

/**
 * File-based VM library: `<root>/vms/<id>/{vm.json, report.json, firmware/, runtime/}`.
 * Any number of VMs is supported; each VM directory is self-contained, so deleting it removes everything.
 */
class VmLibrary(val root: File) {
    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true; encodeDefaults = true }
    private val vmsDir get() = File(root, "vms")

    /** VM directories that couldn't be read (corrupt JSON); surfaced in the UI instead of crashing. */
    val loadErrors = mutableListOf<String>()

    fun vmDir(id: String): File {
        require(id.matches(Regex("[A-Za-z0-9_-]{1,64}"))) { "Bad VM id" }
        return File(vmsDir, id)
    }

    fun newId(): String = UUID.randomUUID().toString().replace("-", "").take(12)

    fun list(): List<VmEntry> {
        loadErrors.clear()
        val dirs = vmsDir.listFiles { f -> f.isDirectory } ?: return emptyList()
        return dirs.mapNotNull { d ->
            try { load(d.name) } catch (e: Exception) { loadErrors.add("${d.name}: ${e.message}"); null }
        }.sortedByDescending { it.config.createdAtMillis }
    }

    fun get(id: String): VmEntry? = try { load(id) } catch (_: Exception) { null }

    private fun load(id: String): VmEntry? {
        val dir = vmDir(id)
        val cfg = File(dir, "vm.json").takeIf { it.exists() } ?: return null
        val config = json.decodeFromString<VmConfig>(cfg.readText())
        val report = File(dir, "report.json").takeIf { it.exists() }?.let { runCatching { json.decodeFromString<FirmwareReport>(it.readText()) }.getOrNull() }
        return VmEntry(config, report)
    }

    fun save(config: VmConfig, report: FirmwareReport? = null) {
        val dir = vmDir(config.id).also { it.mkdirs() }
        atomicWrite(File(dir, "vm.json"), json.encodeToString(VmConfig.serializer(), config))
        if (report != null) atomicWrite(File(dir, "report.json"), json.encodeToString(FirmwareReport.serializer(), report))
    }

    fun delete(id: String): Boolean = vmDir(id).deleteRecursively()

    /** "Pixel" -> "Pixel", then "Pixel (2)", "Pixel (3)" … */
    fun uniqueName(base: String, exceptId: String? = null): String {
        val taken = list().filter { it.config.id != exceptId }.map { it.config.name }.toSet()
        if (base !in taken) return base
        var i = 2
        while ("$base ($i)" in taken) i++
        return "$base ($i)"
    }

    fun diskUsageBytes(id: String): Long = vmDir(id).walkTopDown().filter { it.isFile }.sumOf { it.length() }

    private fun atomicWrite(f: File, text: String) {
        val tmp = File(f.parentFile, f.name + ".tmp")
        tmp.writeText(text)
        if (!tmp.renameTo(f)) { f.delete(); if (!tmp.renameTo(f)) throw IOException("Could not write ${f.name}") }
    }
}

object Ports {
    /** First free loopback port in the VNC range (5900..5999) so `-vnc :N` can address it. */
    fun freeVncPort(avoid: Set<Int> = emptySet()): Int {
        for (p in QemuCommandBuilder.VNC_BASE_PORT until QemuCommandBuilder.VNC_BASE_PORT + 100) {
            if (p in avoid) continue
            try { ServerSocket(p, 1, InetAddress.getByName("127.0.0.1")).use { return p } } catch (_: IOException) { }
        }
        throw IOException("No free VNC port available")
    }
}

object VncPassword {
    private val chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    /** QEMU's VNC password auth only looks at 8 characters. */
    fun random(rng: SecureRandom = SecureRandom()): String = (1..8).map { chars[rng.nextInt(chars.length)] }.joinToString("")
}

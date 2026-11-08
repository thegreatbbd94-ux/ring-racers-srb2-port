package dev.firmwarebooter.vmcore

import dev.firmwarebooter.analyzer.Fx
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** A tiny RFB server that behaves like QEMU's VNC server for the parts the client uses. */
class FakeVncServer(private val password: String?, private var w: Int, private var h: Int) : Closeable {
    private val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
    val port get() = server.localPort
    val events = CopyOnWriteArrayList<String>()
    @Volatile var authFailed = false
    @Volatile var pixelFormat: List<Int> = emptyList()
    @Volatile var encodings: List<Int> = emptyList()
    private lateinit var out: DataOutputStream
    private val ready = CountDownLatch(1)

    init {
        thread(isDaemon = true) {
            try {
                val s = server.accept(); val inp = DataInputStream(s.getInputStream()); out = DataOutputStream(s.getOutputStream())
                out.write("RFB 003.008\n".toByteArray()); out.flush()
                val v = ByteArray(12); inp.readFully(v)
                out.writeByte(1); out.writeByte(if (password == null) 1 else 2); out.flush()
                val chosen = inp.readUnsignedByte()
                if (chosen == 2) {
                    val challenge = ByteArray(16) { (it * 7 + 1).toByte() }
                    out.write(challenge); out.flush()
                    val resp = ByteArray(16); inp.readFully(resp)
                    if (!resp.contentEquals(RfbClient.vncEncrypt(password!!, challenge))) {
                        authFailed = true
                        out.writeInt(1); val m = "Authentication failed".toByteArray(); out.writeInt(m.size); out.write(m); out.flush(); return@thread
                    }
                }
                out.writeInt(0); out.flush()
                inp.readUnsignedByte() // shared flag
                out.writeShort(w); out.writeShort(h)
                out.write(byteArrayOf(32, 24, 0, 1, 0, 255.toByte(), 0, 255.toByte(), 0, 255.toByte(), 16, 8, 0, 0, 0, 0))
                val name = "QEMU (fake)".toByteArray(); out.writeInt(name.size); out.write(name); out.flush()
                ready.countDown()
                while (true) {
                    when (inp.readUnsignedByte()) {
                        0 -> { inp.skipBytes(3); val pf = ByteArray(16); inp.readFully(pf); pixelFormat = pf.map { it.toInt() and 0xff } }
                        2 -> { inp.skipBytes(1); val n = inp.readUnsignedShort(); encodings = (0 until n).map { inp.readInt() } }
                        3 -> {
                            val inc = inp.readUnsignedByte(); inp.skipBytes(8)
                            events.add("update-request inc=$inc")
                            if (inc == 0) sendRaw(0, 0, w, h) { x, y -> pixel(x, y) }
                        }
                        4 -> { val down = inp.readUnsignedByte(); inp.skipBytes(2); events.add("key ${if (down == 1) "down" else "up"} 0x${Integer.toHexString(inp.readInt())}") }
                        5 -> { val m = inp.readUnsignedByte(); val x = inp.readUnsignedShort(); val y = inp.readUnsignedShort(); events.add("pointer $x,$y,$m") }
                        else -> return@thread
                    }
                }
            } catch (_: Exception) { }
        }
    }

    /** ARGB colour the server paints for pixel (x, y). */
    fun pixel(x: Int, y: Int): Int = 0xFF000000.toInt() or ((x * 4 and 0xff) shl 16) or ((y * 4 and 0xff) shl 8) or ((x + y) and 0xff)

    fun awaitClient() = assertTrue(ready.await(5, TimeUnit.SECONDS))

    @Synchronized fun sendRaw(x: Int, y: Int, rw: Int, rh: Int, color: (Int, Int) -> Int) {
        out.writeByte(0); out.writeByte(0); out.writeShort(1)
        out.writeShort(x); out.writeShort(y); out.writeShort(rw); out.writeShort(rh); out.writeInt(0)
        for (row in 0 until rh) for (col in 0 until rw) {
            val c = color(x + col, y + row)
            out.writeByte(c and 0xff); out.writeByte((c shr 8) and 0xff); out.writeByte((c shr 16) and 0xff); out.writeByte(0)
        }
        out.flush()
    }

    @Synchronized fun sendCopyRect(dstX: Int, dstY: Int, rw: Int, rh: Int, srcX: Int, srcY: Int) {
        out.writeByte(0); out.writeByte(0); out.writeShort(1)
        out.writeShort(dstX); out.writeShort(dstY); out.writeShort(rw); out.writeShort(rh); out.writeInt(1); out.writeShort(srcX); out.writeShort(srcY); out.flush()
    }

    @Synchronized fun sendResize(nw: Int, nh: Int) {
        w = nw; h = nh
        out.writeByte(0); out.writeByte(0); out.writeShort(1)
        out.writeShort(0); out.writeShort(0); out.writeShort(nw); out.writeShort(nh); out.writeInt(-223); out.flush()
    }

    override fun close() { server.close() }
}

class RfbClientTest {
    private class Collector : RfbClient.Listener {
        val frames = java.util.concurrent.atomic.AtomicInteger()
        @Volatile var connected: Triple<Int, Int, String>? = null
        @Volatile var disconnected = false
        override fun onConnected(width: Int, height: Int, name: String) { connected = Triple(width, height, name) }
        override fun onFrame(fb: Framebuffer) { frames.incrementAndGet() }
        override fun onDisconnected(error: Throwable?) { disconnected = true }
    }

    @Test fun rendersRawUpdatesWithPasswordAuth() {
        FakeVncServer("s3cret12", 64, 48).use { srv ->
            val l = Collector(); val c = RfbClient("127.0.0.1", srv.port, "s3cret12", l)
            c.connect(); srv.awaitClient()
            T.awaitTrue { l.frames.get() >= 1 }
            assertEquals(Triple(64, 48, "QEMU (fake)"), l.connected)
            val (w, h, px) = c.framebuffer.snapshot()
            assertEquals(64, w); assertEquals(48, h)
            for ((x, y) in listOf(0 to 0, 63 to 47, 10 to 20, 33 to 5)) assertEquals(srv.pixel(x, y), px[y * w + x], "pixel $x,$y")
            // we ask for 32bpp true colour little-endian and only the encodings we implement
            assertEquals(listOf(32, 24, 0, 1), srv.pixelFormat.take(4)); assertEquals(listOf(0, 1, -223), srv.encodings)
            c.close()
        }
    }

    @Test fun incrementalRequestFollowsEveryUpdate() {
        FakeVncServer(null, 16, 16).use { srv ->
            val l = Collector(); val c = RfbClient("127.0.0.1", srv.port, null, l); c.connect(); srv.awaitClient()
            T.awaitTrue { srv.events.contains("update-request inc=1") }
            c.close()
        }
    }

    @Test fun copyRectAndPartialUpdatesAndResize() {
        FakeVncServer(null, 32, 32).use { srv ->
            val l = Collector(); val c = RfbClient("127.0.0.1", srv.port, null, l); c.connect(); srv.awaitClient()
            T.awaitTrue { l.frames.get() >= 1 }
            srv.sendRaw(2, 2, 4, 4) { _, _ -> 0xFF112233.toInt() }
            T.awaitTrue { l.frames.get() >= 2 }
            assertEquals(0xFF112233.toInt(), c.framebuffer.snapshot().third[3 * 32 + 3]); assertEquals(srv.pixel(10, 10), c.framebuffer.snapshot().third[10 * 32 + 10])
            srv.sendCopyRect(20, 20, 4, 4, 2, 2)
            T.awaitTrue { l.frames.get() >= 3 }
            assertEquals(0xFF112233.toInt(), c.framebuffer.snapshot().third[22 * 32 + 22])
            srv.sendResize(48, 40)
            T.awaitTrue { c.framebuffer.width == 48 }
            assertEquals(40, c.framebuffer.height); assertEquals(48 * 40, c.framebuffer.snapshot().third.size)
            c.close()
        }
    }

    @Test fun forwardsPointerAndKeyboardInput() {
        FakeVncServer(null, 16, 16).use { srv ->
            val c = RfbClient("127.0.0.1", srv.port, null, Collector()); c.connect(); srv.awaitClient()
            c.sendPointer(5, 6, 1); c.sendPointer(7, 8, 0)
            c.tapKey(Keysyms.RETURN); c.tapKey('a'.code, Keysyms.CONTROL_L); c.typeText("Hié€")
            T.awaitTrue { srv.events.count { it.startsWith("key") } >= 14 }
            val ev = srv.events.filter { !it.startsWith("update") }
            assertEquals(listOf("pointer 5,6,1", "pointer 7,8,0", "key down 0xff0d", "key up 0xff0d"), ev.take(4))
            assertEquals(listOf("key down 0xffe3", "key down 0x61", "key up 0x61", "key up 0xffe3"), ev.drop(4).take(4))
            assertTrue("key down 0x48" in ev && "key down 0xe9" in ev && "key down 0x10020ac" in ev, ev.toString()) // H, é (Latin-1), € (Unicode range)
            c.close()
        }
    }

    @Test fun wrongPasswordIsReportedNotRetriedForever() {
        FakeVncServer("rightpass", 16, 16).use { srv ->
            val c = RfbClient("127.0.0.1", srv.port, "wrong", Collector())
            val e = assertFailsWith<RfbClient.RfbAuthException> { c.connect(timeoutMs = 3000) }
            assertTrue(e.message!!.contains("Authentication"), e.message); assertTrue(srv.authFailed)
        }
    }

    @Test fun missingPasswordIsAnAuthError() {
        FakeVncServer("rightpass", 16, 16).use { srv -> assertFailsWith<RfbClient.RfbAuthException> { RfbClient("127.0.0.1", srv.port, null, Collector()).connect(timeoutMs = 3000) } }
    }

    @Test fun connectionToNothingTimesOut() {
        val port = ServerSocket(0).use { it.localPort }
        assertFailsWith<java.io.IOException> { RfbClient("127.0.0.1", port, null, Collector()).connect(timeoutMs = 700) }
    }

    @Test fun disconnectIsReported() {
        val srv = FakeVncServer(null, 16, 16); val l = Collector()
        val c = RfbClient("127.0.0.1", srv.port, null, l); c.connect(); srv.awaitClient()
        srv.close(); c.close()
        T.awaitTrue { l.disconnected }; assertFalse(c.isConnected)
    }

    @Test fun vncDesMatchesIndependentReference() {
        // Reference computed with `openssl enc -des-ecb -nopad` using the bit-reversed key for "password":
        // reverse(p,a,s,s,w,o,r,d) = 0E 86 CE CE EE F6 4E 26
        val challenge = ByteArray(16) { it.toByte() }
        assertEquals("b866924125c8eebb9debc1db61c538e2", RfbClient.vncEncrypt("password", challenge).joinToString("") { "%02x".format(it) })
        // passwords are truncated to 8 characters, like QEMU does
        assertContentEquals(RfbClient.vncEncrypt("password", challenge), RfbClient.vncEncrypt("password-and-more", challenge))
        assertFalse(RfbClient.vncEncrypt("passwore", challenge).contentEquals(RfbClient.vncEncrypt("password", challenge)))
    }

    @Test fun keysymMapping() {
        assertEquals('A'.code, Keysyms.fromCodePoint('A'.code)); assertEquals(0xe9, Keysyms.fromCodePoint(0xe9)); assertEquals(0x01000000 + 0x20ac, Keysyms.fromCodePoint(0x20ac))
        assertEquals(0xffbe, Keysyms.f(1)); assertEquals(0xffc9, Keysyms.f(12))
    }
}

class VmLibraryTest {
    private fun cfg(id: String, name: String, created: Long) = VmConfig(id, name, 2048, 2, 8, Resolution(720, 1280, 320), dev.firmwarebooter.analyzer.GuestArch.ARM64,
        firmware = FirmwareRef("a.zip", "firmware/a.zip", 10), createdAtMillis = created)

    @Test fun supportsManyVmsAndRoundTripsThem() {
        val lib = VmLibrary(T.tmp())
        val dir = T.tmp()
        val report = T.analyze(dir, "rom.zip", Fx.zip("system/build.prop" to Fx.b("ro.build.version.sdk=30"))).second
        repeat(25) { lib.save(cfg(lib.newId(), "VM $it", it.toLong()), if (it == 0) report else null) }
        val all = lib.list()
        assertEquals(25, all.size); assertEquals("VM 24", all.first().config.name, "newest first")
        val withReport = all.first { it.config.name == "VM 0" }
        assertEquals(report, withReport.report)
        assertEquals(withReport.config, lib.get(withReport.config.id)!!.config)
    }

    @Test fun updateOverwritesAndDeleteRemovesEverything() {
        val lib = VmLibrary(T.tmp()); val c = cfg("abc", "One", 1)
        lib.save(c); lib.save(c.copy(name = "Renamed", ramMb = 4096))
        assertEquals(1, lib.list().size); assertEquals("Renamed", lib.get("abc")!!.config.name); assertEquals(4096, lib.get("abc")!!.config.ramMb)
        java.io.File(lib.vmDir("abc"), "runtime").mkdirs(); java.io.File(lib.vmDir("abc"), "runtime/data.img").writeBytes(ByteArray(100))
        assertTrue(lib.diskUsageBytes("abc") >= 100)
        assertTrue(lib.delete("abc")); assertNull(lib.get("abc")); assertFalse(lib.vmDir("abc").exists())
    }

    @Test fun corruptEntriesDoNotBreakTheLibrary() {
        val lib = VmLibrary(T.tmp())
        lib.save(cfg("good", "Good", 2))
        java.io.File(lib.vmDir("bad").also { it.mkdirs() }, "vm.json").writeText("{ not json")
        assertEquals(listOf("Good"), lib.list().map { it.config.name }); assertEquals(1, lib.loadErrors.size)
    }

    @Test fun idsCannotEscapeTheLibraryDirectory() {
        val lib = VmLibrary(T.tmp())
        assertFailsWith<IllegalArgumentException> { lib.vmDir("../../etc") }
        assertFailsWith<IllegalArgumentException> { lib.delete("a/b") }
    }

    @Test fun uniqueNames() {
        val lib = VmLibrary(T.tmp())
        lib.save(cfg("1", "Pixel", 1)); lib.save(cfg("2", "Pixel (2)", 2))
        assertEquals("Pixel (3)", lib.uniqueName("Pixel")); assertEquals("Fresh", lib.uniqueName("Fresh")); assertEquals("Pixel", lib.uniqueName("Pixel", exceptId = "1"))
    }

    @Test fun vncPasswordsAndPorts() {
        val pws = (1..50).map { VncPassword.random() }.toSet()
        assertTrue(pws.all { it.length == 8 }); assertTrue(pws.size > 45)
        val p = Ports.freeVncPort(); assertTrue(p in 5900..5999)
        ServerSocket(p, 1, InetAddress.getByName("127.0.0.1")).use { assertTrue(Ports.freeVncPort() != p) }
    }
}

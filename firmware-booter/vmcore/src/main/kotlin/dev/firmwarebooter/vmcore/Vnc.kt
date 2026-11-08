package dev.firmwarebooter.vmcore

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** ARGB framebuffer shared between the network thread (writer) and the UI (reader). */
class Framebuffer(width: Int, height: Int) {
    @Volatile var width: Int = width; private set
    @Volatile var height: Int = height; private set
    @Volatile var pixels: IntArray = IntArray(width * height); private set
    @Volatile var version: Long = 0; private set

    @Synchronized fun resize(w: Int, h: Int) {
        width = w; height = h; pixels = IntArray(w * h); version++
    }

    @Synchronized fun touch() { version++ }

    /** Copy of the current pixels together with their size (consistent snapshot). */
    @Synchronized fun snapshot(): Triple<Int, Int, IntArray> = Triple(width, height, pixels.copyOf())

    @Synchronized fun <T> withPixels(block: (w: Int, h: Int, px: IntArray) -> T): T = block(width, height, pixels)
}

/**
 * Minimal RFB 3.8 client: None/VNC-password auth, Raw + CopyRect + DesktopSize encodings.
 * That's all QEMU's VNC server needs, and Raw is fine over loopback.
 */
class RfbClient(
    private val host: String,
    private val port: Int,
    private val password: String?,
    private val listener: Listener,
) {
    interface Listener {
        fun onConnected(width: Int, height: Int, name: String) {}
        fun onFrame(fb: Framebuffer) {}
        fun onClipboard(text: String) {}
        fun onBell() {}
        fun onDisconnected(error: Throwable?) {}
    }

    @Volatile private var socket: Socket? = null
    private var out: DataOutputStream? = null
    @Volatile private var running = false
    private var thread: Thread? = null
    lateinit var framebuffer: Framebuffer; private set
    @Volatile var serverName: String = ""; private set

    /** Connects (retrying while QEMU is still starting) and starts the reader thread. Throws if the handshake fails. */
    fun connect(timeoutMs: Long = 20_000, cancelled: () -> Boolean = { false }) {
        val deadline = System.currentTimeMillis() + timeoutMs
        var last: IOException? = null
        while (System.currentTimeMillis() < deadline && !cancelled()) {
            try {
                val s = Socket()
                s.connect(InetSocketAddress(host, port), 2000)
                s.tcpNoDelay = true
                s.soTimeout = 5000
                try { handshake(s) } catch (e: IOException) { runCatching { s.close() }; if (e is RfbAuthException) throw e; last = e; Thread.sleep(300); continue }
                s.soTimeout = 0
                socket = s
                running = true
                thread = Thread({ readLoop(s) }, "rfb-reader").also { it.isDaemon = true; it.start() }
                return
            } catch (e: RfbAuthException) { throw e
            } catch (e: IOException) { last = e; Thread.sleep(300) }
        }
        throw last ?: IOException("Timed out connecting to the emulator display")
    }

    class RfbAuthException(message: String) : IOException(message)

    private lateinit var input: DataInputStream

    private fun handshake(s: Socket) {
        input = DataInputStream(BufferedInputStream(s.getInputStream(), 1 shl 16))
        val o = DataOutputStream(BufferedOutputStream(s.getOutputStream(), 1 shl 14))
        val ver = ByteArray(12); input.readFully(ver)
        val v = String(ver, Charsets.US_ASCII)
        if (!v.startsWith("RFB ")) throw IOException("Not a VNC server: $v")
        val minor = v.substring(8, 11).toIntOrNull() ?: 3
        val use38 = minor >= 8
        o.write((if (use38) "RFB 003.008\n" else if (minor >= 7) "RFB 003.007\n" else "RFB 003.003\n").toByteArray()); o.flush()

        val secType: Int
        if (minor >= 7) {
            val n = input.readUnsignedByte()
            if (n == 0) throw IOException("Server refused: " + readReason())
            val types = ByteArray(n); input.readFully(types)
            secType = when {
                1 in types.map { it.toInt() } && password == null -> 1
                2 in types.map { it.toInt() } && password != null -> 2
                1 in types.map { it.toInt() } -> 1
                else -> throw RfbAuthException("No supported VNC security type offered (${types.joinToString()})")
            }
            o.writeByte(secType); o.flush()
        } else {
            secType = input.readInt()
            if (secType == 0) throw IOException("Server refused: " + readReason())
        }
        if (secType == 2) {
            val pw = password ?: throw RfbAuthException("The display needs a password")
            val challenge = ByteArray(16); input.readFully(challenge)
            o.write(vncEncrypt(pw, challenge)); o.flush()
        }
        if (secType != 1 || use38) {
            val res = input.readInt()
            if (res != 0) throw RfbAuthException(if (use38) readReason() else "Authentication failed")
        }
        o.writeByte(1); o.flush() // ClientInit: shared
        val w = input.readUnsignedShort(); val h = input.readUnsignedShort()
        input.skipBytes(16) // server pixel format; we override it
        val nameLen = input.readInt()
        if (nameLen < 0 || nameLen > 4096) throw IOException("Bad server name length")
        val nameBytes = ByteArray(nameLen); input.readFully(nameBytes)
        serverName = String(nameBytes, Charsets.UTF_8)
        framebuffer = Framebuffer(w, h)

        // SetPixelFormat: 32 bpp, depth 24, little endian, true colour, R<<16 G<<8 B
        o.write(byteArrayOf(0, 0, 0, 0, 32, 24, 0, 1, 0, 255.toByte(), 0, 255.toByte(), 0, 255.toByte(), 16, 8, 0, 0, 0, 0))
        // SetEncodings: Raw, CopyRect, DesktopSize
        o.writeByte(2); o.writeByte(0); o.writeShort(3); o.writeInt(0); o.writeInt(1); o.writeInt(-223)
        // Full update request
        o.writeByte(3); o.writeByte(0); o.writeShort(0); o.writeShort(0); o.writeShort(w); o.writeShort(h)
        o.flush()
        out = o
        listener.onConnected(w, h, serverName)
    }

    private fun readReason(): String {
        val n = input.readInt()
        if (n < 0 || n > 4096) return "unknown reason"
        val b = ByteArray(n); input.readFully(b); return String(b, Charsets.UTF_8)
    }

    private fun readLoop(s: Socket) {
        var error: Throwable? = null
        try {
            val fb = framebuffer
            var line = ByteArray(0)
            while (running) {
                when (val type = input.readUnsignedByte()) {
                    0 -> {
                        input.readUnsignedByte()
                        val rects = input.readUnsignedShort()
                        repeat(rects) {
                            val x = input.readUnsignedShort(); val y = input.readUnsignedShort()
                            val w = input.readUnsignedShort(); val h = input.readUnsignedShort()
                            when (val enc = input.readInt()) {
                                0 -> {
                                    if (w.toLong() * h > 64L * 1024 * 1024) throw IOException("Rectangle too large")
                                    if (line.size < w * 4) line = ByteArray(w * 4)
                                    for (row in 0 until h) {
                                        input.readFully(line, 0, w * 4)
                                        synchronized(fb) {
                                            val px = fb.pixels
                                            if (y + row < fb.height && x + w <= fb.width) {
                                                var o = (y + row) * fb.width + x
                                                var i = 0
                                                for (col in 0 until w) {
                                                    px[o++] = 0xFF000000.toInt() or ((line[i + 2].toInt() and 0xff) shl 16) or ((line[i + 1].toInt() and 0xff) shl 8) or (line[i].toInt() and 0xff)
                                                    i += 4
                                                }
                                            }
                                        }
                                    }
                                }
                                1 -> {
                                    val sx = input.readUnsignedShort(); val sy = input.readUnsignedShort()
                                    synchronized(fb) {
                                        val px = fb.pixels
                                        val tmp = IntArray(w * h)
                                        for (row in 0 until h) if (sy + row < fb.height && sx + w <= fb.width) System.arraycopy(px, (sy + row) * fb.width + sx, tmp, row * w, w)
                                        for (row in 0 until h) if (y + row < fb.height && x + w <= fb.width) System.arraycopy(tmp, row * w, px, (y + row) * fb.width + x, w)
                                    }
                                }
                                -223 -> fb.resize(w, h)
                                else -> throw IOException("Unsupported VNC encoding $enc")
                            }
                        }
                        fb.touch()
                        listener.onFrame(fb)
                        requestUpdate(true)
                    }
                    1 -> { input.readUnsignedByte(); input.readUnsignedShort(); val n = input.readUnsignedShort(); input.skipBytes(n * 6) }
                    2 -> listener.onBell()
                    3 -> {
                        input.skipBytes(3)
                        val n = input.readInt()
                        if (n < 0 || n > 1 shl 20) throw IOException("Clipboard too large")
                        val b = ByteArray(n); input.readFully(b)
                        listener.onClipboard(String(b, Charsets.ISO_8859_1))
                    }
                    else -> throw IOException("Unknown VNC message type $type")
                }
            }
        } catch (e: Throwable) {
            if (running) error = e
        } finally {
            running = false
            runCatching { s.close() }
            listener.onDisconnected(error)
        }
    }

    private fun requestUpdate(incremental: Boolean) {
        val o = out ?: return
        synchronized(o) {
            try {
                o.writeByte(3); o.writeByte(if (incremental) 1 else 0)
                o.writeShort(0); o.writeShort(0); o.writeShort(framebuffer.width); o.writeShort(framebuffer.height); o.flush()
            } catch (_: IOException) { }
        }
    }

    /** buttons: bit0 left, bit1 middle, bit2 right, bit3/4 wheel up/down. */
    fun sendPointer(x: Int, y: Int, buttons: Int) {
        val o = out ?: return
        synchronized(o) {
            try {
                o.writeByte(5); o.writeByte(buttons and 0xff)
                o.writeShort(x.coerceIn(0, 65535)); o.writeShort(y.coerceIn(0, 65535)); o.flush()
            } catch (_: IOException) { }
        }
    }

    fun sendKey(keysym: Int, down: Boolean) {
        val o = out ?: return
        synchronized(o) {
            try {
                o.writeByte(4); o.writeByte(if (down) 1 else 0); o.writeShort(0); o.writeInt(keysym); o.flush()
            } catch (_: IOException) { }
        }
    }

    /** Press and release, optionally with held modifiers. */
    fun tapKey(keysym: Int, vararg modifiers: Int) {
        modifiers.forEach { sendKey(it, true) }
        sendKey(keysym, true); sendKey(keysym, false)
        modifiers.reversed().forEach { sendKey(it, false) }
    }

    fun typeText(text: String) {
        for (cp in text.codePoints().toArray()) {
            val ks = when (cp) { '\n'.code -> Keysyms.RETURN; '\t'.code -> Keysyms.TAB; else -> Keysyms.fromCodePoint(cp) }
            val needsShift = false
            tapKey(ks, *(if (needsShift) intArrayOf(Keysyms.SHIFT_L) else IntArray(0)))
        }
    }

    val isConnected: Boolean get() = running

    fun close() {
        running = false
        runCatching { socket?.close() }
        thread?.interrupt()
    }

    companion object {
        /** VNC password auth: DES-ECB with the password as key, each key byte bit-reversed. */
        fun vncEncrypt(password: String, challenge: ByteArray): ByteArray {
            val key = ByteArray(8)
            val pw = password.toByteArray(Charsets.ISO_8859_1)
            for (i in 0 until 8) {
                val b = if (i < pw.size) pw[i].toInt() and 0xff else 0
                key[i] = Integer.reverse(b).ushr(24).toByte()
            }
            val c = Cipher.getInstance("DES/ECB/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "DES"))
            return c.doFinal(challenge)
        }
    }
}

object Keysyms {
    const val BACKSPACE = 0xff08
    const val TAB = 0xff09
    const val RETURN = 0xff0d
    const val ESCAPE = 0xff1b
    const val HOME = 0xff50
    const val LEFT = 0xff51
    const val UP = 0xff52
    const val RIGHT = 0xff53
    const val DOWN = 0xff54
    const val PAGE_UP = 0xff55
    const val PAGE_DOWN = 0xff56
    const val END = 0xff57
    const val INSERT = 0xff63
    const val DELETE = 0xffff
    const val MENU = 0xff67
    const val SHIFT_L = 0xffe1
    const val CONTROL_L = 0xffe3
    const val ALT_L = 0xffe9
    const val SUPER_L = 0xffeb
    fun f(n: Int): Int { require(n in 1..12); return 0xffbe + n - 1 }

    /** X11 keysym for a Unicode code point (Latin-1 maps 1:1, everything else uses the 0x01000000 range). */
    fun fromCodePoint(cp: Int): Int = if (cp in 0x20..0x7e || cp in 0xa0..0xff) cp else 0x01000000 + cp
}

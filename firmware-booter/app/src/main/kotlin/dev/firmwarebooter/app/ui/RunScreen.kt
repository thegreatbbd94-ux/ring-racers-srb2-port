package dev.firmwarebooter.app.ui

import android.graphics.Bitmap
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Notes
import androidx.compose.material.icons.filled.Keyboard
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.key.utf16CodePoint
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.firmwarebooter.analyzer.humanSize
import dev.firmwarebooter.app.VmSession
import dev.firmwarebooter.app.app
import dev.firmwarebooter.vmcore.Keysyms
import dev.firmwarebooter.vmcore.RfbClient
import dev.firmwarebooter.vmcore.VmEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.math.min
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RunScreen(id: String, onBack: () -> Unit) {
    val ctx = LocalContext.current
    val app = ctx.app
    var entry by remember { mutableStateOf<VmEntry?>(null) }
    var session by remember { mutableStateOf<VmSession?>(null) }
    var showLog by remember { mutableStateOf(false) }
    var showType by remember { mutableStateOf(false) }
    var confirmPower by remember { mutableStateOf(false) }
    var immersive by remember { mutableStateOf(false) }

    LaunchedEffect(id) {
        val e = withContext(Dispatchers.IO) { app.library.get(id) }
        entry = e
        if (e != null) {
            val existing = app.vms.sessionFor(id)
            session = if (existing != null && !existing.isFinished) existing else if (existing != null) existing else app.vms.start(e)
        }
    }
    BackHandler { onBack() } // leaving the screen keeps the VM running in the background

    val s = session
    val state = s?.state?.collectAsState()?.value
    Scaffold(
        topBar = {
            if (!immersive) TopAppBar(
                title = { Column { Text(entry?.config?.name ?: "VM"); Text(stateLabel(state), style = MaterialTheme.typography.labelSmall) } },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back (VM keeps running)") } },
                actions = {
                    IconButton(onClick = { showLog = true }) { Icon(Icons.AutoMirrored.Filled.Notes, "Log") }
                    if (s != null && !s.isFinished) IconButton(onClick = { confirmPower = true }) { Icon(Icons.Filled.PowerSettingsNew, "Power") }
                },
            )
        },
        containerColor = Color.Black,
    ) { pad ->
        Column(Modifier.fillMaxSize().padding(pad)) {
            Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                when (state) {
                    null, VmSession.State.Idle -> Status("Preparing…")
                    is VmSession.State.Preparing -> Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(10.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("Preparing images", color = Color.White, style = MaterialTheme.typography.titleMedium)
                        Text(state.stage, color = Color.LightGray)
                        if (state.total > 0) LinearProgressIndicator(progress = { (state.done.toFloat() / state.total).coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth(0.8f))
                        else LinearProgressIndicator(Modifier.fillMaxWidth(0.8f))
                        if (state.total > 0) Text("${humanSize(state.done)} / ${humanSize(state.total)}", color = Color.LightGray, style = MaterialTheme.typography.bodySmall)
                        Text("First boot unpacks the firmware into raw disk images. This can take minutes for big ROMs.", color = Color.Gray, style = MaterialTheme.typography.bodySmall)
                    }
                    VmSession.State.Starting -> Status("Starting QEMU…")
                    is VmSession.State.Failed -> FailureCard(state, onRetry = { entry?.let { session = app.vms.start(it) } }, onLog = { showLog = true })
                    is VmSession.State.Stopped -> Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("VM stopped", color = Color.White, style = MaterialTheme.typography.titleMedium)
                        state.note?.let { Text(it, color = Color.LightGray) }
                        Button(onClick = { entry?.let { app.vms.forget(id); session = app.vms.start(it) } }) { Text("Boot again") }
                        TextButton(onClick = { showLog = true }) { Text("View log") }
                    }
                    VmSession.State.Stopping, is VmSession.State.Running -> if (s != null) GuestScreen(s, Modifier.fillMaxSize())
                }
            }
            if (s != null && !s.isFinished && state is VmSession.State.Running) KeyBar(s, onType = { showType = true }, onToggleChrome = { immersive = !immersive })
        }
    }

    if (showLog && s != null) LogDialog(s) { showLog = false }
    if (showType && s != null) TypeDialog({ showType = false }) { text -> s.client?.typeText(text) }
    if (confirmPower && s != null) AlertDialog(
        onDismissRequest = { confirmPower = false }, title = { Text("Power") },
        text = { Text("Shut down asks Android to power off cleanly (can take a while with software emulation). Force stop is like pulling the plug and may need a disk check on next boot.") },
        confirmButton = { TextButton(onClick = { s.requestShutdown(); confirmPower = false }) { Text("Shut down") } },
        dismissButton = { Row { TextButton(onClick = { s.forceStop(); confirmPower = false }) { Text("Force stop") }; TextButton(onClick = { confirmPower = false }) { Text("Cancel") } } },
    )
}

private fun stateLabel(s: VmSession.State?): String = when (s) {
    null, VmSession.State.Idle -> "Idle"
    is VmSession.State.Preparing -> "Preparing"
    VmSession.State.Starting -> "Starting"
    is VmSession.State.Running -> "Running · ${s.width}×${s.height}"
    VmSession.State.Stopping -> "Stopping"
    is VmSession.State.Stopped -> "Stopped"
    is VmSession.State.Failed -> "Failed"
}

@Composable private fun Status(text: String) { Text(text, color = Color.White, style = MaterialTheme.typography.titleMedium) }

@Composable
private fun FailureCard(f: VmSession.State.Failed, onRetry: () -> Unit, onLog: () -> Unit) {
    Column(Modifier.padding(24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Can't start this VM", color = Color(0xFFFF8A80), style = MaterialTheme.typography.titleMedium)
        Text(f.message, color = Color.White)
        f.advice?.let { Text(it, color = Color.LightGray, style = MaterialTheme.typography.bodySmall) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) { FilledTonalButton(onClick = onRetry) { Text("Try again") }; OutlinedButton(onClick = onLog) { Text("Log") } }
    }
}

/** Draws the guest framebuffer letterboxed and translates touches into VNC pointer events. */
@Composable
fun GuestScreen(session: VmSession, modifier: Modifier = Modifier) {
    val frames by session.frames.collectAsState()
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { runCatching { focus.requestFocus() } }
    var bmp by remember { mutableStateOf<Bitmap?>(null) }

    Canvas(
        modifier
            .background(Color.Black)
            .focusRequester(focus).focusable()
            .onPreviewKeyEvent { ev -> handleKey(session.client, ev) }
            .pointerInput(session) {
                awaitEachGesture {
                    val client = session.client ?: return@awaitEachGesture
                    val fb = client.framebuffer
                    fun map(p: Offset): Pair<Int, Int> {
                        val scale = min(size.width.toFloat() / fb.width, size.height.toFloat() / fb.height)
                        val ox = (size.width - fb.width * scale) / 2f; val oy = (size.height - fb.height * scale) / 2f
                        return ((p.x - ox) / scale).roundToInt().coerceIn(0, fb.width - 1) to ((p.y - oy) / scale).roundToInt().coerceIn(0, fb.height - 1)
                    }
                    val down = awaitFirstDown(requireUnconsumed = false)
                    var (x, y) = map(down.position)
                    client.sendPointer(x, y, 1)
                    var lastCentroidY = down.position.y
                    do {
                        val ev = awaitPointerEvent()
                        val pressed = ev.changes.filter { it.pressed }
                        if (pressed.size >= 2) { // two-finger drag = scroll wheel
                            val cy = pressed.map { it.position.y }.average().toFloat()
                            val dy = cy - lastCentroidY
                            if (kotlin.math.abs(dy) > 24f) { client.sendPointer(x, y, if (dy < 0) 8 else 16); client.sendPointer(x, y, 0); lastCentroidY = cy }
                        } else if (pressed.size == 1) {
                            val m = map(pressed[0].position); x = m.first; y = m.second
                            client.sendPointer(x, y, 1)
                        }
                        ev.changes.forEach { it.consume() }
                    } while (ev.changes.any { it.pressed })
                    client.sendPointer(x, y, 0)
                }
            },
    ) {
        val fb = session.framebuffer ?: return@Canvas
        frames // read to subscribe
        fb.withPixels { w, h, px ->
            var b = bmp
            if (b == null || b.width != w || b.height != h) { b = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888); bmp = b }
            b.setPixels(px, 0, w, 0, 0, w, h)
            val scale = min(size.width / w, size.height / h)
            val dw = (w * scale).roundToInt(); val dh = (h * scale).roundToInt()
            drawImage(b.asImageBitmap(), dstOffset = IntOffset(((size.width - dw) / 2).roundToInt(), ((size.height - dh) / 2).roundToInt()), dstSize = IntSize(dw, dh), filterQuality = FilterQuality.Low)
        }
    }
}

private fun handleKey(client: RfbClient?, ev: androidx.compose.ui.input.key.KeyEvent): Boolean {
    client ?: return false
    val down = when (ev.type) { KeyEventType.KeyDown -> true; KeyEventType.KeyUp -> false; else -> return false }
    val sym = when (ev.key) {
        Key.Enter, Key.NumPadEnter -> Keysyms.RETURN; Key.Backspace -> Keysyms.BACKSPACE; Key.Tab -> Keysyms.TAB; Key.Escape -> Keysyms.ESCAPE
        Key.DirectionLeft -> Keysyms.LEFT; Key.DirectionRight -> Keysyms.RIGHT; Key.DirectionUp -> Keysyms.UP; Key.DirectionDown -> Keysyms.DOWN
        Key.MoveHome -> Keysyms.HOME; Key.MoveEnd -> Keysyms.END; Key.PageUp -> Keysyms.PAGE_UP; Key.PageDown -> Keysyms.PAGE_DOWN; Key.Delete -> Keysyms.DELETE; Key.Insert -> Keysyms.INSERT
        Key.ShiftLeft, Key.ShiftRight -> Keysyms.SHIFT_L; Key.CtrlLeft, Key.CtrlRight -> Keysyms.CONTROL_L; Key.AltLeft, Key.AltRight -> Keysyms.ALT_L; Key.MetaLeft, Key.MetaRight -> Keysyms.SUPER_L
        Key.F1 -> Keysyms.f(1); Key.F2 -> Keysyms.f(2); Key.F3 -> Keysyms.f(3); Key.F4 -> Keysyms.f(4); Key.F5 -> Keysyms.f(5); Key.F6 -> Keysyms.f(6)
        Key.F7 -> Keysyms.f(7); Key.F8 -> Keysyms.f(8); Key.F9 -> Keysyms.f(9); Key.F10 -> Keysyms.f(10); Key.F11 -> Keysyms.f(11); Key.F12 -> Keysyms.f(12)
        else -> { val cp = ev.utf16CodePoint; if (cp > 0x1f && cp != 0x7f) Keysyms.fromCodePoint(cp) else return false }
    }
    client.sendKey(sym, down)
    return true
}

@Composable
private fun KeyBar(s: VmSession, onType: () -> Unit, onToggleChrome: () -> Unit) {
    var menu by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().background(Color(0xFF111111)).horizontalScroll(rememberScrollState()).padding(horizontal = 6.dp, vertical = 2.dp), horizontalArrangement = Arrangement.spacedBy(2.dp), verticalAlignment = Alignment.CenterVertically) {
        fun tap(k: Int, vararg mods: Int) { s.client?.tapKey(k, *mods) }
        KeyButton("Back") { tap(Keysyms.ESCAPE) }
        KeyButton("Home") { tap(Keysyms.HOME) }
        KeyButton("Menu") { tap(Keysyms.MENU) }
        KeyButton("Enter") { tap(Keysyms.RETURN) }
        KeyButton("Tab") { tap(Keysyms.TAB) }
        KeyButton("⌫") { tap(Keysyms.BACKSPACE) }
        KeyButton("↑") { tap(Keysyms.UP) }; KeyButton("↓") { tap(Keysyms.DOWN) }; KeyButton("←") { tap(Keysyms.LEFT) }; KeyButton("→") { tap(Keysyms.RIGHT) }
        IconButton(onClick = onType, modifier = Modifier.size(40.dp)) { Icon(Icons.Filled.Keyboard, "Type text", tint = Color.White) }
        Box {
            KeyButton("More ▾") { menu = true }
            DropdownMenu(menu, { menu = false }) {
                DropdownMenuItem({ Text("Ctrl+Alt+Del") }, { tap(Keysyms.DELETE, Keysyms.CONTROL_L, Keysyms.ALT_L); menu = false })
                DropdownMenuItem({ Text("Ctrl+Alt+F1 (console)") }, { tap(Keysyms.f(1), Keysyms.CONTROL_L, Keysyms.ALT_L); menu = false })
                DropdownMenuItem({ Text("Alt+F1 … F4") }, { for (n in 1..4) tap(Keysyms.f(n), Keysyms.ALT_L); menu = false })
                DropdownMenuItem({ Text("Page up") }, { tap(Keysyms.PAGE_UP); menu = false })
                DropdownMenuItem({ Text("Page down") }, { tap(Keysyms.PAGE_DOWN); menu = false })
                DropdownMenuItem({ Text("Hide / show app bar") }, { onToggleChrome(); menu = false })
            }
        }
    }
}

@Composable
private fun KeyButton(label: String, onClick: () -> Unit) {
    TextButton(onClick = onClick, contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 10.dp)) { Text(label, color = Color.White, fontSize = 13.sp) }
}

@Composable
private fun TypeDialog(onDismiss: () -> Unit, onSend: (String) -> Unit) {
    var text by remember { mutableStateOf("") }
    AlertDialog(onDismissRequest = onDismiss, title = { Text("Type into the VM") },
        text = { OutlinedTextField(text, { text = it }, label = { Text("Text to send") }, modifier = Modifier.fillMaxWidth()) },
        confirmButton = { TextButton(onClick = { onSend(text); onDismiss() }) { Text("Send") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Close") } })
}

@Composable
private fun LogDialog(s: VmSession, onDismiss: () -> Unit) {
    val lines by s.log.collectAsState()
    val list = rememberLazyListState()
    LaunchedEffect(lines.size) { if (lines.isNotEmpty()) list.scrollToItem(lines.size - 1) }
    AlertDialog(onDismissRequest = onDismiss, title = { Text("QEMU & serial log") },
        text = { LazyColumn(Modifier.heightIn(max = 420.dp), state = list) { items(lines) { Text(it, fontFamily = FontFamily.Monospace, fontSize = 11.sp) } } },
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close") } })
}

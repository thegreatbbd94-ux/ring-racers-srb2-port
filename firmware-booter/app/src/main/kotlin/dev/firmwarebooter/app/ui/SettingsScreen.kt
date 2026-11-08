package dev.firmwarebooter.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.MenuAnchorType
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.firmwarebooter.analyzer.GuestArch
import dev.firmwarebooter.app.app
import dev.firmwarebooter.vmcore.IssueLevel
import dev.firmwarebooter.vmcore.NetworkMode
import dev.firmwarebooter.vmcore.Resolution
import dev.firmwarebooter.vmcore.Resolutions
import dev.firmwarebooter.vmcore.VmConfig
import dev.firmwarebooter.vmcore.VmEntry
import dev.firmwarebooter.vmcore.VmLimits
import dev.firmwarebooter.vmcore.VmPolicy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(id: String, onBack: () -> Unit, onRun: (String) -> Unit) {
    val ctx = LocalContext.current
    val app = ctx.app
    var entry by remember { mutableStateOf<VmEntry?>(null) }
    var cfg by remember { mutableStateOf<VmConfig?>(null) }
    var limits by remember { mutableStateOf<VmLimits?>(null) }
    var confirmWipe by remember { mutableStateOf(false) }
    LaunchedEffect(id) {
        val e = withContext(Dispatchers.IO) { app.library.get(id) }
        entry = e
        if (e != null) {
            val lim = VmPolicy.limitsFor(e.report, app.engine.hostInfo())
            limits = lim; cfg = VmPolicy.clamp(e.config, lim)
        }
    }
    val c = cfg; val lim = limits
    Scaffold(topBar = {
        TopAppBar(title = { Text("VM settings") }, navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } })
    }) { pad ->
        if (c == null || lim == null) { Text(if (entry == null) "Loading…" else "", Modifier.padding(pad).padding(16.dp)); return@Scaffold }
        val issues = VmPolicy.validate(c, lim)
        val hasErrors = issues.any { it.level == IssueLevel.ERROR }
        val running = app.vms.sessionFor(id)?.isFinished == false
        fun save(thenRun: Boolean) {
            val s = c.copy(name = c.name.trim())
            app.library.save(s, null)
            if (thenRun) onRun(id) else onBack()
        }
        Column(Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            entry?.config?.firmware?.let { Text("${it.androidName ?: "Unknown Android"} · ${it.fileName}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            if (running) Text("This VM is running. Changes apply the next time it boots.", color = MaterialTheme.colorScheme.tertiary)

            OutlinedTextField(c.name, { cfg = c.copy(name = it.take(64)) }, label = { Text("Name") }, singleLine = true, modifier = Modifier.fillMaxWidth(), isError = c.name.isBlank())

            SettingBlock("Memory", "${c.ramMb} MB", "Needs ≥ ${lim.minRamMb} MB, recommended ${lim.recommendedRamMb} MB, max ${lim.maxRamMb} MB on this device" + if (lim.forced32) " (32-bit guest cap)" else "") {
                IntSlider(c.ramMb, lim.minRamMb, maxOf(lim.minRamMb + 64, lim.maxRamMb), 64) { cfg = c.copy(ramMb = it) }
            }
            SettingBlock("CPU cores", "${c.cpuCores}", if (lim.maxCores == 1) "Only one core: this Android version has no SMP support." else "1 to ${lim.maxCores} (this device has ${Runtime.getRuntime().availableProcessors()}). More cores help, but software emulation is slow either way.") {
                if (lim.maxCores > 1) IntSlider(c.cpuCores, 1, lim.maxCores, 1) { cfg = c.copy(cpuCores = it) }
            }
            SettingBlock("Storage", "${c.storageGb} GB", "Sparse disk: space is used only as the guest writes. ${lim.minStorageGb} to ${lim.maxStorageGb} GB.") {
                IntSlider(c.storageGb, lim.minStorageGb, maxOf(lim.minStorageGb + 1, lim.maxStorageGb), 1) { cfg = c.copy(storageGb = it) }
            }

            ResolutionEditor(c.resolution) { cfg = c.copy(resolution = it) }

            Dropdown("Architecture", c.arch.displayName, lim.allowedArchs, { it.displayName }, enabled = lim.allowedArchs.size > 1) { cfg = c.copy(arch = it) }
            if (lim.forced32) Text("Forced to 32-bit: ${lim.forcedReason}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
            else if (lim.allowedArchs.size == 1) Text("The firmware's kernel dictates this architecture.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (c.arch !in app.engine.supportedArchs()) Text("No QEMU binary for ${c.arch.displayName} is installed in this build; this VM can't boot until one is added.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)

            Dropdown("Network", c.network.label, NetworkMode.entries, { it.label }) { cfg = c.copy(network = it) }
            Text(c.network.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (c.network == NetworkMode.NAT_ADB) OutlinedTextField(c.adbHostPort.toString(), { s -> s.toIntOrNull()?.let { cfg = c.copy(adbHostPort = it) } }, label = { Text("Local ADB port") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), singleLine = true, modifier = Modifier.fillMaxWidth())

            issues.forEach { i ->
                Text((if (i.level == IssueLevel.ERROR) "✖ " else "⚠ ") + i.message, color = if (i.level == IssueLevel.ERROR) MaterialTheme.colorScheme.error else WarnColor, style = MaterialTheme.typography.bodySmall)
            }

            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(onClick = { save(false) }, enabled = !hasErrors, modifier = Modifier.weight(1f)) { Text("Save") }
                Button(onClick = { save(true) }, enabled = !hasErrors && !running, modifier = Modifier.weight(1f)) { Text("Save & boot") }
            }
            TextButton(onClick = { confirmWipe = true }, enabled = !running) { Text("Erase VM storage and re-prepare images") }
        }
        if (confirmWipe) AlertDialog(
            onDismissRequest = { confirmWipe = false }, title = { Text("Erase VM storage?") },
            text = { Text("Deletes the guest's data disk and unpacked images. The imported firmware stays; the next boot unpacks it again.") },
            confirmButton = { TextButton(onClick = { File(app.library.vmDir(id), "runtime").deleteRecursively(); confirmWipe = false }) { Text("Erase") } },
            dismissButton = { TextButton(onClick = { confirmWipe = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun SettingBlock(title: String, value: String, hint: String, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(Modifier.fillMaxWidth()) { Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f)); Text(value, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary) }
        content()
        Text(hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun IntSlider(value: Int, min: Int, max: Int, step: Int, onChange: (Int) -> Unit) {
    val steps = ((max - min) / step - 1).coerceAtLeast(0)
    Slider(value = value.toFloat().coerceIn(min.toFloat(), max.toFloat()), onValueChange = { onChange(((it - min) / step).roundToInt() * step + min) }, valueRange = min.toFloat()..max.toFloat(), steps = steps)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun <T> Dropdown(label: String, current: String, options: List<T>, text: (T) -> String, enabled: Boolean = true, onPick: (T) -> Unit) {
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(open && enabled, { if (enabled) open = it }) {
        OutlinedTextField(current, {}, readOnly = true, enabled = enabled, label = { Text(label) }, trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(open) },
            modifier = Modifier.menuAnchor(MenuAnchorType.PrimaryNotEditable).fillMaxWidth())
        ExposedDropdownMenu(open && enabled, { open = false }) { options.forEach { o -> DropdownMenuItem({ Text(text(o)) }, { onPick(o); open = false }) } }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ResolutionEditor(res: Resolution, onChange: (Resolution) -> Unit) {
    val preset = Resolutions.presets.firstOrNull { it == res }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Dropdown("Screen resolution", preset?.label ?: "Custom: ${res.label}", Resolutions.presets + Resolution(0, 0, 0), { if (it.width == 0) "Custom…" else it.label }) { p ->
            onChange(if (p.width == 0) res.copy(width = res.width.coerceAtLeast(320)) else p)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val kb = KeyboardOptions(keyboardType = KeyboardType.Number)
            OutlinedTextField(res.width.toString(), { s -> s.toIntOrNull()?.let { onChange(res.copy(width = it)) } }, label = { Text("Width") }, keyboardOptions = kb, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(res.height.toString(), { s -> s.toIntOrNull()?.let { onChange(res.copy(height = it)) } }, label = { Text("Height") }, keyboardOptions = kb, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(res.densityDpi.toString(), { s -> s.toIntOrNull()?.let { onChange(res.copy(densityDpi = it)) } }, label = { Text("dpi") }, keyboardOptions = kb, singleLine = true, modifier = Modifier.weight(1f))
        }
        Text("Lower resolutions are much faster: everything is drawn by the CPU.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

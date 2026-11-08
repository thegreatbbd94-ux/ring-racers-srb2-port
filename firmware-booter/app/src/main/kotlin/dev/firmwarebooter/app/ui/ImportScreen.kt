package dev.firmwarebooter.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.firmwarebooter.analyzer.BootLevel
import dev.firmwarebooter.analyzer.humanSize
import dev.firmwarebooter.app.ImportViewModel
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImportScreen(onBack: () -> Unit, onAdded: (String) -> Unit, vm: ImportViewModel = viewModel()) {
    val ui by vm.ui.collectAsState()
    val scope = rememberCoroutineScope()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) vm.pick(uri) }
    val busy = ui is ImportViewModel.Ui.Copying || ui is ImportViewModel.Ui.Analyzing

    Scaffold(topBar = {
        TopAppBar(title = { Text("Import firmware") }, navigationIcon = { IconButton(onClick = { vm.cancel(); onBack() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } })
    }) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            if (ui is ImportViewModel.Ui.Idle || ui is ImportViewModel.Ui.Error) {
                Text("Pick a firmware file. It is copied into the app, then checked: Android version, 32/64-bit, partitions, payload.bin, updater-script, build.prop, checksums and anything that can't boot in an emulator.",
                    style = MaterialTheme.typography.bodyMedium)
                Text("Supported: .zip (custom ROM, OTA, fastboot/factory), .tar, .tar.md5, .tar.gz (Samsung AP/Odin), payload.bin, .img/.lz4/.gz images, Android-x86 .iso.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OutlinedTextField(vm.expectedChecksum, { vm.expectedChecksum = it.trim() }, label = { Text("Expected MD5 / SHA-1 / SHA-256 (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Deep integrity check", style = MaterialTheme.typography.bodyLarge)
                        Text("Decompress every file in zips to verify CRCs. Slower, catches truncated downloads.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(vm.deepVerify, { vm.deepVerify = it })
                }
                Button(onClick = { picker.launch(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) { Icon(Icons.Filled.FileOpen, null); Text("  Choose file…") }
                (ui as? ImportViewModel.Ui.Error)?.let { Text("Import failed: ${it.message}", color = MaterialTheme.colorScheme.error) }
            }
            when (val u = ui) {
                is ImportViewModel.Ui.Copying -> ProgressBlock("Copying ${u.name}", u.done, u.total) { vm.cancel() }
                is ImportViewModel.Ui.Analyzing -> ProgressBlock(u.stage, u.done, u.total) { vm.cancel() }
                is ImportViewModel.Ui.Done -> {
                    OutlinedTextField(vm.vmName, { vm.vmName = it.take(64) }, label = { Text("VM name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    val r = u.report
                    if (r.boot.level == BootLevel.IMPOSSIBLE || r.hasBlockers)
                        Text("This firmware has problems that prevent booting (see below). You can still add it to inspect it later.", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Button(onClick = { scope.launch { vm.addToLibrary()?.let(onAdded) } }, modifier = Modifier.weight(1f), enabled = vm.vmName.isNotBlank()) { Text("Add to library") }
                        OutlinedButton(onClick = { vm.cancel() }) { Text("Discard") }
                    }
                    ReportView(r)
                }
                else -> {}
            }
            if (busy) Text("You can leave this screen; cancelling deletes the temporary copy.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ProgressBlock(label: String, done: Long, total: Long, onCancel: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(label, style = MaterialTheme.typography.titleSmall)
        if (total > 0 && done in 0..total) {
            LinearProgressIndicator(progress = { done.toFloat() / total }, modifier = Modifier.fillMaxWidth())
            Text("${humanSize(done)} of ${humanSize(total)}", style = MaterialTheme.typography.bodySmall)
        } else LinearProgressIndicator(Modifier.fillMaxWidth())
        OutlinedButton(onClick = onCancel) { Text("Cancel") }
    }
}

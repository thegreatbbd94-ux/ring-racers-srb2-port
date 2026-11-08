package dev.firmwarebooter.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.firmwarebooter.app.LibraryViewModel
import dev.firmwarebooter.app.VmSession
import dev.firmwarebooter.app.app
import dev.firmwarebooter.vmcore.VmEntry

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LibraryScreen(onImport: () -> Unit, onRun: (String) -> Unit, onSettings: (String) -> Unit, onReport: (String) -> Unit, onAbout: () -> Unit, vm: LibraryViewModel = viewModel()) {
    val ctx = LocalContext.current
    val entries by vm.entries.collectAsState()
    val loaded by vm.loaded.collectAsState()
    val errors by vm.loadErrors.collectAsState()
    val sessions by ctx.app.vms.active.collectAsState()
    var confirmDelete by remember { mutableStateOf<VmEntry?>(null) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { vm.refresh() }

    Scaffold(
        topBar = {
            TopAppBar(title = { Text("Firmware Booter") }, actions = {
                IconButton(onClick = onAbout) { Icon(Icons.Filled.Info, "About and limits") }
            })
        },
        floatingActionButton = { ExtendedFloatingActionButton(onClick = onImport, icon = { Icon(Icons.Filled.Add, null) }, text = { Text("Import firmware") }) },
    ) { pad ->
        LazyColumn(Modifier.fillMaxSize().padding(pad), contentPadding = PaddingValues(16.dp, 8.dp, 16.dp, 96.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (!ctx.app.engine.isInstalled) item {
                Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("QEMU engine not installed", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        Text("This build has no QEMU binaries for this device, so VMs can't boot yet. You can still import and analyse firmware. Run scripts/fetch_qemu_engine.py and rebuild (About & limits has the details).", style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            errors.forEach { e -> item { Text("Could not read VM: $e", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) } }
            if (loaded && entries.isEmpty()) item { EmptyState() }
            items(entries, key = { it.config.id }) { e ->
                VmCard(e, sessions[e.config.id], onRun = { onRun(e.config.id) }, onSettings = { onSettings(e.config.id) }, onReport = { onReport(e.config.id) }, onDelete = { confirmDelete = e })
            }
        }
    }
    confirmDelete?.let { e ->
        AlertDialog(
            onDismissRequest = { confirmDelete = null }, title = { Text("Delete \"${e.config.name}\"?") },
            text = { Text("This removes the VM, its imported firmware copy and its storage disk. This can't be undone.") },
            confirmButton = { TextButton(onClick = { vm.delete(e.config.id); confirmDelete = null }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { confirmDelete = null }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun EmptyState() {
    Column(Modifier.fillMaxWidth().padding(vertical = 48.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("No virtual machines yet", style = MaterialTheme.typography.titleMedium)
        Text("Import a custom ROM or firmware (zip, tar, tar.md5, tar.gz, OTA, fastboot zip, Samsung AP, ISO). Each import is analysed and added as a VM.",
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun VmCard(e: VmEntry, session: VmSession?, onRun: () -> Unit, onSettings: () -> Unit, onReport: () -> Unit, onDelete: () -> Unit) {
    val c = e.config
    val state = session?.state?.collectAsState()?.value
    val running = session != null && !session.isFinished
    Card(Modifier.fillMaxWidth().clickable(onClick = onRun), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(c.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                if (running) Text(statusText(state), color = GoodColor, style = MaterialTheme.typography.labelMedium)
                else c.firmware.bootLevel?.let { LevelBadge(it) }
            }
            Text(c.firmware.androidName ?: "Unknown Android version", style = MaterialTheme.typography.bodyMedium)
            Text("${c.arch.displayName} · ${c.cpuCores} cores · ${c.ramMb} MB RAM · ${c.storageGb} GB · ${c.resolution.width}×${c.resolution.height}",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            c.firmware.kindLabel?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                IconButton(onClick = onReport) { Icon(Icons.Filled.Description, "Analysis report") }
                IconButton(onClick = onSettings) { Icon(Icons.Filled.Settings, "Settings") }
                IconButton(onClick = onDelete) { Icon(Icons.Filled.Delete, "Delete") }
                IconButton(onClick = onRun) { Icon(if (running) Icons.Filled.Visibility else Icons.Filled.PlayArrow, if (running) "Show screen" else "Boot") }
            }
        }
    }
}

private fun statusText(s: VmSession.State?): String = when (s) {
    is VmSession.State.Preparing -> "Preparing…"
    VmSession.State.Starting -> "Starting…"
    is VmSession.State.Running -> "Running"
    VmSession.State.Stopping -> "Stopping…"
    else -> "Running"
}

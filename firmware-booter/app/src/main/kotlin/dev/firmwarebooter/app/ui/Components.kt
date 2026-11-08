package dev.firmwarebooter.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.firmwarebooter.analyzer.BootLevel
import dev.firmwarebooter.analyzer.CheckStatus
import dev.firmwarebooter.analyzer.Finding
import dev.firmwarebooter.analyzer.FirmwareReport
import dev.firmwarebooter.analyzer.Severity
import dev.firmwarebooter.analyzer.humanSize

val GoodColor = Color(0xFF2E7D32)
val WarnColor = Color(0xFFB26A00)
val BadColor = Color(0xFFB3261E)

fun levelColor(l: BootLevel): Color = when (l) {
    BootLevel.LIKELY -> GoodColor
    BootLevel.POSSIBLE -> Color(0xFF8A7A00)
    BootLevel.UNLIKELY -> WarnColor
    BootLevel.IMPOSSIBLE -> BadColor
}

@Composable
fun LevelBadge(level: BootLevel, modifier: Modifier = Modifier) {
    val c = levelColor(level)
    Surface(color = c.copy(alpha = 0.14f), shape = MaterialTheme.shapes.small, modifier = modifier) {
        Text(level.label, color = c, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp))
    }
}

@Composable
fun SectionCard(title: String, modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            content()
        }
    }
}

@Composable
fun KeyValue(key: String, value: String?, mono: Boolean = false) {
    if (value.isNullOrBlank()) return
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
        Text(key, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.width(118.dp))
        SelectionContainer(Modifier.weight(1f)) {
            Text(value, style = MaterialTheme.typography.bodyMedium, fontFamily = if (mono) FontFamily.Monospace else null, fontSize = if (mono) 12.sp else 14.sp)
        }
    }
}

@Composable
fun FindingRow(f: Finding) {
    val (icon, tint) = severityIcon(f.severity)
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Top) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(20.dp).padding(top = 2.dp))
        Column {
            Text(f.message, style = MaterialTheme.typography.bodyMedium, fontWeight = if (f.severity == Severity.BLOCKER) FontWeight.SemiBold else FontWeight.Normal)
            f.detail?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
    }
}

fun severityIcon(s: Severity): Pair<ImageVector, Color> = when (s) {
    Severity.BLOCKER -> Icons.Filled.Error to BadColor
    Severity.WARNING -> Icons.Filled.Warning to WarnColor
    Severity.INFO -> Icons.Filled.Info to Color(0xFF3B6470)
}

@Composable
fun Collapsible(title: String, startOpen: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    var open by rememberSaveable(title) { mutableStateOf(startOpen) }
    SectionCard(title) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(if (open) "Hide" else "Show", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary, modifier = Modifier.weight(1f))
            IconButton(onClick = { open = !open }) { Icon(if (open) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, null) }
        }
        if (open) content()
    }
}

/** Everything the analyzer found, laid out for a human. */
@Composable
fun ReportView(r: FirmwareReport, modifier: Modifier = Modifier) {
    Column(modifier, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        val b = r.boot
        Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = levelColor(b.level).copy(alpha = 0.12f))) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    LevelBadge(b.level); Spacer(Modifier.width(10.dp))
                    Text(b.strategy.label, style = MaterialTheme.typography.labelLarge)
                }
                Text(b.summary, style = MaterialTheme.typography.titleSmall)
                b.reasons.forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
            }
        }

        val problems = r.findings.filter { it.severity != Severity.INFO }
        if (problems.isNotEmpty()) SectionCard("Warnings (${problems.size})") { problems.forEach { FindingRow(it) } }

        SectionCard("What this is") {
            KeyValue("File", r.fileName); KeyValue("Size", humanSize(r.fileSize)); KeyValue("Container", r.container.label); KeyValue("Package type", r.kind.label)
            KeyValue("Files inside", r.entryCount.toString())
            val a = r.android
            KeyValue("Android", a?.displayName ?: "Unknown")
            if (a != null) KeyValue("Confidence", "${a.confidence.name.lowercase()} (from ${a.basedOn})")
            KeyValue("ROM", r.device.romHint); KeyValue("Brand", r.device.brand ?: r.device.manufacturer); KeyValue("Model", r.device.model); KeyValue("Device", r.device.device)
            KeyValue("Platform", listOfNotNull(r.device.platform, r.device.hardware).distinct().joinToString(" / ")); KeyValue("SoC family", r.device.socFamily?.label)
            KeyValue("Security patch", r.device.securityPatch); KeyValue("Build", r.device.displayId ?: r.device.buildId); KeyValue("Fingerprint", r.device.fingerprint, mono = true)
        }

        SectionCard("Architecture") {
            KeyValue("ABIs", r.abi.abis.joinToString { it.id }.ifEmpty { "unknown" })
            KeyValue("Userspace", r.abi.userspaceBits?.let { "$it-bit" } ?: "unknown")
            KeyValue("Kernel", r.abi.kernelArch?.name ?: "not found")
            KeyValue("Emulate as", b.guestArch?.displayName ?: "undetermined")
            KeyValue("Libraries", listOfNotNull(r.abi.has32BitLibs?.let { "32-bit: ${if (it) "yes" else "no"}" }, r.abi.has64BitLibs?.let { "64-bit: ${if (it) "yes" else "no"}" }).joinToString("   "))
        }

        SectionCard("Partitions (${r.partitions.size})") {
            if (r.partitions.isEmpty()) Text("None found.", style = MaterialTheme.typography.bodyMedium)
            r.partitions.forEach { p ->
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
                    Text(p.name, fontWeight = FontWeight.Medium, modifier = Modifier.width(110.dp), style = MaterialTheme.typography.bodyMedium)
                    Column(Modifier.weight(1f)) {
                        Text(listOfNotNull(p.role.name.lowercase().replace('_', ' '), p.format, p.sizeBytes?.let { humanSize(it) }).joinToString(" · "), style = MaterialTheme.typography.bodyMedium)
                        Text(p.source, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            r.payload?.let { p ->
                KeyValue("payload.bin", buildString { append(if (p.isIncremental) "incremental" else "full"); if (p.isPartial) append(", partial"); if (p.vabc) append(", virtual A/B"); append(", ${p.partitions.size} partitions") })
            }
            r.updaterScript?.let { KeyValue("updater-script", "${it.lineCount} lines" + if (it.usesBlockImageUpdate) ", block-based" else "") }
        }

        SectionCard("Integrity") {
            r.checks.forEach { c ->
                val (icon, tint) = when (c.status) {
                    CheckStatus.OK -> Icons.Filled.CheckCircle to GoodColor
                    CheckStatus.MISMATCH -> Icons.Filled.Error to BadColor
                    else -> Icons.Filled.Info to MaterialTheme.colorScheme.onSurfaceVariant
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.Top) {
                    Icon(icon, null, tint = tint, modifier = Modifier.size(20.dp))
                    Column { Text("${c.name} (${c.algorithm}) — ${c.status.name.lowercase().replace('_', ' ')}", style = MaterialTheme.typography.bodyMedium); c.detail?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) } }
                }
            }
            r.digests?.let { d -> KeyValue("SHA-256", d.sha256, mono = true); KeyValue("SHA-1", d.sha1, mono = true); KeyValue("MD5", d.md5, mono = true) }
        }

        val info = r.findings.filter { it.severity == Severity.INFO }
        if (info.isNotEmpty()) SectionCard("Notes") { info.forEach { FindingRow(it) } }

        r.android?.let { a ->
            Collapsible("How the version was determined") { a.evidence.forEach { e -> Text("• ${e.source}: ${listOfNotNull(e.apiLevel?.let { "API $it" }, e.release).joinToString(", ")} [${e.confidence.name.lowercase()}]", style = MaterialTheme.typography.bodySmall) } }
        }
        if (r.abi.evidence.isNotEmpty()) Collapsible("How the architecture was determined") { r.abi.evidence.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) } }
        if (r.bootImages.isNotEmpty()) Collapsible("Boot images") {
            r.bootImages.forEach { bi ->
                KeyValue("Image", bi.source); KeyValue("Header", "v${bi.headerVersion}, page ${bi.pageSize}"); KeyValue("OS version", listOfNotNull(bi.osVersion, bi.patchLevel).joinToString(" patch "))
                KeyValue("Kernel", "${humanSize(bi.kernelSize)} ${bi.kernelArch ?: ""} ${bi.kernelCompression ?: ""}".trim()); KeyValue("Ramdisk", "${humanSize(bi.ramdiskSize)} ${bi.ramdiskCompression ?: ""}".trim())
                KeyValue("Cmdline", bi.cmdline, mono = true)
            }
        }
        if (r.notableFiles.isNotEmpty()) Collapsible("Largest files") { r.notableFiles.forEach { Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) } }
        if (r.buildProps.isNotEmpty()) Collapsible("build.prop (selected)") { r.buildProps.forEach { (k, v) -> Text("$k=$v", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace) } }
    }
}

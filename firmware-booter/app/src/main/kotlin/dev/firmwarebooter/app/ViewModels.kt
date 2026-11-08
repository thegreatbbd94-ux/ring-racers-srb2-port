package dev.firmwarebooter.app

import android.app.Application
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.firmwarebooter.analyzer.AnalysisCancelled
import dev.firmwarebooter.analyzer.FirmwareReport
import dev.firmwarebooter.vmcore.VmEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.CancellationException

class LibraryViewModel(app: Application) : AndroidViewModel(app) {
    private val library get() = getApplication<FirmwareBooterApp>().library
    private val _entries = MutableStateFlow<List<VmEntry>>(emptyList())
    val entries: StateFlow<List<VmEntry>> = _entries
    val loadErrors = MutableStateFlow<List<String>>(emptyList())
    val loaded = MutableStateFlow(false)

    fun refresh() {
        viewModelScope.launch(Dispatchers.IO) {
            val list = library.list()
            _entries.value = list; loadErrors.value = library.loadErrors.toList(); loaded.value = true
        }
    }

    fun delete(id: String) {
        val app = getApplication<FirmwareBooterApp>()
        viewModelScope.launch(Dispatchers.IO) {
            app.vms.sessionFor(id)?.forceStop()
            app.vms.forget(id)
            library.delete(id)
            refresh()
        }
    }
}

class ImportViewModel(app: Application) : AndroidViewModel(app) {
    sealed interface Ui {
        data object Idle : Ui
        data class Copying(val name: String, val done: Long, val total: Long) : Ui
        data class Analyzing(val stage: String, val done: Long, val total: Long) : Ui
        data class Done(val report: FirmwareReport) : Ui
        data class Error(val message: String) : Ui
    }

    private val importer = Importer(app)
    private val _ui = MutableStateFlow<Ui>(Ui.Idle)
    val ui: StateFlow<Ui> = _ui
    var expectedChecksum by mutableStateOf("")
    var deepVerify by mutableStateOf(true)
    var vmName by mutableStateOf("")
    private var staged: Importer.Staged? = null
    private var job: Job? = null

    fun pick(uri: Uri) {
        discardStaged()
        job = viewModelScope.launch(Dispatchers.IO) {
            val picked = importer.describe(uri)
            try {
                _ui.value = Ui.Copying(picked.name, 0, picked.size)
                var last = 0L
                val st = importer.stage(uri, picked, { !isActive }) { d, t -> val now = System.nanoTime(); if (now - last > 100_000_000) { last = now; _ui.value = Ui.Copying(picked.name, d, t) } }
                staged = st
                _ui.value = Ui.Analyzing("Starting", 0, 0)
                var last2 = 0L
                val report = importer.analyze(st, expectedChecksum.takeIf { it.isNotBlank() }, deepVerify, getApplication<FirmwareBooterApp>().engine, { !isActive }) { s, d, t ->
                    val now = System.nanoTime(); if (now - last2 > 100_000_000 || d == 0L) { last2 = now; _ui.value = Ui.Analyzing(s, d, t) }
                }
                vmName = picked.name.substringBeforeLast('.').removeSuffix(".tar")
                _ui.value = Ui.Done(report)
            } catch (e: CancellationException) { discardStaged(); _ui.value = Ui.Idle
            } catch (e: AnalysisCancelled) { discardStaged(); _ui.value = Ui.Idle
            } catch (e: Throwable) { discardStaged(); _ui.value = Ui.Error(e.message ?: e.javaClass.simpleName) }
        }
    }

    fun cancel() { job?.cancel(); discardStaged(); _ui.value = Ui.Idle }

    /** Creates the VM from the analysed firmware; returns its id. */
    suspend fun addToLibrary(): String? = withContext(Dispatchers.IO) {
        val st = staged ?: return@withContext null
        val rep = (ui.value as? Ui.Done)?.report ?: return@withContext null
        val cfg = importer.createVm(st, rep, vmName)
        staged = null
        _ui.value = Ui.Idle
        cfg.id
    }

    private fun discardStaged() { staged?.let { importer.discard(it) }; staged = null }

    override fun onCleared() { job?.cancel(); discardStaged() }
}

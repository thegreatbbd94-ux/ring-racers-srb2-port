package dev.firmwarebooter.app

import android.app.Application
import dev.firmwarebooter.vmcore.VmLibrary
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

class FirmwareBooterApp : Application() {
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    lateinit var library: VmLibrary; private set
    lateinit var engine: QemuEngine; private set
    lateinit var vms: VmManager; private set

    override fun onCreate() {
        super.onCreate()
        library = VmLibrary(filesDir)
        engine = QemuEngine(this)
        vms = VmManager(this, appScope)
    }
}

val android.content.Context.app: FirmwareBooterApp get() = applicationContext as FirmwareBooterApp

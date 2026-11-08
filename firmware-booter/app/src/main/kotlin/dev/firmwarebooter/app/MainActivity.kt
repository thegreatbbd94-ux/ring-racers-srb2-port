package dev.firmwarebooter.app

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.core.content.ContextCompat
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import dev.firmwarebooter.app.ui.AboutScreen
import dev.firmwarebooter.app.ui.FirmwareBooterTheme
import dev.firmwarebooter.app.ui.ImportScreen
import dev.firmwarebooter.app.ui.LibraryScreen
import dev.firmwarebooter.app.ui.ReportScreen
import dev.firmwarebooter.app.ui.RunScreen
import dev.firmwarebooter.app.ui.SettingsScreen

class MainActivity : ComponentActivity() {
    private val askNotifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        setContent { FirmwareBooterTheme { AppNav() } }
    }
}

@Composable
private fun AppNav() {
    val nav = rememberNavController()
    NavHost(nav, startDestination = "library") {
        composable("library") {
            LibraryScreen(
                onImport = { nav.navigate("import") }, onRun = { nav.navigate("run/$it") }, onSettings = { nav.navigate("settings/$it") },
                onReport = { nav.navigate("report/$it") }, onAbout = { nav.navigate("about") },
            )
        }
        composable("import") { ImportScreen(onBack = { nav.popBackStack() }, onAdded = { id -> nav.popBackStack(); nav.navigate("settings/$id") }) }
        composable("settings/{id}", listOf(navArgument("id") { type = NavType.StringType })) { e ->
            SettingsScreen(e.arguments!!.getString("id")!!, onBack = { nav.popBackStack() }, onRun = { id -> nav.popBackStack(); nav.navigate("run/$id") })
        }
        composable("report/{id}", listOf(navArgument("id") { type = NavType.StringType })) { e -> ReportScreen(e.arguments!!.getString("id")!!, onBack = { nav.popBackStack() }) }
        composable("run/{id}", listOf(navArgument("id") { type = NavType.StringType })) { e -> RunScreen(e.arguments!!.getString("id")!!, onBack = { nav.popBackStack() }) }
        composable("about") { AboutScreen(onBack = { nav.popBackStack() }) }
    }
}

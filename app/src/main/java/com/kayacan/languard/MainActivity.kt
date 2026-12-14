package com.kayacan.languard

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.kayacan.languard.ui.DeviceDetailScreen
import com.kayacan.languard.ui.NetworkRadarScreen
import com.kayacan.languard.ui.NetworkToolsScreen
import com.kayacan.languard.ui.SecurityAuditScreen
import com.kayacan.languard.ui.theme.LanGuardTheme
import com.kayacan.languard.viewmodel.NetworkViewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        createNotificationChannel()

        val permissions = mutableListOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            permissions.add(Manifest.permission.NEARBY_WIFI_DEVICES)
            permissions.add(Manifest.permission.POST_NOTIFICATIONS)
        }

        val permissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestMultiplePermissions()
        ) {}
        permissionLauncher.launch(permissions.toTypedArray())

        setContent {
            LanGuardTheme {
                val navController = rememberNavController()
                val viewModel: NetworkViewModel = viewModel()
                val alerts by viewModel.alerts.collectAsState()
                val activeAlertCount = alerts.count { !it.isResolved }

                val navBackStackEntry by navController.currentBackStackEntryAsState()
                val currentRoute = navBackStackEntry?.destination?.route

                Scaffold(
                    bottomBar = {
                        if (currentRoute in listOf("radar", "security", "tools")) {
                            NavigationBar {
                                NavigationBarItem(
                                    selected = currentRoute == "radar",
                                    onClick = {
                                        navController.navigate("radar") {
                                            popUpTo("radar") { inclusive = true }
                                        }
                                    },
                                    icon = { Icon(Icons.Default.NetworkCheck, contentDescription = null) },
                                    label = { Text("Ağ Radarı") }
                                )
                                NavigationBarItem(
                                    selected = currentRoute == "security",
                                    onClick = {
                                        navController.navigate("security") {
                                            popUpTo("radar")
                                        }
                                    },
                                    icon = {
                                        BadgedBox(
                                            badge = {
                                                if (activeAlertCount > 0) {
                                                    Badge { Text("$activeAlertCount") }
                                                }
                                            }
                                        ) {
                                            Icon(Icons.Default.Security, contentDescription = null)
                                        }
                                    },
                                    label = { Text("Güvenlik") }
                                )
                                NavigationBarItem(
                                    selected = currentRoute == "tools",
                                    onClick = {
                                        navController.navigate("tools") {
                                            popUpTo("radar")
                                        }
                                    },
                                    icon = { Icon(Icons.Default.Terminal, contentDescription = null) },
                                    label = { Text("IT Araçları") }
                                )
                            }
                        }
                    }
                ) { innerPadding ->
                    NavHost(
                        navController = navController,
                        startDestination = "radar",
                        modifier = Modifier.padding(innerPadding)
                    ) {
                        composable("radar") {
                            NetworkRadarScreen(
                                viewModel = viewModel,
                                onSelectDevice = { deviceId ->
                                    navController.navigate("detail/$deviceId")
                                }
                            )
                        }
                        composable("security") {
                            SecurityAuditScreen(viewModel = viewModel)
                        }
                        composable("tools") {
                            NetworkToolsScreen(viewModel = viewModel)
                        }
                        composable(
                            route = "detail/{deviceId}",
                            arguments = listOf(navArgument("deviceId") { type = NavType.IntType })
                        ) { backStackEntry ->
                            val deviceId = backStackEntry.arguments?.getInt("deviceId") ?: 0
                            DeviceDetailScreen(
                                deviceId = deviceId,
                                viewModel = viewModel,
                                onBack = { navController.popBackStack() }
                            )
                        }
                    }
                }
            }
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                "languard_ids_alerts",
                "LanGuard IDS Güvenlik Uyarıları",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Ağa katılan yabancı cihazlar, port sapmaları ve Evil Twin tespit bildirimleri"
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }
}
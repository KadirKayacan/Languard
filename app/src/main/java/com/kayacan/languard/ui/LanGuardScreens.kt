package com.kayacan.languard.ui

import android.content.Intent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import com.kayacan.languard.model.NetworkDevice
import com.kayacan.languard.model.PingResult
import com.kayacan.languard.model.TrustStatus
import com.kayacan.languard.viewmodel.NetworkViewModel
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin

// ==========================================
// 1. EKRAN: AĞ RADARI, WATCHDOG, BASELINE & TOPOLOJİ
// ==========================================
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetworkRadarScreen(
    viewModel: NetworkViewModel,
    onSelectDevice: (Int) -> Unit
) {
    val netInfo by viewModel.networkInfo.collectAsState()
    val devices by viewModel.devices.collectAsState()
    val isScanning by viewModel.isScanning.collectAsState()
    val isWatchdogActive by viewModel.isWatchdogActive.collectAsState()
    val progress by viewModel.scanProgress.collectAsState()
    val statusText by viewModel.scanStatusText.collectAsState()

    var filterMode by remember { mutableStateOf("ALL") }
    var showTopologyMap by remember { mutableStateOf(false) }

    val filteredDevices = remember(devices, filterMode) {
        when (filterMode) {
            "ONLINE" -> devices.filter { it.isOnline }
            "UNKNOWN" -> devices.filter { it.trustStatus != TrustStatus.TRUSTED }
            "RISKY" -> devices.filter { it.riskScore >= 25 }
            else -> devices
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Languard", fontWeight = FontWeight.Bold)
                        Text(
                            "${netInfo.ssid} • ${netInfo.subnetPrefix}.0/${netInfo.cidrPrefix} (${netInfo.bandLabel})",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { showTopologyMap = !showTopologyMap }) {
                        Icon(
                            imageVector = if (showTopologyMap) Icons.Default.ViewList else Icons.Default.Hub,
                            contentDescription = "Görünüm Değiştir"
                        )
                    }
                    IconButton(onClick = { viewModel.refreshNetworkInfo() }) {
                        Icon(Icons.Default.Refresh, contentDescription = "Yenile")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp)
        ) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        TechMetricItem("Yerel IP", netInfo.localIp)
                        TechMetricItem("Gateway", netInfo.gatewayIp)
                        TechMetricItem("Netmask", netInfo.netmask)
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        TechMetricItem("Kanal / Hız", "CH ${netInfo.channel} (${netInfo.linkSpeedMbps} Mbps)")
                        TechMetricItem("Sinyal", "${netInfo.rssiDbm} dBm")
                        TechMetricItem("DNS", netInfo.dnsServers.firstOrNull() ?: "Otomatik")
                    }
                }
            }

            Spacer(Modifier.height(10.dp))

            Button(
                onClick = {
                    if (isScanning) viewModel.stopNetworkScan() else viewModel.startNetworkScan()
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isScanning) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(if (isScanning) Icons.Default.Stop else Icons.Default.NetworkCheck, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (isScanning) "Taramayı Durdur" else "Ağı Tara (ICMP TTL + TCP + mDNS + Parmak İzi)")
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = isWatchdogActive,
                    onClick = { viewModel.toggleWatchdogMode() },
                    leadingIcon = {
                        Icon(
                            Icons.Default.Notifications,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                    },
                    label = {
                        Text(
                            if (isWatchdogActive) "IDS Nöbetçi: AKTİF" else "IDS Nöbetçi Başlat",
                            style = MaterialTheme.typography.labelSmall
                        )
                    },
                    modifier = Modifier.weight(1f)
                )
                AssistChip(
                    onClick = { viewModel.captureBaselineSnapshot() },
                    enabled = devices.isNotEmpty(),
                    leadingIcon = {
                        Icon(Icons.Default.Verified, contentDescription = null, modifier = Modifier.size(16.dp))
                    },
                    label = {
                        Text("Baseline Mühürle", style = MaterialTheme.typography.labelSmall)
                    }
                )
            }

            if (isScanning || progress > 0f) {
                Spacer(Modifier.height(4.dp))
                LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
                Text(
                    statusText,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.padding(top = 2.dp)
                )
            }

            Spacer(Modifier.height(6.dp))

            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                item {
                    FilterChip(
                        selected = filterMode == "ALL",
                        onClick = { filterMode = "ALL" },
                        label = { Text("Tümü (${devices.size})") }
                    )
                }
                item {
                    FilterChip(
                        selected = filterMode == "ONLINE",
                        onClick = { filterMode = "ONLINE" },
                        label = { Text("Aktif (${devices.count { it.isOnline }})") }
                    )
                }
                item {
                    FilterChip(
                        selected = filterMode == "UNKNOWN",
                        onClick = { filterMode = "UNKNOWN" },
                        label = { Text("Tanımsız (${devices.count { it.trustStatus != TrustStatus.TRUSTED }})") }
                    )
                }
                item {
                    FilterChip(
                        selected = filterMode == "RISKY",
                        onClick = { filterMode = "RISKY" },
                        label = { Text("Riskli (${devices.count { it.riskScore >= 25 }})") }
                    )
                }
            }

            Spacer(Modifier.height(8.dp))

            if (filteredDevices.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        "Listelenecek cihaz yok.\n'Ağı Tara' butonuna basarak ağdaki cihazları keşfedin.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                }
            } else if (showTopologyMap) {
                NetworkTopologyGraph(
                    gatewayIp = netInfo.gatewayIp,
                    devices = filteredDevices,
                    onSelectDevice = onSelectDevice
                )
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(bottom = 16.dp)
                ) {
                    items(filteredDevices, key = { it.id }) { device ->
                        DeviceItemCard(device = device, onClick = { onSelectDevice(device.id) })
                    }
                }
            }
        }
    }
}

@Composable
private fun NetworkTopologyGraph(
    gatewayIp: String,
    devices: List<NetworkDevice>,
    onSelectDevice: (Int) -> Unit
) {
    val leafDevices = remember(devices, gatewayIp) {
        devices.filter { it.ipAddress != gatewayIp }.take(12)
    }
    val gatewayDevice = remember(devices, gatewayIp) {
        devices.find { it.ipAddress == gatewayIp }
    }
    val primaryColor = MaterialTheme.colorScheme.primary
    val outlineColor = MaterialTheme.colorScheme.outlineVariant

    Card(
        modifier = Modifier
            .fillMaxSize()
            .padding(bottom = 12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f))
    ) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val density = LocalDensity.current
            val widthPx = with(density) { maxWidth.toPx() }
            val heightPx = with(density) { maxHeight.toPx() }
            val gwHalfW = with(density) { 48.dp.toPx() }
            val gwHalfH = with(density) { 20.dp.toPx() }
            val nodeHalfW = with(density) { 42.dp.toPx() }
            val nodeHalfH = with(density) { 18.dp.toPx() }

            val centerX = widthPx / 2f
            val centerY = heightPx / 2f
            val orbitRadius = (minOf(widthPx, heightPx) * 0.34f).coerceAtLeast(180f)

            Canvas(modifier = Modifier.fillMaxSize()) {
                drawCircle(
                    color = outlineColor,
                    radius = orbitRadius,
                    center = Offset(centerX, centerY),
                    style = Stroke(
                        width = 2f,
                        pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 12f))
                    )
                )

                leafDevices.forEachIndexed { index, dev ->
                    val angle = (2.0 * PI * index / leafDevices.size) - (PI / 2.0)
                    val nodeX = centerX + (orbitRadius * cos(angle)).toFloat()
                    val nodeY = centerY + (orbitRadius * sin(angle)).toFloat()
                    val lineColor = when {
                        dev.riskScore >= 35 -> Color(0xFFD32F2F)
                        dev.isOnline -> primaryColor
                        else -> Color.Gray
                    }
                    drawLine(
                        color = lineColor.copy(alpha = 0.65f),
                        start = Offset(centerX, centerY),
                        end = Offset(nodeX, nodeY),
                        strokeWidth = 3f
                    )
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier
                    .width(96.dp)
                    .offset { IntOffset((centerX - gwHalfW).roundToInt(), (centerY - gwHalfH).roundToInt()) }
                    .clickable(enabled = gatewayDevice != null) {
                        gatewayDevice?.let { onSelectDevice(it.id) }
                    }
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 5.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text("GATEWAY", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onPrimary)
                    Text(
                        gatewayIp,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onPrimary,
                        maxLines = 1
                    )
                }
            }

            leafDevices.forEachIndexed { index, dev ->
                val angle = (2.0 * PI * index / leafDevices.size) - (PI / 2.0)
                val nodeX = centerX + (orbitRadius * cos(angle)).toFloat()
                val nodeY = centerY + (orbitRadius * sin(angle)).toFloat()
                val badgeBg = when {
                    dev.riskScore >= 35 -> MaterialTheme.colorScheme.errorContainer
                    dev.trustStatus == TrustStatus.TRUSTED -> MaterialTheme.colorScheme.secondaryContainer
                    else -> MaterialTheme.colorScheme.tertiaryContainer
                }

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = badgeBg,
                    shadowElevation = 3.dp,
                    modifier = Modifier
                        .width(84.dp)
                        .offset { IntOffset((nodeX - nodeHalfW).roundToInt(), (nodeY - nodeHalfH).roundToInt()) }
                        .clickable { onSelectDevice(dev.id) }
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 4.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text(
                            text = ".${dev.ipAddress.substringAfterLast(".")}",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.labelMedium
                        )
                        Text(
                            text = dev.customAlias.ifBlank { dev.deviceType }.take(11),
                            style = MaterialTheme.typography.labelSmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TechMetricItem(label: String, value: String) {
    Column {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun DeviceItemCard(device: NetworkDevice, onClick: () -> Unit) {
    val displayTitle = device.customAlias.ifBlank {
        device.hostname.ifBlank { device.deviceType }
    }
    val statusColor = when {
        device.riskScore >= 35 -> MaterialTheme.colorScheme.error
        device.trustStatus == TrustStatus.TRUSTED -> Color(0xFF10B981)
        else -> Color(0xFFF59E0B)
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onClick() },
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(if (device.isOnline) Color(0xFF10B981) else Color.Gray)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = device.ipAddress,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (device.latencyMs > 0) "${device.latencyMs}ms" else "",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.secondary
                )
                Spacer(Modifier.weight(1f))
                Surface(
                    color = statusColor.copy(alpha = 0.16f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = if (device.riskScore >= 35) "Risk: ${device.riskScore}" else device.trustStatus.label,
                        color = statusColor,
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                    )
                }
            }

            Spacer(Modifier.height(4.dp))
            Text(displayTitle, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "${device.osGuess} (%${device.confidencePercent}) • ${device.vendor}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            if (device.openPorts.isNotBlank()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    "Doğrulanan Portlar: ${device.openPorts}",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

// ==========================================
// 2. EKRAN: CİHAZ DERİN DENETİM, CWE REMEDİATİON & KANIT
// ==========================================
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceDetailScreen(
    deviceId: Int,
    viewModel: NetworkViewModel,
    onBack: () -> Unit
) {
    val devices by viewModel.devices.collectAsState()
    val device = devices.find { it.id == deviceId }
    val deepPorts by viewModel.deepScanPorts.collectAsState()
    val isDeepScanning by viewModel.isDeepScanning.collectAsState()
    val portVerificationLog by viewModel.portVerificationLog.collectAsState()

    DisposableEffect(deviceId) {
        onDispose { viewModel.clearDeviceDetailState() }
    }

    if (device == null) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { Text("Cihaz bulunamadı") }
        return
    }

    var alias by remember(device.id) { mutableStateOf(device.customAlias) }
    var notes by remember(device.id) { mutableStateOf(device.notes) }
    var trust by remember(device.id) { mutableStateOf(device.trustStatus) }
    var savedBanner by remember { mutableStateOf(false) }

    val knownOpenPortNumbers = remember(device.openPorts, deepPorts) {
        val fromDb = device.openPorts.split(",")
            .mapNotNull { it.substringBefore(":").trim().toIntOrNull() }
        val fromDeep = deepPorts.map { it.port }
        (fromDb + fromDeep).distinct().sorted()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Denetim: ${device.ipAddress}", fontFamily = FontFamily.Monospace) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Geri")
                    }
                },
                actions = {
                    IconButton(onClick = {
                        viewModel.deleteDevice(device.id)
                        onBack()
                    }) {
                        Icon(Icons.Default.Delete, contentDescription = "Sil", tint = MaterialTheme.colorScheme.error)
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("TEKNİK PARMAK İZİ VE TELEMETRİ", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    InfoRow("IP Adresi", device.ipAddress)
                    InfoRow("MAC Adresi", device.macAddress)
                    InfoRow("Donanım Üreticisi", device.vendor)
                    InfoRow("Hostname", device.hostname.ifBlank { "Çözümlenemedi" })
                    InfoRow("Cihaz Sınıfı", device.deviceType)
                    InfoRow("OS Tahmini", "${device.osGuess} (%${device.confidencePercent} Güven)")
                    if (device.ttlValue > 0) {
                        InfoRow("ICMP IPv4 TTL", "${device.ttlValue} hop")
                    }
                    if (device.baselinePorts.isNotBlank()) {
                        InfoRow("Baseline Port Profili", device.baselinePorts)
                    }
                    InfoRow("Güvenlik Risk Skoru", "${device.riskScore} / 100")
                    if (device.bannerSummary.isNotBlank()) {
                        HorizontalDivider(Modifier.padding(vertical = 4.dp))
                        Text("Servis Bannerları / SSL / mDNS:", style = MaterialTheme.typography.labelSmall)
                        Text(device.bannerSummary, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                    }
                }
            }

            if (device.verificationProof.isNotBlank()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.65f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Verified, contentDescription = null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(
                                "DOĞRULAMA KANIT ZİNCİRİ (RAW PROOF)",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.secondary
                            )
                        }
                        Text(
                            text = device.verificationProof,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }

            if (knownOpenPortNumbers.isNotEmpty()) {
                Text("Tekil Port Canlı Doğrulama & CWE Analizi:", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(knownOpenPortNumbers) { portNum ->
                        AssistChip(
                            onClick = { viewModel.verifySinglePortLive(device.ipAddress, portNum) },
                            leadingIcon = { Icon(Icons.Default.CheckCircle, contentDescription = null, modifier = Modifier.size(16.dp)) },
                            label = { Text("Port $portNum Doğrula", fontFamily = FontFamily.Monospace) }
                        )
                    }
                }
            }

            portVerificationLog?.let { log ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = log,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            Button(
                onClick = { viewModel.runDeepPortScan(device) },
                enabled = !isDeepScanning,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.Search, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (isDeepScanning) "22 Kritik Port + CWE + SSL Doğrulanıyor..." else "Tam Port, Banner & CWE Sıkılaştırma Taraması")
            }

            if (isDeepScanning) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            if (deepPorts.isNotEmpty()) {
                Text("Doğrulanan Servisler & İyileştirme Reçetesi (${deepPorts.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                deepPorts.forEach { p ->
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = if (p.isHighRisk) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surfaceVariant
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                "PORT ${p.port}/TCP — ${p.serviceName} [${p.cweId}] (${p.latencyMs} ms)",
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(p.riskNote, style = MaterialTheme.typography.bodySmall)
                            Text(
                                "Çözüm / Hardening: ${p.remediation}",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.primary
                            )
                            if (p.banner.isNotBlank()) {
                                Text("Kanıt: ${p.banner}", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }
            }

            HorizontalDivider()

            Text("Cihaz Kontrolü ve Envanter Kaydı (CRUD)", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)

            OutlinedTextField(
                value = alias,
                onValueChange = { alias = it; savedBanner = false },
                label = { Text("Özel Takma Ad (Örn: Kadir Laptop, Salon TV)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TrustStatus.entries.forEach { status ->
                    FilterChip(
                        selected = trust == status,
                        onClick = { trust = status; savedBanner = false },
                        label = { Text(status.label, style = MaterialTheme.typography.labelSmall) }
                    )
                }
            }

            OutlinedTextField(
                value = notes,
                onValueChange = { notes = it; savedBanner = false },
                label = { Text("IT / Güvenlik Notları") },
                modifier = Modifier.fillMaxWidth().height(95.dp)
            )

            Button(
                onClick = {
                    viewModel.updateDeviceInfo(device.id, alias, trust, notes)
                    savedBanner = true
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.Save, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Değişiklikleri Veritabanına Kaydet")
            }

            if (savedBanner) {
                Text("Cihaz kaydı güncellendi ve güvenlik durumu senkronize edildi!", color = MaterialTheme.colorScheme.secondary, style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
    }
}

// ==========================================
// 3. EKRAN: GÜVENLİK DENETİMİ, ROUTER DENETÇİ & ÇOKLU RAPOR
// ==========================================
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecurityAuditScreen(viewModel: NetworkViewModel) {
    val devices by viewModel.devices.collectAsState()
    val alerts by viewModel.alerts.collectAsState()
    val dnsHijackReport by viewModel.dnsHijackReport.collectAsState()
    val routerAuditReport by viewModel.routerAuditReport.collectAsState()
    val context = LocalContext.current

    val activeAlerts = alerts.filter { !it.isResolved }
    val unknownCount = devices.count { it.trustStatus != TrustStatus.TRUSTED }
    val highRiskDevices = devices.filter { it.riskScore >= 35 }
    val overallSecurityScore = (100 - (unknownCount * 8) - (highRiskDevices.size * 20)).coerceIn(10, 100)

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Ağ Güvenlik Denetimi", fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = {
                        val report = viewModel.generateSignedAuditReport()
                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "Languard SHA-256 İmzalı Denetim Raporu")
                            putExtra(Intent.EXTRA_TEXT, report)
                        }
                        context.startActivity(Intent.createChooser(sendIntent, "SHA-256 İmzalı Markdown Raporu"))
                    }) {
                        Icon(Icons.Default.Share, contentDescription = "Markdown Raporu")
                    }
                    TextButton(onClick = {
                        val json = viewModel.generateJsonExport()
                        val sendIntent = Intent(Intent.ACTION_SEND).apply {
                            type = "application/json"
                            putExtra(Intent.EXTRA_SUBJECT, "Languard SIEM JSON Çıktısı")
                            putExtra(Intent.EXTRA_TEXT, json)
                        }
                        context.startActivity(Intent.createChooser(sendIntent, "JSON Veri Çıktısını Paylaş"))
                    }) {
                        Text("JSON")
                    }
                    TextButton(onClick = { viewModel.clearAllHistory() }) {
                        Text("Temizle")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
        ) {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (overallSecurityScore < 60) MaterialTheme.colorScheme.errorContainer
                    else MaterialTheme.colorScheme.primaryContainer
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Ağ Güvenlik Puanı: $overallSecurityScore / 100", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text(
                            "Tanımsız: $unknownCount • Kritik Risk: ${highRiskDevices.size} • Aktif Olay: ${activeAlerts.size}",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Icon(Icons.Default.Shield, contentDescription = null, modifier = Modifier.size(36.dp))
                }
            }

            Spacer(Modifier.height(10.dp))

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { viewModel.runRouterSecurityAudit() },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Router Denetimi", style = MaterialTheme.typography.labelSmall)
                }
                OutlinedButton(
                    onClick = { viewModel.runDnsHijackCheck() },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("DNS / MITM Testi", style = MaterialTheme.typography.labelSmall)
                }
            }

            routerAuditReport?.let { report ->
                Spacer(Modifier.height(8.dp))
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = report,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            dnsHijackReport?.let { report ->
                Spacer(Modifier.height(8.dp))
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = report,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            Spacer(Modifier.height(12.dp))
            Text("IDS Güvenlik Olayları (${alerts.size})", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(8.dp))

            if (alerts.isEmpty()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text("Henüz güvenlik uyarısı kaydedilmedi.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(alerts, key = { it.id }) { alert ->
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = when {
                                    alert.isResolved -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
                                    alert.severity == "KRİTİK" -> MaterialTheme.colorScheme.errorContainer
                                    else -> MaterialTheme.colorScheme.surfaceVariant
                                }
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(Modifier.padding(12.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = if (alert.isResolved) "[ÇÖZÜLDÜ] ${alert.title}" else "[${alert.severity} • ${alert.occurrenceCount}x] ${alert.title}",
                                        fontWeight = FontWeight.Bold,
                                        style = MaterialTheme.typography.bodyMedium,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Checkbox(
                                        checked = alert.isResolved,
                                        onCheckedChange = { checked ->
                                            viewModel.toggleAlertResolved(alert.id, checked)
                                        }
                                    )
                                }
                                Text(alert.description, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
        }
    }
}

// ==========================================
// 4. EKRAN: IT / NETWORK MÜHENDİSİ TERMİNAL & TELEMETRİ ARAÇLARI
// ==========================================
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetworkToolsScreen(viewModel: NetworkViewModel) {
    var selectedToolTab by remember { mutableIntStateOf(0) }
    val toolTabs = listOf("Linux Terminal", "Ping / Jitter", "DNS Sorgu", "Wake-on-LAN", "SSL / HTTP", "Sinyal Haritası")

    val netInfo by viewModel.networkInfo.collectAsState()
    val terminalOutput by viewModel.terminalOutput.collectAsState()
    val isTerminalBusy by viewModel.isTerminalBusy.collectAsState()
    val pingLogs by viewModel.pingLogs.collectAsState()
    val isPinging by viewModel.isPinging.collectAsState()
    val dnsResults by viewModel.dnsResults.collectAsState()
    val webAudit by viewModel.webAuditResult.collectAsState()
    val toolMessage by viewModel.toolMessage.collectAsState()
    val signalSamples by viewModel.signalSamples.collectAsState()

    var commandInput by remember { mutableStateOf("") }
    var pingTarget by remember { mutableStateOf(netInfo.gatewayIp) }
    var dnsTarget by remember { mutableStateOf("atauni.edu.tr") }
    var wolMac by remember { mutableStateOf("") }
    var webTarget by remember { mutableStateOf("https://atauni.edu.tr") }
    var roomName by remember { mutableStateOf("") }

    LaunchedEffect(netInfo.gatewayIp) {
        if (pingTarget == "0.0.0.0" && netInfo.gatewayIp != "0.0.0.0") {
            pingTarget = netInfo.gatewayIp
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(title = { Text("Network Mühendisi Araçları", fontWeight = FontWeight.Bold) })
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            ScrollableTabRow(selectedTabIndex = selectedToolTab, edgePadding = 12.dp) {
                toolTabs.forEachIndexed { idx, title ->
                    Tab(
                        selected = selectedToolTab == idx,
                        onClick = { selectedToolTab = idx },
                        text = { Text(title) }
                    )
                }
            }

            if (selectedToolTab == 0) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val quickCommands = listOf(
                        "help",
                        "ifconfig",
                        "router-audit",
                        "verify ${netInfo.gatewayIp} 80",
                        "nmap ${netInfo.gatewayIp} 1-100",
                        "traceroute 8.8.8.8",
                        "dns-audit",
                        "subnet ${netInfo.localIp}/${netInfo.cidrPrefix}",
                        "nc ${netInfo.gatewayIp} 80",
                        "clear"
                    )
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        items(quickCommands) { quickCmd ->
                            SuggestionChip(
                                onClick = { viewModel.executeTerminalCommand(quickCmd) },
                                label = { Text(quickCmd, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall) }
                            )
                        }
                    }

                    Surface(
                        color = Color(0xFF090D16),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth()
                    ) {
                        LazyColumn(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            items(terminalOutput) { line ->
                                Text(
                                    text = line,
                                    color = if (line.startsWith("kadir@")) Color(0xFF38BDF8) else Color(0xFF34D399),
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }

                    if (isTerminalBusy) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedTextField(
                            value = commandInput,
                            onValueChange = { commandInput = it },
                            placeholder = { Text("router-audit / verify / nmap / traceroute...", fontFamily = FontFamily.Monospace) },
                            modifier = Modifier.weight(1f),
                            singleLine = true
                        )
                        Button(
                            onClick = {
                                viewModel.executeTerminalCommand(commandInput)
                                commandInput = ""
                            },
                            enabled = !isTerminalBusy && commandInput.isNotBlank()
                        ) {
                            Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Çalıştır")
                        }
                    }
                }
            } else {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    when (selectedToolTab) {
                        1 -> {
                            OutlinedTextField(
                                value = pingTarget,
                                onValueChange = { pingTarget = it },
                                label = { Text("Hedef IP veya Domain (Örn: 192.168.1.1 / 8.8.8.8)") },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true
                            )
                            Button(
                                onClick = { viewModel.togglePing(pingTarget) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(if (isPinging) Icons.Default.Stop else Icons.Default.Speed, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text(if (isPinging) "Ping Durdur" else "Canlı ICMP/TCP Ping Başlat")
                            }

                            val validRtts = pingLogs.filter { it.reachable }.map { it.rttMs }
                            if (validRtts.isNotEmpty()) {
                                val avg = validRtts.average().toInt()
                                val loss = ((pingLogs.size - validRtts.size) * 100) / pingLogs.size
                                val jitter = if (validRtts.size > 1) {
                                    validRtts.zipWithNext { a, b -> kotlin.math.abs(a - b) }.average().toInt()
                                } else 0

                                Card(Modifier.fillMaxWidth()) {
                                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                        Row(
                                            Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween
                                        ) {
                                            TechMetricItem("Min", "${validRtts.min()} ms")
                                            TechMetricItem("Ort", "$avg ms")
                                            TechMetricItem("Jitter", "$jitter ms")
                                            TechMetricItem("Kayıp", "%$loss")
                                        }
                                        PingLatencyWaveform(logs = pingLogs.take(24).reversed())
                                    }
                                }
                            }

                            pingLogs.forEach { log ->
                                val ttlText = if (log.ttl > 0) " ttl=${log.ttl}" else ""
                                Text(
                                    text = if (log.reachable) "seq=${log.sequence} [${log.method}] target=${log.target}$ttlText time=${log.rttMs} ms [OK]"
                                    else "seq=${log.sequence} target=${log.target} Request Timeout [DROP]",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (log.reachable) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error
                                )
                            }
                        }

                        2 -> {
                            OutlinedTextField(
                                value = dnsTarget,
                                onValueChange = { dnsTarget = it },
                                label = { Text("Domain Adı (Örn: github.com, google.com, atauni.edu.tr)") },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true
                            )
                            Button(
                                onClick = { viewModel.lookupDns(dnsTarget) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Default.Dns, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text("DNS Kayıtlarını Çözümle (A / AAAA / MX / NS)")
                            }
                            dnsResults.forEach { line ->
                                Card(Modifier.fillMaxWidth()) {
                                    Text(
                                        line,
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodySmall,
                                        modifier = Modifier.padding(12.dp)
                                    )
                                }
                            }
                            toolMessage?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                        }

                        3 -> {
                            Text(
                                "Aynı alt ağdaki kapalı bilgisayarı ağ kartı üzerinden uyandırmak için UDP Port 9 üzerinden 102 baytlık Magic Packet gönderir.",
                                style = MaterialTheme.typography.bodySmall
                            )
                            OutlinedTextField(
                                value = wolMac,
                                onValueChange = { wolMac = it },
                                label = { Text("Hedef MAC Adresi (AA:BB:CC:DD:EE:FF)") },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true
                            )
                            Button(
                                onClick = { viewModel.triggerWakeOnLan(wolMac) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Default.PowerSettingsNew, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text("Magic Packet Gönder (Uyandır)")
                            }
                            toolMessage?.let {
                                Text(it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
                            }
                        }

                        4 -> {
                            OutlinedTextField(
                                value = webTarget,
                                onValueChange = { webTarget = it },
                                label = { Text("Denetlenecek URL veya Yerel Panel IP") },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true
                            )
                            Button(
                                onClick = { viewModel.runWebAudit(webTarget) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Default.Lock, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text("SSL Sertifikası ve HTTP Başlıklarını Denetle")
                            }
                            toolMessage?.let { Text(it, style = MaterialTheme.typography.bodySmall) }

                            webAudit?.let { res ->
                                Card(Modifier.fillMaxWidth()) {
                                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Text("HTTP ${res.statusCode} (${res.responseTimeMs}ms) • Sunucu: ${res.serverHeader}", fontWeight = FontWeight.Bold)
                                        Text("Sertifika Sahibi (CN): ${res.sslSubject}", style = MaterialTheme.typography.bodySmall)
                                        Text("Sağlayıcı (Issuer): ${res.sslIssuer}", style = MaterialTheme.typography.bodySmall)
                                        Text("SSL SHA-256: ${res.sslSha256}", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                                        Text("Geçerlilik Sonu: ${res.sslValidUntil}", style = MaterialTheme.typography.bodySmall)
                                        HorizontalDivider()
                                        res.findings.forEach { f ->
                                            Text("• $f", style = MaterialTheme.typography.bodySmall)
                                        }
                                    }
                                }
                            }
                        }

                        5 -> {
                            Card(
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(Modifier.padding(12.dp)) {
                                    Text("Anlık Sinyal: ${netInfo.rssiDbm} dBm (${netInfo.bandLabel} • CH ${netInfo.channel})", fontWeight = FontWeight.Bold)
                                    Text(
                                        when {
                                            netInfo.rssiDbm >= -55 -> "Kalite: Mükemmel (Tam çekim)"
                                            netInfo.rssiDbm >= -70 -> "Kalite: İyi (Stabil bağlantı)"
                                            else -> "Kalite: Zayıf (Kör nokta / Paket kaybı riski)"
                                        },
                                        style = MaterialTheme.typography.bodySmall
                                    )
                                }
                            }
                            OutlinedTextField(
                                value = roomName,
                                onValueChange = { roomName = it },
                                label = { Text("Oda / Konum Adı (Örn: Çalışma Odası, Koridor)") },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true
                            )
                            Button(
                                onClick = {
                                    viewModel.recordRoomSignal(roomName)
                                    roomName = ""
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Default.Wifi, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text("Bu Odanın Sinyal Ölçümünü Kaydet")
                            }

                            signalSamples.forEach { sample ->
                                Card(Modifier.fillMaxWidth()) {
                                    Row(
                                        Modifier.padding(12.dp).fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column {
                                            Text(sample.roomName, fontWeight = FontWeight.Bold)
                                            Text(
                                                "${sample.rssiDbm} dBm • ${sample.bandLabel} CH ${sample.channel} • ${sample.speedMbps} Mbps",
                                                style = MaterialTheme.typography.bodySmall,
                                                fontFamily = FontFamily.Monospace
                                            )
                                        }
                                        IconButton(onClick = { viewModel.deleteSignalSample(sample.id) }) {
                                            Icon(Icons.Default.Delete, contentDescription = "Sil")
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PingLatencyWaveform(logs: List<PingResult>) {
    val lineColor = MaterialTheme.colorScheme.primary
    val gridColor = MaterialTheme.colorScheme.outlineVariant
    val validPoints = logs.filter { it.reachable }
    if (validPoints.size < 2) return

    val maxRtt = (validPoints.maxOf { it.rttMs }.coerceAtLeast(10)).toFloat()

    Canvas(
        modifier = Modifier
            .fillMaxWidth()
            .height(64.dp)
    ) {
        drawLine(
            color = gridColor,
            start = Offset(0f, size.height * 0.5f),
            end = Offset(size.width, size.height * 0.5f),
            strokeWidth = 1.5f
        )

        val stepX = size.width / (validPoints.size - 1).coerceAtLeast(1)
        val path = Path()
        validPoints.forEachIndexed { idx, item ->
            val x = idx * stepX
            val normalizedY = (item.rttMs.toFloat() / maxRtt).coerceIn(0.05f, 0.95f)
            val y = size.height * (1f - normalizedY)
            if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
            drawCircle(color = lineColor, radius = 4f, center = Offset(x, y))
        }
        drawPath(
            path = path,
            color = lineColor,
            style = Stroke(width = 3f, cap = StrokeCap.Round)
        )
    }
}
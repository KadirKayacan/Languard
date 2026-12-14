package com.kayacan.languard.viewmodel

import android.Manifest
import android.annotation.SuppressLint
import android.app.Application
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.kayacan.languard.data.NetworkDatabaseHelper
import com.kayacan.languard.model.LocalNetworkInfo
import com.kayacan.languard.model.NetworkDevice
import com.kayacan.languard.model.PingResult
import com.kayacan.languard.model.PortDetail
import com.kayacan.languard.model.SecurityAlert
import com.kayacan.languard.model.SignalSample
import com.kayacan.languard.model.TrustStatus
import com.kayacan.languard.model.WebAuditResult
import com.kayacan.languard.network.NetworkScannerEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class NetworkViewModel(application: Application) : AndroidViewModel(application) {
    private val db = NetworkDatabaseHelper(application)

    private val _networkInfo = MutableStateFlow(LocalNetworkInfo())
    val networkInfo: StateFlow<LocalNetworkInfo> = _networkInfo

    private val _devices = MutableStateFlow<List<NetworkDevice>>(emptyList())
    val devices: StateFlow<List<NetworkDevice>> = _devices

    private val _alerts = MutableStateFlow<List<SecurityAlert>>(emptyList())
    val alerts: StateFlow<List<SecurityAlert>> = _alerts

    private val _signalSamples = MutableStateFlow<List<SignalSample>>(emptyList())
    val signalSamples: StateFlow<List<SignalSample>> = _signalSamples

    private val _isScanning = MutableStateFlow(false)
    val isScanning: StateFlow<Boolean> = _isScanning

    private val _isWatchdogActive = MutableStateFlow(false)
    val isWatchdogActive: StateFlow<Boolean> = _isWatchdogActive

    private val _scanProgress = MutableStateFlow(0f)
    val scanProgress: StateFlow<Float> = _scanProgress

    private val _scanStatusText = MutableStateFlow("Taramaya hazır")
    val scanStatusText: StateFlow<String> = _scanStatusText

    private val _deepScanPorts = MutableStateFlow<List<PortDetail>>(emptyList())
    val deepScanPorts: StateFlow<List<PortDetail>> = _deepScanPorts

    private val _isDeepScanning = MutableStateFlow(false)
    val isDeepScanning: StateFlow<Boolean> = _isDeepScanning

    private val _portVerificationLog = MutableStateFlow<String?>(null)
    val portVerificationLog: StateFlow<String?> = _portVerificationLog

    private val _pingLogs = MutableStateFlow<List<PingResult>>(emptyList())
    val pingLogs: StateFlow<List<PingResult>> = _pingLogs

    private val _isPinging = MutableStateFlow(false)
    val isPinging: StateFlow<Boolean> = _isPinging

    private val _dnsResults = MutableStateFlow<List<String>>(emptyList())
    val dnsResults: StateFlow<List<String>> = _dnsResults

    private val _webAuditResult = MutableStateFlow<WebAuditResult?>(null)
    val webAuditResult: StateFlow<WebAuditResult?> = _webAuditResult

    private val _dnsHijackReport = MutableStateFlow<String?>(null)
    val dnsHijackReport: StateFlow<String?> = _dnsHijackReport

    private val _routerAuditReport = MutableStateFlow<String?>(null)
    val routerAuditReport: StateFlow<String?> = _routerAuditReport

    private val _toolMessage = MutableStateFlow<String?>(null)
    val toolMessage: StateFlow<String?> = _toolMessage

    private val _terminalOutput = MutableStateFlow(
        listOf(
            "Languard NetShell v3.0 [Doğrulanabilir Ağ Denetim Konsolu]",
            "Komut listesi için 'help' yazın veya aşağıdaki hazır komutlara dokunun."
        )
    )
    val terminalOutput: StateFlow<List<String>> = _terminalOutput

    private val _isTerminalBusy = MutableStateFlow(false)
    val isTerminalBusy: StateFlow<Boolean> = _isTerminalBusy

    private var scanJob: Job? = null
    private var watchdogJob: Job? = null
    private var pingJob: Job? = null
    private var knownGatewayBssid: String? = null

    init {
        refreshNetworkInfo()
        loadAllFromDb()
    }

    fun refreshNetworkInfo() {
        val current = NetworkScannerEngine.getLocalNetworkInfo(getApplication())
        val prevBssid = knownGatewayBssid
        if (prevBssid != null && prevBssid != "00:00:00:00:00:00" &&
            current.bssid != "00:00:00:00:00:00" && prevBssid != current.bssid
        ) {
            val title = "Evil Twin / BSSID Değişimi Uyarısı"
            val desc = "${current.ssid} ağı için erişim noktası MAC adresi değişti ($prevBssid -> ${current.bssid})."
            viewModelScope.launch(Dispatchers.IO) {
                db.upsertAlert(SecurityAlert(title = title, description = desc, severity = "KRİTİK", targetIp = current.gatewayIp))
                _alerts.value = db.getAllAlerts()
            }
            sendSystemAlertNotification(title, desc)
        }
        if (current.bssid != "00:00:00:00:00:00") {
            knownGatewayBssid = current.bssid
        }
        _networkInfo.value = current
    }

    fun loadAllFromDb() {
        viewModelScope.launch(Dispatchers.IO) {
            _devices.value = db.getAllDevices()
            _alerts.value = db.getAllAlerts()
            _signalSamples.value = db.getAllSignalSamples()
        }
    }

    fun toggleWatchdogMode() {
        if (_isWatchdogActive.value) {
            watchdogJob?.cancel()
            _isWatchdogActive.value = false
            _scanStatusText.value = "Canlı Nöbetçi (IDS Watchdog) kapatıldı."
            return
        }
        _isWatchdogActive.value = true
        _scanStatusText.value = "Canlı Nöbetçi aktif: Ağ her 45 saniyede bir denetleniyor..."
        watchdogJob = viewModelScope.launch {
            while (isActive) {
                if (!_isScanning.value) {
                    startNetworkScan(isBackgroundWatchdog = true)
                }
                delay(45.seconds)
            }
        }
    }

    fun captureBaselineSnapshot() {
        viewModelScope.launch(Dispatchers.IO) {
            val count = db.captureAllAsBaseline()
            val onlineSet = _devices.value.filter { it.isOnline }.map { it.ipAddress }.toSet()
            _devices.value = db.getAllDevices().map { it.copy(isOnline = it.ipAddress in onlineSet) }
            _scanStatusText.value = "Referans (Baseline) mühürlendi: $count cihazın mevcut port profili kilitlendi."
        }
    }

    fun startNetworkScan(isBackgroundWatchdog: Boolean = false) {
        if (_isScanning.value) return
        refreshNetworkInfo()
        val info = _networkInfo.value

        scanJob = viewModelScope.launch {
            _isScanning.value = true
            _scanProgress.value = 0f
            _scanStatusText.value = if (isBackgroundWatchdog) {
                "[Watchdog] ${info.subnetPrefix}.0/${info.cidrPrefix} periyodik denetimi..."
            } else {
                "${info.subnetPrefix}.0/${info.cidrPrefix} alt ağı taranıyor..."
            }

            val onlineIps = mutableSetOf<String>()
            _devices.value = _devices.value.map { it.copy(isOnline = false) }

            NetworkScannerEngine.scanFullSubnet(
                netInfo = info,
                onProgress = { progress, status ->
                    _scanProgress.value = progress
                    _scanStatusText.value = status
                },
                onDeviceDiscovered = { rawDevice ->
                    onlineIps.add(rawDevice.ipAddress)
                    val outcome = db.upsertScannedDevice(rawDevice)
                    val saved = outcome.device

                    if (saved.trustStatus == TrustStatus.UNKNOWN) {
                        val alertTitle = "Tanımsız Cihaz Tespit Edildi"
                        val alertDesc = "${saved.ipAddress} (${saved.deviceType}) ağda aktif ancak güvenilir listesinde değil."
                        db.upsertAlert(
                            SecurityAlert(
                                title = alertTitle,
                                description = alertDesc,
                                severity = "ORTA",
                                targetIp = saved.ipAddress
                            )
                        )
                        if (outcome.isNewlyDiscovered && isBackgroundWatchdog) {
                            sendSystemAlertNotification("Yeni Yabancı Cihaz: ${saved.ipAddress}", alertDesc)
                        }
                    }

                    if (outcome.newlyOpenedPorts.isNotEmpty()) {
                        val driftTitle = "Yapılandırma Sapması (Baseline Drift)"
                        val driftDesc = "${saved.ipAddress} üzerinde referans sonrasında yeni portlar açıldı: ${outcome.newlyOpenedPorts.joinToString(", ")}"
                        db.upsertAlert(
                            SecurityAlert(
                                title = driftTitle,
                                description = driftDesc,
                                severity = "KRİTİK",
                                targetIp = saved.ipAddress
                            )
                        )
                        sendSystemAlertNotification(driftTitle, driftDesc)
                    }

                    if (saved.riskScore >= 35) {
                        db.upsertAlert(
                            SecurityAlert(
                                title = "Yüksek Riskli Açık Servis (Skor: ${saved.riskScore}/100)",
                                description = "${saved.ipAddress} üzerinde kritik portlar açık: ${saved.openPorts}",
                                severity = "KRİTİK",
                                targetIp = saved.ipAddress
                            )
                        )
                    }

                    val updatedList = db.getAllDevices().map {
                        it.copy(isOnline = it.ipAddress in onlineIps)
                    }
                    _devices.value = updatedList
                    _alerts.value = db.getAllAlerts()
                }
            )

            _isScanning.value = false
            _scanProgress.value = 1f
            if (info.localIp != "0.0.0.0") {
                withContext(Dispatchers.IO) {
                    val staleGhosts = db.getAllDevices().filter { d ->
                        d.ipAddress !in onlineIps &&
                                d.customAlias.isBlank() &&
                                d.notes.isBlank() &&
                                d.trustStatus == TrustStatus.UNKNOWN &&
                                d.openPorts.isBlank() &&
                                d.hostname.isBlank() &&
                                d.macAddress.startsWith("Gizli")
                    }
                    staleGhosts.forEach { db.deleteDevice(it.id) }
                    _devices.value = db.getAllDevices().map { it.copy(isOnline = it.ipAddress in onlineIps) }
                }
                _scanStatusText.value = "Tarama doğrulandı: ${onlineIps.size} aktif cihaz bulundu."
            }
        }
    }

    fun stopNetworkScan() {
        scanJob?.cancel()
        _isScanning.value = false
        _scanStatusText.value = "Tarama durduruldu."
    }

    fun clearDeviceDetailState() {
        _portVerificationLog.value = null
        _deepScanPorts.value = emptyList()
    }

    fun runDeepPortScan(device: NetworkDevice) {
        viewModelScope.launch {
            _isDeepScanning.value = true
            _deepScanPorts.value = emptyList()
            _portVerificationLog.value = null
            val (updated, ports) = NetworkScannerEngine.deepScanAndVerifyDevice(device, _networkInfo.value)
            withContext(Dispatchers.IO) {
                db.updateFullDevice(updated)
                if (updated.riskScore >= 35) {
                    db.upsertAlert(
                        SecurityAlert(
                            title = "Yüksek Riskli Açık Servis (Skor: ${updated.riskScore}/100)",
                            description = "${updated.ipAddress} derin taramasında tespit edilen açık portlar: ${updated.openPorts}",
                            severity = "KRİTİK",
                            targetIp = updated.ipAddress
                        )
                    )
                }
                val currentOnline = _devices.value.filter { it.isOnline }.map { it.ipAddress }.toSet() +
                        if (updated.isOnline) setOf(updated.ipAddress) else emptySet()
                _devices.value = db.getAllDevices().map { it.copy(isOnline = it.ipAddress in currentOnline) }
                _alerts.value = db.getAllAlerts()
            }
            _deepScanPorts.value = ports
            _isDeepScanning.value = false
        }
    }

    fun verifySinglePortLive(ip: String, port: Int) {
        viewModelScope.launch {
            _portVerificationLog.value = "$ip:$port üzerinde canlı TCP/SSL doğrulaması başlatılıyor..."
            val res = NetworkScannerEngine.verifySinglePort(ip, port)
            val timeStr = SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault()).format(Date())
            _portVerificationLog.value = res.fold(
                onSuccess = { detail ->
                    "[DOĞRULANDI • $timeStr]\n" +
                            "Hedef: $ip:${detail.port}/TCP (${detail.serviceName}) | Zafiyet Sınıfı: ${detail.cweId}\n" +
                            "El Sıkışma Süresi: ${detail.latencyMs} ms\n" +
                            "Ham Yanıt: ${detail.banner.ifBlank { "Port açık (ACK), pasif banner döndürmedi." }}\n" +
                            "Sıkılaştırma Önerisi: ${detail.remediation}"
                },
                onFailure = { err ->
                    "[KAPALI / ERİŞİLEMEZ • $timeStr]\n${err.localizedMessage}"
                }
            )
        }
    }

    fun updateDeviceInfo(deviceId: Int, alias: String, trustStatus: TrustStatus, notes: String) {
        viewModelScope.launch(Dispatchers.IO) {
            db.updateDeviceMetadata(deviceId, alias, trustStatus, notes)
            val currentOnline = _devices.value.filter { it.isOnline }.map { it.ipAddress }.toSet()
            _devices.value = db.getAllDevices().map { it.copy(isOnline = it.ipAddress in currentOnline) }
            _alerts.value = db.getAllAlerts()
        }
    }

    fun toggleAlertResolved(alertId: Int, resolved: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            db.toggleAlertResolved(alertId, resolved)
            _alerts.value = db.getAllAlerts()
        }
    }

    fun deleteDevice(deviceId: Int) {
        viewModelScope.launch(Dispatchers.IO) {
            db.deleteDevice(deviceId)
            val currentOnline = _devices.value.filter { it.isOnline }.map { it.ipAddress }.toSet()
            _devices.value = db.getAllDevices().map { it.copy(isOnline = it.ipAddress in currentOnline) }
        }
    }

    fun clearAllHistory() {
        viewModelScope.launch(Dispatchers.IO) {
            db.clearAllDevices()
            db.clearAlerts()
            _devices.value = emptyList()
            _alerts.value = emptyList()
        }
    }

    fun runRouterSecurityAudit() {
        refreshNetworkInfo()
        viewModelScope.launch {
            _routerAuditReport.value = "Ağ geçidi (${_networkInfo.value.gatewayIp}) yönetim portları ve DNS güvenliği taranıyor..."
            val res = NetworkScannerEngine.auditGatewaySecurity(_networkInfo.value)
            _routerAuditReport.value = res.getOrElse { "Denetim hatası: ${it.localizedMessage}" }
        }
    }

    fun runDnsHijackCheck() {
        refreshNetworkInfo()
        val gateway = _networkInfo.value.gatewayIp
        viewModelScope.launch {
            _dnsHijackReport.value = "Yerel DNS ($gateway) ile 1.1.1.1 karşılaştırılıyor..."
            val res = NetworkScannerEngine.auditDnsHijacking(gateway)
            val report = res.getOrElse { "Denetim hatası: ${it.localizedMessage}" }
            _dnsHijackReport.value = report
            if (report.contains("[KRİTİK]") || report.contains("[UYARI]")) {
                withContext(Dispatchers.IO) {
                    db.upsertAlert(
                        SecurityAlert(
                            title = "DNS Zehirlenmesi / MITM Uyarısı",
                            description = report,
                            severity = "KRİTİK",
                            targetIp = gateway
                        )
                    )
                    _alerts.value = db.getAllAlerts()
                }
            }
        }
    }

    fun generateSignedAuditReport(): String {
        val info = _networkInfo.value
        val devs = _devices.value
        val alertList = _alerts.value
        val dateStr = SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.getDefault()).format(Date())

        val body = buildString {
            appendLine("# Languard — Doğrulanmış Yerel Ağ Güvenlik & Topoloji Raporu")
            appendLine("- **Oluşturulma Zamanı:** $dateStr")
            appendLine("- **Ağ (SSID / BSSID):** ${info.ssid} (`${info.bssid}`)")
            appendLine("- **Alt Ağ / Gateway:** `${info.subnetPrefix}.0/${info.cidrPrefix}` | Gateway: `${info.gatewayIp}`")
            appendLine("- **Denetçi Cihaz:** `${info.localIp}` (${info.rssiDbm} dBm, ${info.bandLabel} CH ${info.channel})")
            appendLine()
            appendLine("## 1. Keşfedilen ve Doğrulanan Cihazlar (${devs.size})")
            devs.forEach { d ->
                val name = d.customAlias.ifBlank { d.hostname.ifBlank { d.deviceType } }
                val ttlInfo = if (d.ttlValue > 0) " | TTL=${d.ttlValue}" else ""
                appendLine("- **${d.ipAddress}** — $name | Durum: ${d.trustStatus.label} | OS: ${d.osGuess} (%${d.confidencePercent} güven)$ttlInfo | Üretici: ${d.vendor} | Risk: ${d.riskScore}/100 | Portlar: `${d.openPorts.ifBlank { "Yok" }}`")
            }
            appendLine()
            appendLine("## 2. Güvenlik Uyarıları (${alertList.size})")
            if (alertList.isEmpty()) {
                appendLine("- Aktif güvenlik uyarısı bulunamadı.")
            } else {
                alertList.take(25).forEach { a ->
                    val state = if (a.isResolved) "ÇÖZÜLDÜ" else "AKTİF"
                    appendLine("- **[${a.severity} | $state | ${a.occurrenceCount}x] ${a.title}:** ${a.description}")
                }
            }
        }

        val sha256 = NetworkScannerEngine.sha256Text(body)
        return "$body\n---\n**Rapor Bütünlük Doğrulama Özeti (SHA-256):**\n`$sha256`"
    }

    fun generateJsonExport(): String {
        val info = _networkInfo.value
        val devs = _devices.value
        val alertList = _alerts.value
        val devicesJson = devs.joinToString(",\n") { d ->
            """    {
      "ip": "${d.ipAddress}",
      "mac": "${d.macAddress}",
      "vendor": "${d.vendor.replace("\"", "'")}",
      "hostname": "${d.hostname.replace("\"", "'")}",
      "deviceType": "${d.deviceType}",
      "osGuess": "${d.osGuess}",
      "ttl": ${d.ttlValue},
      "confidencePercent": ${d.confidencePercent},
      "riskScore": ${d.riskScore},
      "trustStatus": "${d.trustStatus.name}",
      "openPorts": "${d.openPorts}"
    }"""
        }
        val alertsJson = alertList.joinToString(",\n") { a ->
            """    {
      "severity": "${a.severity}",
      "title": "${a.title.replace("\"", "'")}",
      "targetIp": "${a.targetIp}",
      "resolved": ${a.isResolved},
      "occurrences": ${a.occurrenceCount}
    }"""
        }
        return """{
  "tool": "Languard v3.0",
  "timestamp": ${System.currentTimeMillis()},
  "network": {
    "ssid": "${info.ssid.replace("\"", "'")}",
    "bssid": "${info.bssid}",
    "cidr": "${info.subnetPrefix}.0/${info.cidrPrefix}",
    "gateway": "${info.gatewayIp}",
    "localIp": "${info.localIp}"
  },
  "devices": [
$devicesJson
  ],
  "alerts": [
$alertsJson
  ]
}"""
    }

    @SuppressLint("MissingPermission")
    private fun sendSystemAlertNotification(title: String, message: String) {
        val ctx = getApplication<Application>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val manager = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val notification = NotificationCompat.Builder(ctx, "languard_ids_alerts")
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        manager.notify(title.hashCode(), notification)
    }

    fun executeTerminalCommand(rawCommand: String) {
        val cmd = rawCommand.trim()
        if (cmd.isEmpty()) return

        appendTerminalLine("kadir@languard:~$ $cmd")
        val tokens = cmd.split(Regex("\\s+"))
        val base = tokens[0].lowercase(Locale.US)

        if (base == "clear") {
            _terminalOutput.value = emptyList()
            return
        }

        viewModelScope.launch {
            _isTerminalBusy.value = true
            try {
                when (base) {
                    "help" -> {
                        appendTerminalLine(
                            """
                            Kullanılabilir Komutlar:
                              ifconfig                 -> Ağ arayüzü, IP, CIDR, Gateway, DNS detayları
                              nmap <ip> [start-end]    -> Özel TCP port aralığı taraması (Örn: nmap 192.168.1.1 1-200)
                              verify <ip> <port>       -> Tekil port için canlı el sıkışma, CWE ve banner doğrulaması
                              router-audit             -> Ağ geçidi yönetim portları ve DNS güvenlik denetimi
                              traceroute <hedef>       -> TTL tabanlı yönlendirici (hop) izleme
                              nc <ip> <port> [veri]    -> Ham TCP soket bağlantısı ve bayt ölçümü
                              dns-audit [domain]       -> Yerel DNS vs 1.1.1.1 MITM/Spoofing testi
                              subnet <ip/cidr>         -> CIDR alt ağ ve host aralığı hesaplayıcı
                              clear                    -> Konsol ekranını temizle
                            """.trimIndent()
                        )
                    }

                    "ifconfig", "ip" -> {
                        refreshNetworkInfo()
                        val i = _networkInfo.value
                        appendTerminalLine(
                            """
                            wlan0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>
                                inet ${i.localIp}/${i.cidrPrefix}  netmask ${i.netmask}  broadcast ${i.broadcastIp}
                                gateway ${i.gatewayIp}  bssid ${i.bssid}
                                ssid "${i.ssid}"  band ${i.bandLabel} (CH ${i.channel})  rssi ${i.rssiDbm}dBm
                                dns ${i.dnsServers.joinToString(", ").ifBlank { "Otomatik" }}
                            """.trimIndent()
                        )
                    }

                    "router-audit" -> {
                        val res = NetworkScannerEngine.auditGatewaySecurity(_networkInfo.value)
                        appendTerminalLine(res.getOrElse { "Hata: ${it.localizedMessage}" })
                    }

                    "verify" -> {
                        val targetIp = tokens.getOrNull(1) ?: _networkInfo.value.gatewayIp
                        val port = tokens.getOrNull(2)?.toIntOrNull() ?: 80
                        val res = NetworkScannerEngine.verifySinglePort(targetIp, port)
                        appendTerminalLine(
                            res.fold(
                                onSuccess = { "[OK] $targetIp:${it.port}/TCP (${it.serviceName} | ${it.cweId}) -> ${it.latencyMs}ms | ${it.banner}" },
                                onFailure = { "[FAIL] ${it.localizedMessage}" }
                            )
                        )
                    }

                    "subnet" -> {
                        val arg = tokens.getOrNull(1) ?: "${_networkInfo.value.localIp}/${_networkInfo.value.cidrPrefix}"
                        appendTerminalLine(NetworkScannerEngine.calculateSubnetInfo(arg))
                    }

                    "dns-audit" -> {
                        val domain = tokens.getOrNull(1) ?: "example.com"
                        val res = NetworkScannerEngine.auditDnsHijacking(_networkInfo.value.gatewayIp, domain)
                        appendTerminalLine(res.getOrElse { "Hata: ${it.localizedMessage}" })
                    }

                    "nmap" -> {
                        val targetIp = tokens.getOrNull(1) ?: _networkInfo.value.gatewayIp
                        val rangeStr = tokens.getOrNull(2) ?: "1-1024"
                        val rangeParts = rangeStr.split("-")
                        val startP = rangeParts.getOrNull(0)?.toIntOrNull() ?: 1
                        val endP = rangeParts.getOrNull(1)?.toIntOrNull() ?: startP
                        appendTerminalLine("Starting Languard Nmap scan on $targetIp ($startP-$endP)...")
                        val open = NetworkScannerEngine.scanCustomPortRange(targetIp, startP, endP)
                        if (open.isEmpty()) {
                            appendTerminalLine("Tüm taranan portlar kapalı veya filtrelenmiş.")
                        } else {
                            appendTerminalLine("PORT      STATE  RTT    SERVICE      BANNER")
                            open.forEach { p ->
                                appendTerminalLine(
                                    String.format(Locale.US, "%-9s open   %-6s %-12s %s", "${p.port}/tcp", "${p.latencyMs}ms", p.serviceName, p.banner)
                                )
                            }
                        }
                    }

                    "traceroute" -> {
                        val target = tokens.getOrNull(1) ?: "8.8.8.8"
                        appendTerminalLine("traceroute to $target, 12 hops max:")
                        for (ttl in 1..12) {
                            val hopLine = NetworkScannerEngine.traceSingleHop(target, ttl)
                            appendTerminalLine(hopLine)
                            if (hopLine.contains("[HEDEF]")) break
                        }
                    }

                    "nc", "netcat" -> {
                        val targetIp = tokens.getOrNull(1)
                        val port = tokens.getOrNull(2)?.toIntOrNull()
                        if (targetIp == null || port == null) {
                            appendTerminalLine("Kullanım: nc <ip> <port> [opsiyonel_veri]")
                        } else {
                            val payload = if (tokens.size > 3) tokens.drop(3).joinToString(" ") else null
                            val res = NetworkScannerEngine.sendRawTcpProbe(targetIp, port, payload)
                            appendTerminalLine(res.getOrElse { "Bağlantı başarısız: ${it.localizedMessage}" })
                        }
                    }

                    else -> {
                        appendTerminalLine("Bilinmeyen komut: '$base'. Yardım için 'help' yazın.")
                    }
                }
            } finally {
                _isTerminalBusy.value = false
            }
        }
    }

    private fun appendTerminalLine(text: String) {
        _terminalOutput.value = (_terminalOutput.value + text.lines()).takeLast(120)
    }

    fun togglePing(target: String) {
        if (_isPinging.value) {
            pingJob?.cancel()
            _isPinging.value = false
            return
        }
        val cleanTarget = target.trim().ifBlank { _networkInfo.value.gatewayIp }
        _pingLogs.value = emptyList()
        _isPinging.value = true

        pingJob = viewModelScope.launch {
            var seq = 1
            while (isActive && seq <= 40) {
                val res = NetworkScannerEngine.pingOnce(cleanTarget, seq++)
                _pingLogs.value = listOf(res) + _pingLogs.value
                delay(850.milliseconds)
            }
            _isPinging.value = false
        }
    }

    fun lookupDns(domain: String) {
        viewModelScope.launch {
            _toolMessage.value = null
            val res = NetworkScannerEngine.resolveDnsRecords(domain)
            res.onSuccess { _dnsResults.value = it }
                .onFailure { _toolMessage.value = "DNS Hatası: ${it.localizedMessage}" }
        }
    }

    fun triggerWakeOnLan(mac: String) {
        viewModelScope.launch {
            val result = NetworkScannerEngine.sendWakeOnLan(mac, _networkInfo.value.broadcastIp)
            _toolMessage.value = result.getOrElse { "Hata: ${it.localizedMessage}" }
        }
    }

    fun runWebAudit(target: String) {
        viewModelScope.launch {
            _toolMessage.value = "Sertifika ve güvenlik başlıkları denetleniyor..."
            val result = NetworkScannerEngine.auditWebAndSsl(target)
            result.onSuccess {
                _webAuditResult.value = it
                _toolMessage.value = null
            }.onFailure {
                _toolMessage.value = "Bağlantı hatası: ${it.localizedMessage}"
            }
        }
    }

    fun recordRoomSignal(roomName: String) {
        refreshNetworkInfo()
        val info = _networkInfo.value
        val cleanRoom = roomName.trim().ifBlank { "Oda #${_signalSamples.value.size + 1}" }
        viewModelScope.launch(Dispatchers.IO) {
            db.insertSignalSample(
                SignalSample(
                    roomName = cleanRoom,
                    ssid = info.ssid,
                    bssid = info.bssid,
                    rssiDbm = info.rssiDbm,
                    channel = info.channel,
                    bandLabel = info.bandLabel,
                    speedMbps = info.linkSpeedMbps
                )
            )
            _signalSamples.value = db.getAllSignalSamples()
        }
    }

    fun deleteSignalSample(id: Int) {
        viewModelScope.launch(Dispatchers.IO) {
            db.deleteSignalSample(id)
            _signalSamples.value = db.getAllSignalSamples()
        }
    }

    override fun onCleared() {
        scanJob?.cancel()
        watchdogJob?.cancel()
        pingJob?.cancel()
    }
}
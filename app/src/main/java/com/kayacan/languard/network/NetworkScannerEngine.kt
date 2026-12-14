package com.kayacan.languard.network

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import com.kayacan.languard.model.LocalNetworkInfo
import com.kayacan.languard.model.NetworkDevice
import com.kayacan.languard.model.PingResult
import com.kayacan.languard.model.PortDetail
import com.kayacan.languard.model.TrustStatus
import com.kayacan.languard.model.WebAuditResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

object NetworkScannerEngine {

    private data class PortSpec(
        val port: Int,
        val name: String,
        val highRisk: Boolean,
        val riskDescription: String,
        val cweId: String,
        val remediation: String
    )

    private val commonPorts = listOf(
        PortSpec(21, "FTP", true, "Şifresiz dosya transferi (Parola ağda dinlenebilir)", "CWE-319", "FTP servisini devre dışı bırakıp SFTP (SSH üzerinden) kullanın."),
        PortSpec(22, "SSH", false, "Uzak kabuk erişimi", "CWE-307", "Parola girişini kapatıp Ed25519 SSH anahtarı ve Fail2Ban aktif edin."),
        PortSpec(23, "Telnet", true, "KRİTİK: Tamamen şifresiz uzak yönetim terminali!", "CWE-319", "Router/cihaz arayüzünden Telnet'i derhal kapatıp SSH kullanın."),
        PortSpec(25, "SMTP", false, "E-posta aktarım servisi", "CWE-284", "Open-relay kapalı olduğundan ve STARTTLS zorunlu olduğundan emin olun."),
        PortSpec(53, "DNS", false, "Alan adı çözümleyici (Router/Sunucu)", "CWE-406", "Dış WAN arayüzünden gelen UDP/53 sorgularını engelleyin (DNS Amplification koruması)."),
        PortSpec(80, "HTTP", false, "Şifresiz web yönetim paneli veya sunucu", "CWE-319", "Yönetim paneli trafiğini HTTPS (443) üzerine yönlendirin."),
        PortSpec(110, "POP3", true, "Şifresiz e-posta alım servisi", "CWE-319", "POP3S (Port 995) veya IMAPS (Port 993) protokolüne geçin."),
        PortSpec(135, "MS-RPC", false, "Windows Uzaktan Yordam Çağrısı", "CWE-284", "Güvenlik duvarında yalnızca güvenilir yerel alt ağa izin verin."),
        PortSpec(139, "NetBIOS", true, "Eski Windows dosya ve oturum paylaşımı", "CWE-327", "Ağ bağdaştırıcısı ayarlarından NetBIOS over TCP/IP seçeneğini kapatın."),
        PortSpec(443, "HTTPS", false, "SSL/TLS şifreli web servisi", "CWE-295", "TLS 1.2/1.3 kullanın ve geçerli sertifika yapılandırın."),
        PortSpec(445, "SMB", true, "KRİTİK: Windows dosya paylaşımı (EternalBlue/Brute-Force hedefi)", "CWE-284", "SMBv1'i kapatın, SMB imzalamayı (SMB Signing) zorunlu kılın ve erişimi kısıtlayın."),
        PortSpec(548, "AFP", false, "Apple Dosya Paylaşım Protokolü", "CWE-284", "Kullanılmıyorsa macOS Paylaşım ayarlarından kapatın."),
        PortSpec(554, "RTSP", true, "KRİTİK: IP Kamera / Canlı video akışı portu", "CWE-306", "Kamera akışı için güçlü kimlik doğrulama ve ayrı IoT VLAN ağı kullanın."),
        PortSpec(1883, "MQTT", true, "Şifresiz IoT mesajlaşma broker'ı", "CWE-306", "TLS (Port 8883) ve kullanıcı adı/parola doğrulaması ekleyin."),
        PortSpec(3306, "MySQL", true, "Ağa açık veritabanı sunucusu", "CWE-284", "bind-address = 127.0.0.1 yaparak veritabanını yerel makineye kilitleyin."),
        PortSpec(3389, "RDP", true, "KRİTİK: Windows Uzak Masaüstü (Brute-force hedefi)", "CWE-307", "NLA (Ağ Düzeyi Kimlik Doğrulama) açın ve erişimi VPN arkasına alın."),
        PortSpec(5000, "UPnP/Dev", false, "UPnP servisi veya geliştirme sunucusu", "CWE-284", "Router üzerinde otomatik port yönlendirme için UPnP özelliğini kapatın."),
        PortSpec(5900, "VNC", true, "KRİTİK: Ekran paylaşımı / Uzak kontrol", "CWE-319", "VNC'yi SSH tüneli üzerinden şifreleyin ve güçlü parola atayın."),
        PortSpec(8008, "Cast", false, "Google Chromecast / Akıllı Medya", "CWE-284", "Misafir Wi-Fi ağından izolasyon (AP Isolation) uygulayın."),
        PortSpec(8080, "HTTP-Alt", false, "Alternatif web yönetim arayüzü / Proxy", "CWE-319", "Yönetim arayüzünü yalnızca yerel LAN erişimine sınırlandırın."),
        PortSpec(8443, "HTTPS-Alt", false, "Yönetim paneli HTTPS portu", "CWE-295", "Varsayılan yönetici parolasını değiştirin."),
        PortSpec(62078, "iOS-Sync", false, "Apple iPhone/iPad Wi-Fi Sync servisi", "CWE-200", "Yalnızca güvenilen bilgisayarlarla eşleştirme yapın.")
    )

    private val ouiVendors = mapOf(
        "00:1A:2B" to "Ayecom / Router",
        "00:50:56" to "VMware Sanal Makine",
        "08:00:27" to "Oracle VirtualBox",
        "B8:27:EB" to "Raspberry Pi Foundation",
        "DC:A6:32" to "Raspberry Pi Trading",
        "E4:5F:01" to "Raspberry Pi",
        "24:0A:C4" to "Espressif (ESP32 IoT)",
        "30:AE:A4" to "Espressif (ESP32 IoT)",
        "AC:67:B2" to "Espressif (ESP32/ESP8266)",
        "50:C7:BF" to "TP-Link Technologies",
        "C0:25:E9" to "TP-Link Technologies",
        "98:DA:C4" to "TP-Link Technologies",
        "04:D9:F5" to "ASUSTek Computer",
        "2C:FD:A1" to "ASUSTek Computer",
        "50:EB:F6" to "Keenetic / ZyXEL",
        "CC:5D:4E" to "ZyXEL Communications",
        "F4:F5:D8" to "Google (Chromecast/Nest)",
        "3C:22:FB" to "Apple, Inc.",
        "F0:18:98" to "Apple, Inc.",
        "A4:83:E7" to "Apple, Inc.",
        "28:6A:BA" to "Apple, Inc.",
        "34:36:3B" to "Apple, Inc.",
        "8C:85:90" to "Apple, Inc.",
        "00:1B:63" to "Apple, Inc.",
        "24:F5:AA" to "Samsung Electronics",
        "84:25:19" to "Samsung Electronics",
        "CC:07:AB" to "Samsung Electronics",
        "64:CC:2E" to "Xiaomi Communications",
        "78:11:DC" to "Xiaomi Communications",
        "98:FA:E3" to "Xiaomi Communications",
        "48:2C:A0" to "Xiaomi / Redmi",
        "D8:BB:C1" to "Micro-Star INTL (MSI)",
        "00:E0:4C" to "Realtek Semiconductor"
    )

    @Suppress("DEPRECATION")
    fun getLocalNetworkInfo(context: Context): LocalNetworkInfo {
        val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val connManager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        val activeNetwork = connManager.activeNetwork
        val caps = connManager.getNetworkCapabilities(activeNetwork)
        val linkProps = connManager.getLinkProperties(activeNetwork)

        val wifiInfo = wifiManager.connectionInfo
        val dhcpInfo = wifiManager.dhcpInfo

        val (ifaceIp, cidr, netmask, broadcastAddr) = getInterfaceDetails()
        val ipString = intToIp(wifiInfo.ipAddress).let { if (it == "0.0.0.0") ifaceIp else it }

        val gatewayString = intToIp(dhcpInfo.gateway).let {
            if (it == "0.0.0.0" && ipString != "0.0.0.0") ipString.substringBeforeLast(".") + ".1" else it
        }

        val prefix = if (ipString.contains(".")) ipString.substringBeforeLast(".") else "192.168.1"
        val rawSsid = wifiInfo.ssid?.replace("\"", "") ?: "Bilinmeyen Ağ"
        val cleanSsid = if (rawSsid == "<unknown ssid>") "Wi-Fi Ağı (Konum İzni Gerekli)" else rawSsid
        val bssid = wifiInfo.bssid ?: "00:00:00:00:00:00"
        val freq = wifiInfo.frequency.takeIf { it > 0 } ?: 2412
        val channel = frequencyToChannel(freq)
        val bandLabel = when {
            freq >= 5925 -> "6 GHz (Wi-Fi 6E)"
            freq >= 4900 -> "5 GHz"
            else -> "2.4 GHz"
        }

        val dnsList = linkProps?.dnsServers?.mapNotNull { it.hostAddress } ?: listOfNotNull(
            intToIp(dhcpInfo.dns1).takeIf { it != "0.0.0.0" },
            intToIp(dhcpInfo.dns2).takeIf { it != "0.0.0.0" }
        )

        val connected = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true || ipString != "0.0.0.0"

        return LocalNetworkInfo(
            ssid = cleanSsid,
            bssid = bssid.uppercase(Locale.US),
            localIp = ipString,
            cidrPrefix = cidr,
            netmask = netmask,
            subnetPrefix = prefix,
            broadcastIp = broadcastAddr,
            gatewayIp = gatewayString,
            dnsServers = dnsList,
            rssiDbm = wifiInfo.rssi,
            linkSpeedMbps = wifiInfo.linkSpeed,
            frequencyMhz = freq,
            bandLabel = bandLabel,
            channel = channel,
            isConnected = connected
        )
    }

    suspend fun scanFullSubnet(
        netInfo: LocalNetworkInfo,
        onProgress: (Float, String) -> Unit,
        onDeviceDiscovered: (NetworkDevice) -> Unit
    ) = withContext(Dispatchers.IO) {
        if (netInfo.localIp == "0.0.0.0") {
            onProgress(1f, "Aktif Wi-Fi veya yerel ağ bağlantısı bulunamadı.")
            return@withContext
        }

        onProgress(0.04f, "SSDP/UPnP ve mDNS/Bonjour çoklu yayın keşfi başlatılıyor...")
        val ssdpDevices = discoverSsdpDevices()
        val mdnsDevices = discoverMdnsDevices()
        val initialNeighborMacs = readNeighborMacTable()

        val targetIps = linkedSetOf<String>()
        if (netInfo.gatewayIp != "0.0.0.0") targetIps.add(netInfo.gatewayIp)
        if (netInfo.localIp != "0.0.0.0") targetIps.add(netInfo.localIp)
        for (hostPart in 1..254) {
            targetIps.add("${netInfo.subnetPrefix}.$hostPart")
        }

        val total = targetIps.size
        // Çekirdek ARP tablosu taşmasını (gc_thresh1=128) ve sahte RST yanıtlarını önlemek için dengeli eşzamanlılık
        val semaphore = Semaphore(24)
        var completed = 0

        coroutineScope {
            val jobs = targetIps.map { targetIp ->
                async {
                    semaphore.withPermit {
                        val device = probeSingleHost(
                            ip = targetIp,
                            gatewayIp = netInfo.gatewayIp,
                            localIp = netInfo.localIp,
                            gatewayBssid = netInfo.bssid,
                            arpMac = initialNeighborMacs[targetIp],
                            ssdpInfo = ssdpDevices[targetIp],
                            mdnsInfo = mdnsDevices[targetIp],
                            deepScan = false
                        ).first
                        completed++
                        if (completed % 10 == 0 || completed == total) {
                            onProgress(0.10f + (completed.toFloat() / total) * 0.90f, "Taranıyor: $targetIp ($completed/$total)")
                        }
                        if (device != null) {
                            onDeviceDiscovered(device)
                        }
                    }
                }
            }
            jobs.awaitAll()
        }
    }

    fun probeSingleHost(
        ip: String,
        gatewayIp: String,
        localIp: String,
        gatewayBssid: String,
        arpMac: String?,
        ssdpInfo: String?,
        mdnsInfo: String?,
        deepScan: Boolean
    ): Pair<NetworkDevice?, List<PortDetail>> {
        val isGateway = (ip == gatewayIp)
        val isSelf = (ip == localIp)
        val proofSteps = mutableListOf<String>()
        var reachable = false
        var bestRtt = -1L
        var detectedTtl = -1

        if (isSelf) {
            reachable = true
            bestRtt = 1
            detectedTtl = 64
            proofSteps.add("Yerel Wi-Fi Arayüzü (wlan0) doğrulandı (1 ms, TTL=64)")
        }

        if (!isSelf) {
            val icmp = systemIcmpPing(ip, timeoutSec = 1)
            if (icmp.reachable) {
                reachable = true
                bestRtt = icmp.rttMs
                detectedTtl = icmp.ttl
                val ttlHint = classifyTtlFamily(icmp.ttl)
                proofSteps.add("ICMP Echo Reply alındı (${icmp.rttMs} ms${if (icmp.ttl > 0) ", TTL=${icmp.ttl} -> $ttlHint" else ""})")
            }
        }

        // Yalnızca gerçek TCP SYN/ACK (başarılı bağlantı) kanıt sayılır; ECONNREFUSED/RST tek başına kanıt sayılmaz
        val quickProbePorts = listOf(80, 443, 22, 445, 135, 53, 8080, 554, 62078)
        for (port in quickProbePorts) {
            val t0 = System.currentTimeMillis()
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(ip, port), 160)
                    val rtt = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                    reachable = true
                    if (bestRtt < 0 || rtt < bestRtt) bestRtt = rtt
                    proofSteps.add("TCP Port $port SYN/ACK açık (${rtt} ms)")
                }
                break
            } catch (_: Exception) {
            }
        }

        if (!ssdpInfo.isNullOrBlank()) {
            reachable = true
            proofSteps.add("SSDP/UPnP Multicast paketi yakalandı ($ssdpInfo)")
        }
        if (!mdnsInfo.isNullOrBlank()) {
            reachable = true
            proofSteps.add("mDNS/Bonjour UDP 5353 yanıtı alındı ($mdnsInfo)")
        }

        // Komşuluk tablosundaki benzersiz MAC adresi (Proxy ARP çakışmaları hariç) fiziksel cihaz kanıtıdır
        val rawNeighborMac = arpMac ?: readNeighborMacTable()[ip]
        val validUniqueMac = rawNeighborMac?.takeIf { mac ->
            isGateway || !mac.equals(gatewayBssid, ignoreCase = true)
        }
        if (!isSelf && !isGateway && !validUniqueMac.isNullOrBlank()) {
            reachable = true
        }

        val netbiosName = if (reachable || isGateway) queryNetBiosName(ip) else ""
        if (netbiosName.isNotBlank()) {
            reachable = true
            proofSteps.add("NetBIOS UDP 137 adı çözüldü: $netbiosName")
        }

        if (!reachable && !isGateway) return Pair(null, emptyList())
        if (bestRtt < 0) bestRtt = 1

        val reverseDns = try {
            val host = InetAddress.getByName(ip).canonicalHostName
            if (host != ip) host else ""
        } catch (_: Exception) {
            ""
        }
        val finalHostname = listOfNotNull(
            mdnsInfo?.substringBefore(" ")?.takeIf { it.isNotBlank() },
            netbiosName.takeIf { it.isNotBlank() },
            reverseDns.takeIf { it.isNotBlank() }
        ).firstOrNull() ?: ""

        val scannedPorts = scanPortsAndBanners(ip, deepScan = deepScan)
        val portsSummary = scannedPorts.joinToString(",") { "${it.port}:${it.serviceName}" }
        val bannerText = scannedPorts.mapNotNull { it.banner.takeIf { b -> b.isNotBlank() } }.joinToString(" | ")
        scannedPorts.forEach { p ->
            proofSteps.add("Port ${p.port}/TCP (${p.serviceName}) açık [${p.latencyMs} ms] [${p.cweId}]${if (p.banner.isNotBlank()) " -> ${p.banner}" else ""}")
        }

        val mac = when {
            isGateway && gatewayBssid != "00:00:00:00:00:00" -> {
                proofSteps.add("Gateway BSSID eşleşmesi: $gatewayBssid")
                gatewayBssid
            }
            !validUniqueMac.isNullOrBlank() -> {
                proofSteps.add("Komşuluk Tablosu MAC kaydı: $validUniqueMac")
                validUniqueMac
            }
            else -> "Gizli (Android 10+ MAC Koruması)"
        }
        val vendor = resolveMacVendor(mac, "$mdnsInfo $ssdpInfo $bannerText $finalHostname")

        val (deviceType, osGuess, confidence) = fingerprintDevice(
            isGateway = isGateway,
            isSelf = isSelf,
            hostname = finalHostname,
            vendor = vendor,
            ssdpInfo = ssdpInfo,
            mdnsInfo = mdnsInfo,
            ports = scannedPorts,
            banner = bannerText,
            ttl = detectedTtl
        )

        val riskScore = calculateRiskScore(scannedPorts, isGateway, vendor)
        val timestampStr = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
        proofSteps.add("Doğrulama Zamanı: $timestampStr | Parmak İzi Güveni: %$confidence")

        val device = NetworkDevice(
            ipAddress = ip,
            macAddress = mac,
            vendor = vendor,
            hostname = finalHostname,
            deviceType = deviceType,
            osGuess = osGuess,
            ttlValue = detectedTtl,
            openPorts = portsSummary,
            bannerSummary = listOfNotNull(
                mdnsInfo?.let { "mDNS: $it" },
                ssdpInfo,
                bannerText.takeIf { it.isNotBlank() }
            ).joinToString(" • "),
            verificationProof = proofSteps.joinToString("\n• ", prefix = "• "),
            confidencePercent = confidence,
            riskScore = riskScore,
            trustStatus = if (isGateway || isSelf) TrustStatus.TRUSTED else TrustStatus.UNKNOWN,
            isOnline = true,
            latencyMs = bestRtt,
            lastSeen = System.currentTimeMillis()
        )
        return Pair(device, scannedPorts)
    }

    suspend fun deepScanAndVerifyDevice(
        device: NetworkDevice,
        netInfo: LocalNetworkInfo
    ): Pair<NetworkDevice, List<PortDetail>> = withContext(Dispatchers.IO) {
        val neighborMacs = readNeighborMacTable()
        val ssdp = discoverSsdpDevices()[device.ipAddress]
        val mdns = discoverMdnsDevices()[device.ipAddress]

        val (freshDevice, portDetails) = probeSingleHost(
            ip = device.ipAddress,
            gatewayIp = netInfo.gatewayIp,
            localIp = netInfo.localIp,
            gatewayBssid = netInfo.bssid,
            arpMac = neighborMacs[device.ipAddress],
            ssdpInfo = ssdp,
            mdnsInfo = mdns,
            deepScan = true
        )

        val base = freshDevice ?: device.copy(isOnline = false, lastSeen = System.currentTimeMillis())
        val merged = base.copy(
            id = device.id,
            customAlias = device.customAlias,
            notes = device.notes,
            trustStatus = device.trustStatus,
            baselinePorts = device.baselinePorts,
            macAddress = if (base.macAddress.startsWith("Gizli") && !device.macAddress.startsWith("Gizli")) device.macAddress else base.macAddress,
            vendor = if (base.vendor == "Bilinmeyen Üretici" && device.vendor != "Bilinmeyen Üretici") device.vendor else base.vendor
        )
        Pair(merged, portDetails)
    }

    suspend fun verifySinglePort(ip: String, port: Int): Result<PortDetail> = withContext(Dispatchers.IO) {
        val spec = commonPorts.find { it.port == port } ?: PortSpec(
            port, "TCP-$port", false, "Özel TCP servisi", "CWE-200", "Kullanılmıyorsa güvenlik duvarından kapatın."
        )
        val t0 = System.currentTimeMillis()
        try {
            if (port == 443 || port == 8443) {
                val certBanner = grabSslCertificateBanner(ip, port, 1200)
                    ?: return@withContext Result.failure(Exception("Port $port SSL el sıkışması başarısız veya kapalı."))
                val rtt = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                Result.success(
                    PortDetail(
                        port = port,
                        serviceName = spec.name,
                        banner = certBanner,
                        isHighRisk = spec.highRisk,
                        riskNote = spec.riskDescription,
                        cweId = spec.cweId,
                        remediation = spec.remediation,
                        latencyMs = rtt,
                        verifiedAt = System.currentTimeMillis()
                    )
                )
            } else {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(ip, port), 1200)
                    val rtt = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                    socket.soTimeout = 700
                    val banner = grabServiceBanner(socket, ip, port)
                    Result.success(
                        PortDetail(
                            port = port,
                            serviceName = spec.name,
                            banner = banner,
                            isHighRisk = spec.highRisk,
                            riskNote = spec.riskDescription,
                            cweId = spec.cweId,
                            remediation = spec.remediation,
                            latencyMs = rtt,
                            verifiedAt = System.currentTimeMillis()
                        )
                    )
                }
            }
        } catch (e: Exception) {
            Result.failure(Exception("Port $port kapalı veya erişilemiyor (${e.javaClass.simpleName})"))
        }
    }

    suspend fun auditGatewaySecurity(netInfo: LocalNetworkInfo): Result<String> = withContext(Dispatchers.IO) {
        val gw = netInfo.gatewayIp
        if (gw == "0.0.0.0") return@withContext Result.failure(Exception("Aktif bir ağ geçidi bulunamadı."))

        val adminPorts = listOf(21, 22, 23, 53, 80, 443, 1900, 5000, 8080, 8443)
        val openList = mutableListOf<String>()
        for (p in adminPorts) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(gw, p), 250)
                    openList.add("$p/TCP")
                }
            } catch (_: Exception) {
            }
        }
        val dnsAudit = auditDnsHijacking(gw, "example.com").getOrDefault("DNS testi yapılamadı")
        val sb = StringBuilder()
        sb.appendLine("=== ROUTER / GATEWAY DENETİM RAPORU ($gw) ===")
        sb.appendLine("BSSID / Bant : ${netInfo.bssid} | ${netInfo.bandLabel} (CH ${netInfo.channel})")
        sb.appendLine("Açık Yönetim Portları: ${openList.ifEmpty { listOf("Tespit Edilmedi") }.joinToString(", ")}")
        if ("23/TCP" in openList) sb.appendLine("[KRİTİK] Telnet (23) açık! Yönetim parolası düz metin olarak çalınabilir.")
        if ("80/TCP" in openList && "443/TCP" !in openList) sb.appendLine("[UYARI] Yalnızca şifresiz HTTP (80) yönetim paneli açık.")
        if ("5000/TCP" in openList) sb.appendLine("[BİLGİ] UPnP portu açık; zararlı yazılımlar otomatik port yönlendirebilir.")
        sb.appendLine("---")
        sb.append(dnsAudit)
        Result.success(sb.toString())
    }

    suspend fun scanCustomPortRange(ip: String, startPort: Int, endPort: Int): List<PortDetail> =
        withContext(Dispatchers.IO) {
            val safeStart = startPort.coerceIn(1, 65535)
            val safeEnd = endPort.coerceIn(safeStart, (safeStart + 2000).coerceAtMost(65535))
            val semaphore = Semaphore(32)
            val knownMap = commonPorts.associateBy { it.port }

            coroutineScope {
                (safeStart..safeEnd).map { port ->
                    async {
                        semaphore.withPermit {
                            val t0 = System.currentTimeMillis()
                            try {
                                Socket().use { socket ->
                                    socket.connect(InetSocketAddress(ip, port), 180)
                                    val rtt = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                                    socket.soTimeout = 350
                                    val banner = grabServiceBanner(socket, ip, port)
                                    val spec = knownMap[port]
                                    PortDetail(
                                        port = port,
                                        serviceName = spec?.name ?: "TCP-$port",
                                        banner = banner,
                                        isHighRisk = spec?.highRisk ?: false,
                                        riskNote = spec?.riskDescription ?: "Özel aralık taramasında açık tespit edildi",
                                        cweId = spec?.cweId ?: "CWE-200",
                                        remediation = spec?.remediation ?: "Kullanılmıyorsa servisi kapatın.",
                                        latencyMs = rtt
                                    )
                                }
                            } catch (_: Exception) {
                                null
                            }
                        }
                    }
                }.awaitAll().filterNotNull().sortedBy { it.port }
            }
        }

    suspend fun sendRawTcpProbe(ip: String, port: Int, payload: String?): Result<String> =
        withContext(Dispatchers.IO) {
            val t0 = System.currentTimeMillis()
            try {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(ip, port), 3000)
                    val connectMs = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                    socket.soTimeout = 2000
                    val out = socket.getOutputStream()
                    val msgToSend = if (!payload.isNullOrBlank()) {
                        payload.replace("\\r", "\r").replace("\\n", "\n") + "\r\n"
                    } else if (port in setOf(80, 8080, 8008)) {
                        "HEAD / HTTP/1.0\r\nHost: $ip\r\n\r\n"
                    } else {
                        "\r\n"
                    }
                    out.write(msgToSend.toByteArray(Charsets.UTF_8))
                    out.flush()

                    val buf = ByteArray(1024)
                    val bytesRead = try {
                        socket.getInputStream().read(buf)
                    } catch (_: Exception) {
                        -1
                    }
                    val response = if (bytesRead > 0) {
                        "[TCP Bağlantı: ${connectMs}ms | Alınan: $bytesRead bayt]\n" +
                                String(buf, 0, bytesRead, Charsets.UTF_8).trim()
                    } else {
                        "[TCP Bağlantı: ${connectMs}ms | ACK doğrulandı, sunucu ek veri göndermedi]"
                    }
                    Result.success(response)
                }
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    private fun scanPortsAndBanners(ip: String, deepScan: Boolean): List<PortDetail> {
        val targetList = if (deepScan) commonPorts else commonPorts.filter {
            it.port in setOf(21, 22, 23, 53, 80, 135, 139, 443, 445, 554, 1883, 3389, 5900, 8080, 62078)
        }
        val timeout = if (deepScan) 380 else 180
        val found = mutableListOf<PortDetail>()

        for (spec in targetList) {
            val t0 = System.currentTimeMillis()
            try {
                if (spec.port == 443 || spec.port == 8443) {
                    val certBanner = grabSslCertificateBanner(ip, spec.port, timeout)
                    if (certBanner != null) {
                        val rtt = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                        found.add(
                            PortDetail(
                                port = spec.port,
                                serviceName = spec.name,
                                banner = certBanner,
                                isHighRisk = spec.highRisk,
                                riskNote = spec.riskDescription,
                                cweId = spec.cweId,
                                remediation = spec.remediation,
                                latencyMs = rtt
                            )
                        )
                    }
                } else {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(ip, spec.port), timeout)
                        val rtt = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                        socket.soTimeout = 450
                        val banner = grabServiceBanner(socket, ip, spec.port)
                        found.add(
                            PortDetail(
                                port = spec.port,
                                serviceName = spec.name,
                                banner = banner,
                                isHighRisk = spec.highRisk,
                                riskNote = spec.riskDescription,
                                cweId = spec.cweId,
                                remediation = spec.remediation,
                                latencyMs = rtt
                            )
                        )
                    }
                }
            } catch (_: Exception) {
            }
        }
        return found
    }

    private fun grabServiceBanner(socket: Socket, ip: String, port: Int): String {
        return try {
            when (port) {
                80, 8080, 8008, 5000 -> {
                    val out = socket.getOutputStream()
                    val req = "GET / HTTP/1.0\r\nHost: $ip\r\nUser-Agent: Languard/3.0\r\n\r\n"
                    out.write(req.toByteArray())
                    out.flush()

                    val input = socket.getInputStream()
                    val buffer = ByteArray(3072)
                    val read = input.read(buffer)
                    if (read <= 0) return ""
                    val rawHttp = String(buffer, 0, read, Charsets.UTF_8)

                    val statusLine = rawHttp.lines().firstOrNull()?.trim()
                    val serverLine = rawHttp.lines()
                        .firstOrNull { it.startsWith("Server:", true) || it.startsWith("WWW-Authenticate:", true) }
                        ?.trim()

                    val titleMatch = Regex(
                        "<title[^>]*>(.*?)</title>",
                        setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
                    ).find(rawHttp)
                    val pageTitle = titleMatch?.groupValues?.getOrNull(1)
                        ?.replace(Regex("\\s+"), " ")
                        ?.trim()
                        ?.take(50)

                    listOfNotNull(
                        statusLine?.takeIf { it.startsWith("HTTP/") },
                        serverLine,
                        pageTitle?.takeIf { it.isNotBlank() }?.let { "Title: $it" }
                    ).joinToString(" | ")
                }
                21, 22, 23, 25, 110 -> {
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                    reader.readLine()?.trim()?.take(70) ?: ""
                }
                else -> ""
            }
        } catch (_: Exception) {
            ""
        }
    }

    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    private fun grabSslCertificateBanner(ip: String, port: Int, timeout: Int): String? {
        return try {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val sslCtx = SSLContext.getInstance("TLS")
            sslCtx.init(null, trustAll, SecureRandom())

            Socket().use { plainSocket ->
                plainSocket.connect(InetSocketAddress(ip, port), timeout)
                val sslSocket = sslCtx.socketFactory.createSocket(plainSocket, ip, port, true) as SSLSocket
                sslSocket.soTimeout = 550
                sslSocket.startHandshake()
                val cert = sslSocket.session.peerCertificates.firstOrNull() as? X509Certificate
                sslSocket.close()

                if (cert != null) {
                    val subject = cert.subjectX500Principal.name
                    val cn = subject.substringAfter("CN=", "").substringBefore(",").trim()
                    val org = subject.substringAfter("O=", "").substringBefore(",").trim()
                    val fp = sha256Bytes(cert.encoded).take(16)
                    listOfNotNull(
                        cn.takeIf { it.isNotBlank() }?.let { "SSL CN=$it" },
                        org.takeIf { it.isNotBlank() }?.let { "Org=$it" },
                        "SHA256=$fp.."
                    ).joinToString(", ")
                } else ""
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun discoverMdnsDevices(): Map<String, String> {
        val results = mutableMapOf<String, String>()
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 850
                val mdnsAddr = InetAddress.getByName("224.0.0.251")
                val queries = listOf(
                    buildDnsPtrQuery("_services._dns-sd._udp.local"),
                    buildDnsPtrQuery("_companion-link._tcp.local")
                )
                for (q in queries) {
                    socket.send(DatagramPacket(q, q.size, mdnsAddr, 5353))
                }

                val buf = ByteArray(2048)
                val end = System.currentTimeMillis() + 950
                while (System.currentTimeMillis() < end) {
                    val resp = DatagramPacket(buf, buf.size)
                    socket.receive(resp)
                    val senderIp = resp.address.hostAddress ?: continue
                    val readableTokens = extractPrintableLabels(resp.data, resp.length)
                    if (readableTokens.isNotBlank()) {
                        results[senderIp] = readableTokens.take(75)
                    }
                }
            }
        } catch (_: Exception) {
        }
        return results
    }

    private fun buildDnsPtrQuery(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in domain.split(".")) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write(byteArrayOf(0x00, 0x0C))
        out.write(byteArrayOf(0x00, 0x01))
        return out.toByteArray()
    }

    private fun extractPrintableLabels(data: ByteArray, length: Int): String {
        val sb = StringBuilder()
        val tokens = mutableListOf<String>()
        for (i in 12 until length) {
            val b = data[i].toInt() and 0xFF
            if (b in 32..126) {
                sb.append(b.toChar())
            } else {
                if (sb.length >= 4) {
                    val str = sb.toString()
                    if (!str.startsWith("_") && str != "local" && str != "udp" && str != "tcp") {
                        tokens.add(str)
                    }
                }
                sb.clear()
            }
        }
        return tokens.distinct().take(4).joinToString(" ")
    }

    private fun discoverSsdpDevices(): Map<String, String> {
        val results = mutableMapOf<String, String>()
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 850
                val msearch = (
                        "M-SEARCH * HTTP/1.1\r\n" +
                                "HOST: 239.255.255.250:1900\r\n" +
                                "MAN: \"ssdp:discover\"\r\n" +
                                "MX: 1\r\n" +
                                "ST: ssdp:all\r\n\r\n"
                        ).toByteArray()

                val packet = DatagramPacket(
                    msearch,
                    msearch.size,
                    InetAddress.getByName("239.255.255.250"),
                    1900
                )
                socket.send(packet)

                val buf = ByteArray(2048)
                val endTime = System.currentTimeMillis() + 900
                while (System.currentTimeMillis() < endTime) {
                    val resp = DatagramPacket(buf, buf.size)
                    socket.receive(resp)
                    val senderIp = resp.address.hostAddress ?: continue
                    val text = String(resp.data, 0, resp.length)
                    val serverLine = text.lines()
                        .firstOrNull { it.startsWith("SERVER:", ignoreCase = true) }
                        ?.substringAfter(":")?.trim()
                    if (!serverLine.isNullOrBlank()) {
                        results[senderIp] = "UPnP: $serverLine"
                    }
                }
            }
        } catch (_: Exception) {
        }
        return results
    }

    private fun queryNetBiosName(ip: String): String {
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 200
                val query = byteArrayOf(
                    0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21,
                    0x00, 0x01
                )
                val packet = DatagramPacket(query, query.size, InetAddress.getByName(ip), 137)
                socket.send(packet)

                val buf = ByteArray(1024)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                if (resp.length > 57) {
                    val rawName = String(resp.data, 57, 15, Charsets.US_ASCII).trim()
                    rawName.filter { it.isLetterOrDigit() || it == '-' || it == '_' }
                } else ""
            }
        } catch (_: Exception) {
            ""
        }
    }

    private fun classifyTtlFamily(ttl: Int): String = when {
        ttl in 1..64 -> "Unix / Linux / Android / Darwin (TTL≤64)"
        ttl in 65..128 -> "Windows TCP/IP Stack (TTL≤128)"
        ttl in 129..255 -> "Cisco / Ağ Altyapı Donanımı (TTL≤255)"
        else -> "Bilinmiyor"
    }

    private fun fingerprintDevice(
        isGateway: Boolean,
        isSelf: Boolean,
        hostname: String,
        vendor: String,
        ssdpInfo: String?,
        mdnsInfo: String?,
        ports: List<PortDetail>,
        banner: String,
        ttl: Int
    ): Triple<String, String, Int> {
        val portSet = ports.map { it.port }.toSet()
        val combined = "$hostname $vendor ${ssdpInfo ?: ""} ${mdnsInfo ?: ""} $banner".lowercase(Locale.US)

        if (isSelf) return Triple("Bu Cihaz (Denetçi)", "Android OS (Yerel Arayüz)", 100)
        if (isGateway) {
            val routerBrand = when {
                combined.contains("keenetic") -> "Keenetic RouterOS"
                combined.contains("tp-link") || combined.contains("archer") -> "TP-Link Firmware"
                combined.contains("asus") -> "ASUSWRT / Linux"
                combined.contains("zyxel") -> "ZyXEL ZyNOS"
                combined.contains("huawei") -> "Huawei VRP / Linux"
                combined.contains("mikrotik") -> "MikroTik RouterOS"
                else -> "RouterOS / Embedded Linux"
            }
            val conf = if (banner.isNotBlank() || !ssdpInfo.isNullOrBlank()) 95 else 85
            return Triple("Modem / Gateway Router", routerBrand, conf)
        }

        return when {
            62078 in portSet || 548 in portSet || combined.contains("apple") || combined.contains("iphone") || combined.contains("macbook") || combined.contains("airplay") ->
                Triple("Apple Cihazı (iPhone / Mac)", "iOS / macOS (Darwin)", 93)
            445 in portSet && ttl in 1..64 ->
                Triple("Linux Sunucu / NAS (Samba)", "Linux (SMB / TTL=$ttl)", 90)
            135 in portSet || 445 in portSet || 3389 in portSet || ttl in 65..128 || combined.contains("windows") || combined.contains("desktop-") || combined.contains("laptop-") ->
                Triple("Windows Bilgisayar", "Windows 10 / 11 (TTL=$ttl)", if (ttl in 65..128) 92 else 88)
            554 in portSet || combined.contains("hikvision") || combined.contains("dahua") || combined.contains("rtsp") ->
                Triple("IP Güvenlik Kamerası", "Embedded Linux (Kamera)", 94)
            8008 in portSet || combined.contains("chromecast") || combined.contains("bravia") || combined.contains("webos") || combined.contains("tizen") ->
                Triple("Akıllı TV / Medya Oynatıcı", "Android TV / Tizen / webOS", 88)
            1883 in portSet || combined.contains("espressif") || combined.contains("esp32") || combined.contains("raspberry") ->
                Triple("IoT / Gömülü Sistem", "FreeRTOS / Linux ARM", 88)
            22 in portSet && (80 in portSet || 443 in portSet) ->
                Triple("Linux Sunucu / Ağ Cihazı", "Linux (OpenSSH / Web)", 88)
            53 in portSet || ttl in 129..255 || combined.contains("tp-link") || combined.contains("asus") || combined.contains("keenetic") || combined.contains("zyxel") ->
                Triple("Access Point / Repeater", "Router Firmware", 85)
            combined.contains("samsung") || combined.contains("xiaomi") || combined.contains("redmi") ->
                Triple("Akıllı Telefon / Tablet", "Android OS", 84)
            ttl in 1..64 ->
                Triple("Mobil / Unix-Tabanlı İstemci", "Linux / Android / Darwin (TTL=$ttl)", 76)
            else -> Triple("Ağ İstemcisi", "Standart TCP/IP Cihazı", if (ports.isNotEmpty()) 72 else 60)
        }
    }

    private fun calculateRiskScore(ports: List<PortDetail>, isGateway: Boolean, vendor: String): Int {
        var score = 0
        for (p in ports) {
            score += when (p.port) {
                23 -> 45
                445 -> 35
                3389 -> 35
                554 -> 30
                21 -> 25
                5900 -> 30
                1883 -> 20
                3306 -> 25
                else -> 5
            }
        }
        if (isGateway && (23 in ports.map { it.port } || 21 in ports.map { it.port })) {
            score += 20
        }
        if (vendor == "Bilinmeyen Üretici" && !isGateway) {
            score += 10
        }
        return score.coerceIn(0, 100)
    }

    suspend fun auditDnsHijacking(gatewayIp: String, testDomain: String = "example.com"): Result<String> =
        withContext(Dispatchers.IO) {
            try {
                val t0 = System.currentTimeMillis()
                val localAnswers = queryRawDnsA(gatewayIp, testDomain)
                val localMs = System.currentTimeMillis() - t0

                val t1 = System.currentTimeMillis()
                val publicAnswers = queryRawDnsA("1.1.1.1", testDomain)
                val publicMs = System.currentTimeMillis() - t1

                val sb = StringBuilder()
                sb.appendLine("Doğrulama Alan Adı : $testDomain (UDP Port 53 Ham Paket)")
                sb.appendLine("Yerel Gateway ($gatewayIp) [${localMs}ms]: ${localAnswers.ifEmpty { listOf("Yanıt Yok") }.joinToString(", ")}")
                sb.appendLine("Referans DNS (1.1.1.1) [${publicMs}ms]: ${publicAnswers.ifEmpty { listOf("Yanıt Yok") }.joinToString(", ")}")

                val hasPrivateRedirect = localAnswers.any {
                    it.startsWith("192.168.") || it.startsWith("10.") || it.startsWith("172.")
                }
                when {
                    hasPrivateRedirect -> sb.append("KARAR: [KRİTİK] DNS Yönlendirmesi / Captive Portal veya MITM şüphesi!")
                    localAnswers.isNotEmpty() && publicAnswers.isNotEmpty() && localAnswers.intersect(publicAnswers.toSet()).isEmpty() ->
                        sb.append("KARAR: [UYARI] Yerel DNS ile genel DNS farklı IP döndürüyor (DNS Filtreleme / Spoofing olasılığı).")
                    else -> sb.append("KARAR: [DOĞRULANDI - TEMİZ] DNS çözümleme tutarlı, yerel zehirlenme tespit edilmedi.")
                }
                Result.success(sb.toString())
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    suspend fun resolveDnsRecords(domain: String): Result<List<String>> = withContext(Dispatchers.IO) {
        try {
            val clean = domain
                .removePrefix("https://")
                .removePrefix("http://")
                .substringBefore("/")
                .trim()

            if (clean.isBlank()) {
                return@withContext Result.failure(IllegalArgumentException("Lütfen geçerli bir alan adı girin."))
            }

            val dnsServers = listOf("1.1.1.1", "8.8.8.8")
            val results = mutableListOf<String>()
            val recordTypes = listOf(1, 28, 15, 2)

            for (qType in recordTypes) {
                var queried = false
                for (server in dnsServers) {
                    val t0 = System.currentTimeMillis()
                    val records = queryRawDnsRecord(server, clean, qType)
                    val elapsed = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                    if (records != null) {
                        queried = true
                        records.forEach { rec ->
                            results.add("$rec [${elapsed}ms • @$server]")
                        }
                        break
                    }
                }
                if (!queried && qType == 28) {
                    results.add("AAAA (IPv6) -> Sorgu zaman aşımına uğradı")
                }
            }

            if (results.none { it.startsWith("A (IPv4)") }) {
                results.add(0, "A (IPv4) -> Kayıt bulunamadı")
            }
            if (results.none { it.startsWith("AAAA (IPv6)") }) {
                val aIndex = results.indexOfLast { it.startsWith("A (IPv4)") }.coerceAtLeast(0)
                results.add(aIndex + 1, "AAAA (IPv6) -> Bu alan adı için IPv6 kaydı tanımlı değil (IPv4-only)")
            }

            Result.success(results)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun queryRawDnsA(dnsServerIp: String, domain: String): List<String> {
        val raw = queryRawDnsRecord(dnsServerIp, domain, 1) ?: return emptyList()
        return raw.mapNotNull { line ->
            Regex("A \\(IPv4\\) ->\\s*([0-9.]+)").find(line)?.groupValues?.getOrNull(1)
        }
    }

    private fun queryRawDnsRecord(dnsServerIp: String, domain: String, qType: Int): List<String>? {
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = 1800
                val out = ByteArrayOutputStream()
                val txId = (System.nanoTime() and 0xFFFF).toInt()
                out.write(byteArrayOf((txId shr 8).toByte(), (txId and 0xFF).toByte()))
                out.write(byteArrayOf(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))

                for (label in domain.split(".")) {
                    if (label.isEmpty()) continue
                    val b = label.toByteArray(Charsets.US_ASCII)
                    out.write(b.size)
                    out.write(b)
                }
                out.write(0x00)
                out.write(byteArrayOf((qType shr 8).toByte(), (qType and 0xFF).toByte()))
                out.write(byteArrayOf(0x00, 0x01))

                val query = out.toByteArray()
                socket.send(DatagramPacket(query, query.size, InetAddress.getByName(dnsServerIp), 53))

                val buf = ByteArray(1024)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)

                val data = resp.data
                val len = resp.length
                if (len < 12) return null

                val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
                val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)

                var offset = 12
                repeat(qdCount) {
                    offset = skipDnsName(data, offset, len) + 4
                    if (offset > len) return null
                }

                val parsedRecords = mutableListOf<String>()
                repeat(anCount) {
                    if (offset + 10 > len) return@repeat
                    offset = skipDnsName(data, offset, len)
                    if (offset + 10 > len) return@repeat

                    val type = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
                    val ttl = ((data[offset + 4].toInt() and 0xFF).toLong() shl 24) or
                            ((data[offset + 5].toInt() and 0xFF).toLong() shl 16) or
                            ((data[offset + 6].toInt() and 0xFF).toLong() shl 8) or
                            (data[offset + 7].toInt() and 0xFF).toLong()
                    val rdLen = ((data[offset + 8].toInt() and 0xFF) shl 8) or (data[offset + 9].toInt() and 0xFF)
                    val rdataStart = offset + 10

                    if (rdataStart + rdLen <= len) {
                        when {
                            type == 1 && rdLen == 4 -> {
                                val ip = InetAddress.getByAddress(data.copyOfRange(rdataStart, rdataStart + 4)).hostAddress
                                parsedRecords.add("A (IPv4) -> $ip (TTL: ${ttl}s)")
                            }
                            type == 28 && rdLen == 16 -> {
                                val ipv6 = InetAddress.getByAddress(data.copyOfRange(rdataStart, rdataStart + 16)).hostAddress
                                parsedRecords.add("AAAA (IPv6) -> $ipv6 (TTL: ${ttl}s)")
                            }
                            type == 5 -> {
                                val cname = readDnsName(data, rdataStart, len)
                                parsedRecords.add("CNAME -> $cname (TTL: ${ttl}s)")
                            }
                            type == 15 && rdLen > 2 -> {
                                val pref = ((data[rdataStart].toInt() and 0xFF) shl 8) or (data[rdataStart + 1].toInt() and 0xFF)
                                val mxHost = readDnsName(data, rdataStart + 2, len)
                                parsedRecords.add("MX ($pref) -> $mxHost (TTL: ${ttl}s)")
                            }
                            type == 2 -> {
                                val nsHost = readDnsName(data, rdataStart, len)
                                parsedRecords.add("NS -> $nsHost (TTL: ${ttl}s)")
                            }
                        }
                    }
                    offset = rdataStart + rdLen
                }
                parsedRecords
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun skipDnsName(data: ByteArray, startOffset: Int, maxLen: Int): Int {
        var pos = startOffset
        while (pos < maxLen) {
            val b = data[pos].toInt() and 0xFF
            if (b == 0) return pos + 1
            if ((b and 0xC0) == 0xC0) return pos + 2
            pos += b + 1
        }
        return pos
    }

    private fun readDnsName(data: ByteArray, startOffset: Int, maxLen: Int): String {
        val labels = mutableListOf<String>()
        var pos = startOffset
        var jumps = 0
        while (pos < maxLen && jumps < 10) {
            val b = data[pos].toInt() and 0xFF
            if (b == 0) break
            if ((b and 0xC0) == 0xC0) {
                if (pos + 1 >= maxLen) break
                val ptr = ((b and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                if (ptr >= maxLen) break
                pos = ptr
                jumps++
            } else {
                if (pos + 1 + b > maxLen) break
                labels.add(String(data, pos + 1, b, Charsets.US_ASCII))
                pos += b + 1
            }
        }
        return labels.joinToString(".")
    }

    suspend fun traceSingleHop(target: String, ttl: Int): String = withContext(Dispatchers.IO) {
        try {
            val process = ProcessBuilder("/system/bin/ping", "-c", "1", "-t", ttl.toString(), "-W", "1", target)
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            process.waitFor()

            val fromMatch = Regex("From\\s+([0-9a-zA-Z.:()-]+)").find(output)
            val timeMatch = Regex("time=([0-9.]+)\\s*ms").find(output)

            when {
                timeMatch != null -> {
                    val destIp = Regex("\\(([0-9.]+)\\)").find(output)?.groupValues?.getOrNull(1) ?: target
                    String.format(Locale.US, "%2d  %-18s  %s ms [HEDEF]", ttl, destIp, timeMatch.groupValues[1])
                }
                fromMatch != null -> {
                    String.format(Locale.US, "%2d  %-18s  TTL Aşıldı (Router Hop)", ttl, fromMatch.groupValues[1])
                }
                else -> String.format(Locale.US, "%2d  * * *               Zaman Aşımı", ttl)
            }
        } catch (e: Exception) {
            String.format(Locale.US, "%2d  Hata: %s", ttl, e.localizedMessage ?: "Bilinmiyor")
        }
    }

    fun calculateSubnetInfo(cidrInput: String): String {
        return try {
            val parts = cidrInput.trim().split("/")
            val ipParts = parts[0].split(".").map { it.toInt() }
            val prefix = parts.getOrNull(1)?.toInt()?.coerceIn(1, 30) ?: 24
            if (ipParts.size != 4 || ipParts.any { it !in 0..255 }) {
                return "Geçersiz IPv4 formatı. Örnek: subnet 192.168.1.45/24"
            }
            val ipInt = (ipParts[0] shl 24) or (ipParts[1] shl 16) or (ipParts[2] shl 8) or ipParts[3]
            val maskInt = (-1 shl (32 - prefix))
            val networkInt = ipInt and maskInt
            val broadcastInt = networkInt or maskInt.inv()
            val totalHosts = ((1L shl (32 - prefix)) - 2).coerceAtLeast(0)

            buildString {
                appendLine("CIDR Bloğu        : ${intBeToIp(networkInt)}/$prefix")
                appendLine("Alt Ağ Maskesi    : ${intBeToIp(maskInt)}")
                appendLine("Wildcard Maskesi  : ${intBeToIp(maskInt.inv())}")
                appendLine("Ağ Adresi         : ${intBeToIp(networkInt)}")
                appendLine("Broadcast Adresi  : ${intBeToIp(broadcastInt)}")
                appendLine("İlk Kullanılabilir: ${intBeToIp(networkInt + 1)}")
                appendLine("Son Kullanılabilir: ${intBeToIp(broadcastInt - 1)}")
                append("Toplam Host Sayısı: $totalHosts cihaz")
            }
        } catch (_: Exception) {
            "Kullanım: subnet <ip/cidr> (Örn: subnet 10.0.0.15/22)"
        }
    }

    private fun intBeToIp(v: Int): String =
        "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"

    suspend fun sendWakeOnLan(macAddress: String, broadcastIp: String = "255.255.255.255"): Result<String> =
        withContext(Dispatchers.IO) {
            try {
                val cleanMac = macAddress.replace(":", "").replace("-", "").trim()
                if (cleanMac.length != 12) {
                    return@withContext Result.failure(Exception("Geçersiz MAC formatı! Örnek: AA:BB:CC:DD:EE:FF"))
                }
                val targetBroadcast = if (broadcastIp == "0.0.0.0") "255.255.255.255" else broadcastIp
                val macBytes = ByteArray(6) { i ->
                    cleanMac.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
                val packetBytes = ByteArray(6 + 16 * macBytes.size)
                for (i in 0 until 6) packetBytes[i] = 0xFF.toByte()
                for (i in 6 until packetBytes.size step macBytes.size) {
                    System.arraycopy(macBytes, 0, packetBytes, i, macBytes.size)
                }

                DatagramSocket().use { socket ->
                    socket.broadcast = true
                    val packet = DatagramPacket(
                        packetBytes,
                        packetBytes.size,
                        InetAddress.getByName(targetBroadcast),
                        9
                    )
                    socket.send(packet)
                }
                val sha = sha256Bytes(packetBytes).take(16)
                Result.success("Magic Packet (102 bayt | SHA256: $sha..) -> $targetBroadcast:9 üzerinden $macAddress hedefine yayınlandı.")
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    suspend fun pingOnce(target: String, seq: Int): PingResult = withContext(Dispatchers.IO) {
        val icmp = systemIcmpPing(target, timeoutSec = 1)
        if (icmp.reachable) {
            return@withContext PingResult(
                sequence = seq,
                target = target,
                reachable = true,
                rttMs = icmp.rttMs,
                ttl = icmp.ttl,
                method = "ICMP"
            )
        }
        for (port in listOf(443, 80, 22)) {
            val t0 = System.currentTimeMillis()
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(target, port), 1000)
                }
                val rtt = (System.currentTimeMillis() - t0).coerceAtLeast(1)
                return@withContext PingResult(sequence = seq, target = target, reachable = true, rttMs = rtt, ttl = -1, method = "TCP:$port")
            } catch (_: Exception) {
            }
        }
        PingResult(sequence = seq, target = target, reachable = false, rttMs = -1, ttl = -1, method = "DROP")
    }

    private data class IcmpOutcome(val reachable: Boolean, val rttMs: Long, val ttl: Int)

    private fun systemIcmpPing(target: String, timeoutSec: Int = 1): IcmpOutcome {
        return try {
            val process = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", timeoutSec.toString(), target)
                .redirectErrorStream(true)
                .start()
            val output = process.inputStream.bufferedReader().use { it.readText() }
            val exitCode = process.waitFor()
            if (exitCode == 0) {
                val timeMatch = Regex("time=([0-9.]+)\\s*ms").find(output)
                val ttlMatch = Regex("ttl=([0-9]+)", RegexOption.IGNORE_CASE).find(output)
                val ms = timeMatch?.groupValues?.getOrNull(1)?.toDoubleOrNull()?.toLong()?.coerceAtLeast(1) ?: 1L
                val ttl = ttlMatch?.groupValues?.getOrNull(1)?.toIntOrNull() ?: -1
                IcmpOutcome(true, ms, ttl)
            } else {
                IcmpOutcome(false, -1L, -1)
            }
        } catch (_: Exception) {
            IcmpOutcome(false, -1L, -1)
        }
    }

    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    suspend fun auditWebAndSsl(rawInput: String): Result<WebAuditResult> = withContext(Dispatchers.IO) {
        val trimmed = rawInput.trim()
        if (trimmed.isBlank()) {
            return@withContext Result.failure(IllegalArgumentException("Lütfen geçerli bir URL veya yerel panel IP'si girin."))
        }

        val t0 = System.currentTimeMillis()
        try {
            val urlStr = if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
                trimmed
            } else {
                "https://$trimmed"
            }

            var hasUntrustedCert = false
            val url = URL(urlStr)
            var conn = url.openConnection() as HttpURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.requestMethod = "GET"

            try {
                conn.connect()
            } catch (_: SSLHandshakeException) {
                hasUntrustedCert = true
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                })
                val sc = SSLContext.getInstance("TLS")
                sc.init(null, trustAll, SecureRandom())
                conn = (url.openConnection() as HttpsURLConnection).apply {
                    sslSocketFactory = sc.socketFactory
                    hostnameVerifier = HostnameVerifier { _, _ -> true }
                    connectTimeout = 5000
                    readTimeout = 5000
                    requestMethod = "GET"
                }
                conn.connect()
            }

            val elapsed = (System.currentTimeMillis() - t0).coerceAtLeast(1)
            val code = conn.responseCode
            val server = conn.getHeaderField("Server") ?: "Gizli / Belirtilmemiş"
            val hsts = conn.getHeaderField("Strict-Transport-Security") != null
            val xFrame = conn.getHeaderField("X-Frame-Options") != null
            val csp = conn.getHeaderField("Content-Security-Policy") != null

            var issuer = "HTTP (SSL Yok)"
            var subject = "-"
            var certSha256 = "-"
            var validUntil = "-"
            if (conn is HttpsURLConnection) {
                val cert = conn.serverCertificates.firstOrNull() as? X509Certificate
                if (cert != null) {
                    issuer = cert.issuerX500Principal.name.substringAfter("CN=").substringBefore(",")
                    subject = cert.subjectX500Principal.name.substringAfter("CN=").substringBefore(",")
                    certSha256 = sha256Bytes(cert.encoded).chunked(2).take(12).joinToString(":")
                    val fmt = SimpleDateFormat("dd.MM.yyyy", Locale.getDefault())
                    validUntil = fmt.format(cert.notAfter)
                }
            }
            conn.disconnect()

            val findings = mutableListOf<String>()
            if (!urlStr.startsWith("https://")) findings.add("UYARI: Trafik şifresiz HTTP üzerinden akıyor.")
            if (hasUntrustedCert) findings.add("UYARI: Sertifika güvenilir bir kök otorite (CA) tarafından imzalanmamış (Self-Signed / Geçersiz Alan Adı).")
            if (!hsts) findings.add("Eksik Başlık: Strict-Transport-Security (HSTS) aktif değil.")
            if (!xFrame) findings.add("Eksik Başlık: X-Frame-Options (Clickjacking koruması) yok.")
            if (!csp) findings.add("Eksik Başlık: Content-Security-Policy (CSP) tanımlı değil.")
            if (findings.isEmpty()) findings.add("Temel HTTP güvenlik başlıkları ve sertifika zinciri sağlıklı.")

            Result.success(
                WebAuditResult(
                    targetUrl = urlStr,
                    statusCode = code,
                    serverHeader = server,
                    hasHsts = hsts,
                    hasXFrame = xFrame,
                    hasCsp = csp,
                    sslIssuer = issuer,
                    sslSubject = subject,
                    sslSha256 = certSha256,
                    sslValidUntil = validUntil,
                    responseTimeMs = elapsed,
                    findings = findings
                )
            )
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun sha256Text(text: String): String = sha256Bytes(text.toByteArray(Charsets.UTF_8))

    private fun sha256Bytes(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02X".format(it) }
    }

    private fun readNeighborMacTable(): Map<String, String> {
        val map = mutableMapOf<String, String>()
        try {
            val file = File("/proc/net/arp")
            if (file.exists() && file.canRead()) {
                file.readLines().drop(1).forEach { line ->
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size >= 4 && parts[3] != "00:00:00:00:00:00") {
                        map[parts[0]] = parts[3].uppercase(Locale.US)
                    }
                }
            }
        } catch (_: Exception) {
        }

        try {
            val proc = ProcessBuilder("/system/bin/ip", "neigh", "show")
                .redirectErrorStream(true)
                .start()
            val lines = proc.inputStream.bufferedReader().use { it.readLines() }
            proc.waitFor()
            val macRegex = Regex("([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
            for (line in lines) {
                if (line.contains("FAILED") || line.contains("INCOMPLETE")) continue
                val ipPart = line.substringBefore(" ").trim()
                val macMatch = macRegex.find(line)
                if (ipPart.contains(".") && macMatch != null && macMatch.value != "00:00:00:00:00:00") {
                    map.putIfAbsent(ipPart, macMatch.value.uppercase(Locale.US))
                }
            }
        } catch (_: Exception) {
        }
        return map
    }

    private fun resolveMacVendor(mac: String, fingerprintHints: String): String {
        if (mac.length >= 8) {
            val prefix = mac.take(8).uppercase(Locale.US)
            ouiVendors[prefix]?.let { return it }
        }
        val lower = fingerprintHints.lowercase(Locale.US)
        return when {
            lower.contains("apple") || lower.contains("iphone") || lower.contains("macbook") || lower.contains("airplay") -> "Apple, Inc. (mDNS/Servis)"
            lower.contains("tp-link") || lower.contains("archer") -> "TP-Link Technologies"
            lower.contains("keenetic") -> "Keenetic Ltd."
            lower.contains("asus") -> "ASUSTek Computer"
            lower.contains("zyxel") -> "ZyXEL Communications"
            lower.contains("hikvision") -> "Hikvision Digital"
            lower.contains("qnap") -> "QNAP Systems"
            lower.contains("synology") -> "Synology Inc."
            lower.contains("samsung") -> "Samsung Electronics"
            lower.contains("xiaomi") || lower.contains("redmi") -> "Xiaomi Communications"
            lower.contains("espressif") || lower.contains("esp32") -> "Espressif Systems"
            lower.contains("raspberry") -> "Raspberry Pi Foundation"
            else -> "Bilinmeyen Üretici"
        }
    }

    private fun intToIp(ipInt: Int): String {
        return "${ipInt and 0xff}.${ipInt shr 8 and 0xff}.${ipInt shr 16 and 0xff}.${ipInt shr 24 and 0xff}"
    }

    private data class InterfaceDetail(val ip: String, val cidr: Int, val netmask: String, val broadcast: String)

    private fun getInterfaceDetails(): InterfaceDetail {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList()
                ?: return InterfaceDetail("0.0.0.0", 24, "255.255.255.0", "192.168.1.255")
            for (intf in interfaces) {
                if (intf.isLoopback || !intf.isUp) continue
                for (addr in intf.interfaceAddresses) {
                    val inet = addr.address
                    if (inet is Inet4Address && !inet.isLoopbackAddress) {
                        val ip = inet.hostAddress ?: continue
                        val prefixLen = addr.networkPrefixLength.toInt().coerceIn(8, 30)
                        val mask = prefixToNetmask(prefixLen)
                        val bcast = addr.broadcast?.hostAddress ?: (ip.substringBeforeLast(".") + ".255")
                        return InterfaceDetail(ip, prefixLen, mask, bcast)
                    }
                }
            }
        } catch (_: Exception) {
        }
        return InterfaceDetail("0.0.0.0", 24, "255.255.255.0", "192.168.1.255")
    }

    private fun prefixToNetmask(prefix: Int): String {
        val mask = (-1L shl (32 - prefix)) and 0xFFFFFFFFL
        return "${(mask shr 24) and 0xFF}.${(mask shr 16) and 0xFF}.${(mask shr 8) and 0xFF}.${mask and 0xFF}"
    }

    private fun frequencyToChannel(freq: Int): Int = when {
        freq == 2484 -> 14
        freq in 2412..2472 -> (freq - 2407) / 5
        freq in 5180..5825 -> (freq - 5000) / 5
        else -> 1
    }
}
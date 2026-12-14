package com.kayacan.languard.model

enum class TrustStatus(val label: String) {
    TRUSTED("Güvenilir"),
    UNKNOWN("Tanımsız / Yeni"),
    SUSPICIOUS("Şüpheli / Riskli")
}

data class LocalNetworkInfo(
    val ssid: String = "Bağlı Ağ Yok",
    val bssid: String = "00:00:00:00:00:00",
    val localIp: String = "0.0.0.0",
    val cidrPrefix: Int = 24,
    val netmask: String = "255.255.255.0",
    val subnetPrefix: String = "192.168.1",
    val broadcastIp: String = "192.168.1.255",
    val gatewayIp: String = "192.168.1.1",
    val dnsServers: List<String> = emptyList(),
    val rssiDbm: Int = -50,
    val linkSpeedMbps: Int = 0,
    val frequencyMhz: Int = 2412,
    val bandLabel: String = "2.4 GHz",
    val channel: Int = 1,
    val isConnected: Boolean = false
)

data class PortDetail(
    val port: Int,
    val serviceName: String,
    val banner: String,
    val isHighRisk: Boolean,
    val riskNote: String,
    val cweId: String = "CWE-200",
    val remediation: String = "Gereksizse servisi güvenlik duvarından kapatın.",
    val latencyMs: Long = 0,
    val verifiedAt: Long = System.currentTimeMillis()
)

data class NetworkDevice(
    val id: Int = 0,
    val ipAddress: String,
    val macAddress: String = "Gizli (Android 10+ MAC Koruması)",
    val vendor: String = "Bilinmeyen Üretici",
    val hostname: String = "",
    val deviceType: String = "Ağ Cihazı",
    val osGuess: String = "Tespit Edilemedi",
    val ttlValue: Int = -1,
    val openPorts: String = "",
    val baselinePorts: String = "",
    val bannerSummary: String = "",
    val verificationProof: String = "",
    val confidencePercent: Int = 50,
    val riskScore: Int = 0,
    val trustStatus: TrustStatus = TrustStatus.UNKNOWN,
    val customAlias: String = "",
    val notes: String = "",
    val isOnline: Boolean = true,
    val latencyMs: Long = -1,
    val lastSeen: Long = System.currentTimeMillis()
)

data class SecurityAlert(
    val id: Int = 0,
    val title: String,
    val description: String,
    val severity: String, // "KRİTİK", "ORTA", "BİLGİ"
    val targetIp: String,
    val isResolved: Boolean = false,
    val occurrenceCount: Int = 1,
    val timestamp: Long = System.currentTimeMillis()
)

data class SignalSample(
    val id: Int = 0,
    val roomName: String,
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val channel: Int,
    val bandLabel: String,
    val speedMbps: Int,
    val timestamp: Long = System.currentTimeMillis()
)

data class PingResult(
    val sequence: Int,
    val target: String,
    val reachable: Boolean,
    val rttMs: Long,
    val ttl: Int = -1,
    val method: String = "ICMP"
)

data class WebAuditResult(
    val targetUrl: String,
    val statusCode: Int,
    val serverHeader: String,
    val hasHsts: Boolean,
    val hasXFrame: Boolean,
    val hasCsp: Boolean,
    val sslIssuer: String,
    val sslSubject: String,
    val sslSha256: String,
    val sslValidUntil: String,
    val responseTimeMs: Long,
    val findings: List<String>
)
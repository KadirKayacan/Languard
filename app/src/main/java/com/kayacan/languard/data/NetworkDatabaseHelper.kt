package com.kayacan.languard.data

import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.kayacan.languard.model.NetworkDevice
import com.kayacan.languard.model.SecurityAlert
import com.kayacan.languard.model.SignalSample
import com.kayacan.languard.model.TrustStatus

data class UpsertOutcome(
    val device: NetworkDevice,
    val isNewlyDiscovered: Boolean,
    val newlyOpenedPorts: List<String>
)

class NetworkDatabaseHelper(context: Context) :
    SQLiteOpenHelper(context.applicationContext, "languard_enterprise_v3.db", null, 1) {

    companion object {
        private const val BASELINE_UNSET = "__UNSET__"
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ipAddress TEXT NOT NULL UNIQUE,
                macAddress TEXT NOT NULL,
                vendor TEXT NOT NULL,
                hostname TEXT NOT NULL,
                deviceType TEXT NOT NULL,
                osGuess TEXT NOT NULL,
                ttlValue INTEGER NOT NULL DEFAULT -1,
                openPorts TEXT NOT NULL,
                baselinePorts TEXT NOT NULL DEFAULT '$BASELINE_UNSET',
                bannerSummary TEXT NOT NULL,
                verificationProof TEXT NOT NULL DEFAULT '',
                confidencePercent INTEGER NOT NULL DEFAULT 50,
                riskScore INTEGER NOT NULL DEFAULT 0,
                trustStatus TEXT NOT NULL DEFAULT 'UNKNOWN',
                customAlias TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                latencyMs INTEGER NOT NULL DEFAULT -1,
                lastSeen INTEGER NOT NULL
            )
            """.trimIndent()
        )

        db.execSQL(
            """
            CREATE TABLE security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                targetIp TEXT NOT NULL,
                isResolved INTEGER NOT NULL DEFAULT 0,
                occurrenceCount INTEGER NOT NULL DEFAULT 1,
                timestamp INTEGER NOT NULL
            )
            """.trimIndent()
        )

        db.execSQL(
            """
            CREATE TABLE signal_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                roomName TEXT NOT NULL,
                ssid TEXT NOT NULL,
                bssid TEXT NOT NULL DEFAULT '',
                rssiDbm INTEGER NOT NULL,
                channel INTEGER NOT NULL,
                bandLabel TEXT NOT NULL DEFAULT '2.4 GHz',
                speedMbps INTEGER NOT NULL,
                timestamp INTEGER NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        db.execSQL("DROP TABLE IF EXISTS devices")
        db.execSQL("DROP TABLE IF EXISTS security_alerts")
        db.execSQL("DROP TABLE IF EXISTS signal_samples")
        onCreate(db)
    }

    fun upsertScannedDevice(scanned: NetworkDevice): UpsertOutcome {
        val existing = getDeviceByIp(scanned.ipAddress)
        val db = writableDatabase

        if (existing == null) {
            val values = ContentValues().apply {
                put("ipAddress", scanned.ipAddress)
                put("macAddress", scanned.macAddress)
                put("vendor", scanned.vendor)
                put("hostname", scanned.hostname)
                put("deviceType", scanned.deviceType)
                put("osGuess", scanned.osGuess)
                put("ttlValue", scanned.ttlValue)
                put("openPorts", scanned.openPorts)
                put("baselinePorts", BASELINE_UNSET)
                put("bannerSummary", scanned.bannerSummary)
                put("verificationProof", scanned.verificationProof)
                put("confidencePercent", scanned.confidencePercent)
                put("riskScore", scanned.riskScore)
                put("trustStatus", scanned.trustStatus.name)
                put("customAlias", scanned.customAlias)
                put("notes", scanned.notes)
                put("latencyMs", scanned.latencyMs)
                put("lastSeen", scanned.lastSeen)
            }
            val newId = db.insert("devices", null, values).toInt()
            return UpsertOutcome(
                device = scanned.copy(id = newId, baselinePorts = "", isOnline = true),
                isNewlyDiscovered = true,
                newlyOpenedPorts = emptyList()
            )
        } else {
            val mergedMac = if (scanned.macAddress.startsWith("Gizli") && !existing.macAddress.startsWith("Gizli")) {
                existing.macAddress
            } else scanned.macAddress

            val mergedVendor = when {
                scanned.vendor == "Bilinmeyen Üretici" && existing.vendor != "Bilinmeyen Üretici" -> existing.vendor
                !existing.vendor.contains("(mDNS") && scanned.vendor.contains("(mDNS") -> existing.vendor
                else -> scanned.vendor
            }

            val mergedHost = scanned.hostname.ifBlank { existing.hostname }
            val mergedPorts = scanned.openPorts.ifBlank { existing.openPorts }
            val mergedBanner = scanned.bannerSummary.ifBlank { existing.bannerSummary }
            val mergedProof = scanned.verificationProof.ifBlank { existing.verificationProof }
            val mergedTtl = if (scanned.ttlValue > 0) scanned.ttlValue else existing.ttlValue
            val mergedConfidence = maxOf(scanned.confidencePercent, existing.confidencePercent)
            val mergedOs = if (scanned.osGuess == "Tespit Edilemedi") existing.osGuess else scanned.osGuess
            val mergedType = if (scanned.deviceType == "Ağ Cihazı") existing.deviceType else scanned.deviceType
            val mergedRisk = maxOf(scanned.riskScore, existing.riskScore)

            // Baseline port sapması (Drift) analizi (0 port mühürlenmiş cihazlar dahil)
            val isBaselineSealed = existing.baselinePorts != BASELINE_UNSET
            val driftPorts = if (isBaselineSealed && scanned.openPorts.isNotBlank()) {
                val baseSet = existing.baselinePorts.split(",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
                val currentSet = scanned.openPorts.split(",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
                (currentSet - baseSet).toList()
            } else emptyList()

            val values = ContentValues().apply {
                put("macAddress", mergedMac)
                put("vendor", mergedVendor)
                put("hostname", mergedHost)
                put("deviceType", mergedType)
                put("osGuess", mergedOs)
                put("ttlValue", mergedTtl)
                put("openPorts", mergedPorts)
                put("bannerSummary", mergedBanner)
                put("verificationProof", mergedProof)
                put("confidencePercent", mergedConfidence)
                put("riskScore", mergedRisk)
                put("latencyMs", scanned.latencyMs)
                put("lastSeen", System.currentTimeMillis())
            }
            db.update("devices", values, "id = ?", arrayOf(existing.id.toString()))

            val cleanBaseline = if (existing.baselinePorts == BASELINE_UNSET) "" else existing.baselinePorts
            return UpsertOutcome(
                device = existing.copy(
                    macAddress = mergedMac,
                    vendor = mergedVendor,
                    hostname = mergedHost,
                    deviceType = mergedType,
                    osGuess = mergedOs,
                    ttlValue = mergedTtl,
                    openPorts = mergedPorts,
                    baselinePorts = cleanBaseline,
                    bannerSummary = mergedBanner,
                    verificationProof = mergedProof,
                    confidencePercent = mergedConfidence,
                    riskScore = mergedRisk,
                    latencyMs = scanned.latencyMs,
                    isOnline = true,
                    lastSeen = System.currentTimeMillis()
                ),
                isNewlyDiscovered = false,
                newlyOpenedPorts = driftPorts
            )
        }
    }

    fun captureAllAsBaseline(): Int {
        val devices = getAllDevices()
        val db = writableDatabase
        for (d in devices) {
            val values = ContentValues().apply {
                put("baselinePorts", d.openPorts)
            }
            db.update("devices", values, "id = ?", arrayOf(d.id.toString()))
        }
        return devices.size
    }

    fun getDeviceByIp(ip: String): NetworkDevice? {
        val cursor = readableDatabase.rawQuery("SELECT * FROM devices WHERE ipAddress = ?", arrayOf(ip))
        cursor.use {
            if (it.moveToFirst()) return parseDevice(it)
        }
        return null
    }

    fun getAllDevices(): List<NetworkDevice> {
        val list = mutableListOf<NetworkDevice>()
        val cursor = readableDatabase.rawQuery("SELECT * FROM devices ORDER BY lastSeen DESC", null)
        cursor.use {
            while (it.moveToNext()) list.add(parseDevice(it))
        }
        return list
    }

    fun updateFullDevice(device: NetworkDevice) {
        val values = ContentValues().apply {
            put("macAddress", device.macAddress)
            put("vendor", device.vendor)
            put("hostname", device.hostname)
            put("deviceType", device.deviceType)
            put("osGuess", device.osGuess)
            put("ttlValue", device.ttlValue)
            put("openPorts", device.openPorts)
            put("bannerSummary", device.bannerSummary)
            put("verificationProof", device.verificationProof)
            put("confidencePercent", device.confidencePercent)
            put("riskScore", device.riskScore)
            put("trustStatus", device.trustStatus.name)
            put("customAlias", device.customAlias)
            put("notes", device.notes)
            put("latencyMs", device.latencyMs)
            put("lastSeen", device.lastSeen)
        }
        writableDatabase.update("devices", values, "id = ?", arrayOf(device.id.toString()))
    }

    fun updateDeviceMetadata(
        deviceId: Int,
        alias: String,
        trustStatus: TrustStatus,
        notes: String
    ) {
        val db = writableDatabase
        val values = ContentValues().apply {
            put("customAlias", alias)
            put("trustStatus", trustStatus.name)
            put("notes", notes)
        }
        db.update("devices", values, "id = ?", arrayOf(deviceId.toString()))

        if (trustStatus == TrustStatus.TRUSTED) {
            val cursor = readableDatabase.rawQuery("SELECT ipAddress FROM devices WHERE id = ?", arrayOf(deviceId.toString()))
            var targetIp: String? = null
            cursor.use { if (it.moveToFirst()) targetIp = it.getString(0) }
            if (targetIp != null) {
                val resolveValues = ContentValues().apply { put("isResolved", 1) }
                db.update(
                    "security_alerts",
                    resolveValues,
                    "targetIp = ? AND title LIKE ?",
                    arrayOf(targetIp, "%Tanımsız%")
                )
            }
        }
    }

    fun deleteDevice(deviceId: Int) {
        writableDatabase.delete("devices", "id = ?", arrayOf(deviceId.toString()))
    }

    fun clearAllDevices() {
        writableDatabase.delete("devices", null, null)
    }

    fun upsertAlert(alert: SecurityAlert) {
        val db = writableDatabase
        val cursor = readableDatabase.rawQuery(
            "SELECT id, occurrenceCount FROM security_alerts WHERE targetIp = ? AND title = ?",
            arrayOf(alert.targetIp, alert.title)
        )
        var existingId: Int? = null
        var count = 1
        cursor.use {
            if (it.moveToFirst()) {
                existingId = it.getInt(0)
                count = it.getInt(1) + 1
            }
        }

        if (existingId != null) {
            val values = ContentValues().apply {
                put("description", alert.description)
                put("severity", alert.severity)
                put("occurrenceCount", count)
                put("timestamp", System.currentTimeMillis())
            }
            db.update("security_alerts", values, "id = ?", arrayOf(existingId.toString()))
        } else {
            val values = ContentValues().apply {
                put("title", alert.title)
                put("description", alert.description)
                put("severity", alert.severity)
                put("targetIp", alert.targetIp)
                put("isResolved", if (alert.isResolved) 1 else 0)
                put("occurrenceCount", 1)
                put("timestamp", alert.timestamp)
            }
            db.insert("security_alerts", null, values)
        }
    }

    fun toggleAlertResolved(alertId: Int, resolved: Boolean) {
        val values = ContentValues().apply { put("isResolved", if (resolved) 1 else 0) }
        writableDatabase.update("security_alerts", values, "id = ?", arrayOf(alertId.toString()))
    }

    fun getAllAlerts(): List<SecurityAlert> {
        val list = mutableListOf<SecurityAlert>()
        val cursor = readableDatabase.rawQuery(
            "SELECT * FROM security_alerts ORDER BY isResolved ASC, timestamp DESC LIMIT 100",
            null
        )
        cursor.use {
            while (it.moveToNext()) {
                list.add(
                    SecurityAlert(
                        id = it.getInt(it.getColumnIndexOrThrow("id")),
                        title = it.getString(it.getColumnIndexOrThrow("title")),
                        description = it.getString(it.getColumnIndexOrThrow("description")),
                        severity = it.getString(it.getColumnIndexOrThrow("severity")),
                        targetIp = it.getString(it.getColumnIndexOrThrow("targetIp")),
                        isResolved = it.getInt(it.getColumnIndexOrThrow("isResolved")) == 1,
                        occurrenceCount = it.getInt(it.getColumnIndexOrThrow("occurrenceCount")),
                        timestamp = it.getLong(it.getColumnIndexOrThrow("timestamp"))
                    )
                )
            }
        }
        return list
    }

    fun clearAlerts() {
        writableDatabase.delete("security_alerts", null, null)
    }

    fun insertSignalSample(sample: SignalSample) {
        val values = ContentValues().apply {
            put("roomName", sample.roomName)
            put("ssid", sample.ssid)
            put("bssid", sample.bssid)
            put("rssiDbm", sample.rssiDbm)
            put("channel", sample.channel)
            put("bandLabel", sample.bandLabel)
            put("speedMbps", sample.speedMbps)
            put("timestamp", sample.timestamp)
        }
        writableDatabase.insert("signal_samples", null, values)
    }

    fun getAllSignalSamples(): List<SignalSample> {
        val list = mutableListOf<SignalSample>()
        val cursor = readableDatabase.rawQuery("SELECT * FROM signal_samples ORDER BY timestamp DESC", null)
        cursor.use {
            while (it.moveToNext()) {
                list.add(
                    SignalSample(
                        id = it.getInt(it.getColumnIndexOrThrow("id")),
                        roomName = it.getString(it.getColumnIndexOrThrow("roomName")),
                        ssid = it.getString(it.getColumnIndexOrThrow("ssid")),
                        bssid = it.getString(it.getColumnIndexOrThrow("bssid")),
                        rssiDbm = it.getInt(it.getColumnIndexOrThrow("rssiDbm")),
                        channel = it.getInt(it.getColumnIndexOrThrow("channel")),
                        bandLabel = it.getString(it.getColumnIndexOrThrow("bandLabel")),
                        speedMbps = it.getInt(it.getColumnIndexOrThrow("speedMbps")),
                        timestamp = it.getLong(it.getColumnIndexOrThrow("timestamp"))
                    )
                )
            }
        }
        return list
    }

    fun deleteSignalSample(id: Int) {
        writableDatabase.delete("signal_samples", "id = ?", arrayOf(id.toString()))
    }

    private fun parseDevice(it: Cursor): NetworkDevice {
        val statusStr = it.getString(it.getColumnIndexOrThrow("trustStatus"))
        val status = runCatching { TrustStatus.valueOf(statusStr) }.getOrDefault(TrustStatus.UNKNOWN)
        val rawBaseline = it.getString(it.getColumnIndexOrThrow("baselinePorts"))
        return NetworkDevice(
            id = it.getInt(it.getColumnIndexOrThrow("id")),
            ipAddress = it.getString(it.getColumnIndexOrThrow("ipAddress")),
            macAddress = it.getString(it.getColumnIndexOrThrow("macAddress")),
            vendor = it.getString(it.getColumnIndexOrThrow("vendor")),
            hostname = it.getString(it.getColumnIndexOrThrow("hostname")),
            deviceType = it.getString(it.getColumnIndexOrThrow("deviceType")),
            osGuess = it.getString(it.getColumnIndexOrThrow("osGuess")),
            ttlValue = it.getInt(it.getColumnIndexOrThrow("ttlValue")),
            openPorts = it.getString(it.getColumnIndexOrThrow("openPorts")),
            baselinePorts = if (rawBaseline == BASELINE_UNSET) "" else rawBaseline,
            bannerSummary = it.getString(it.getColumnIndexOrThrow("bannerSummary")),
            verificationProof = it.getString(it.getColumnIndexOrThrow("verificationProof")),
            confidencePercent = it.getInt(it.getColumnIndexOrThrow("confidencePercent")),
            riskScore = it.getInt(it.getColumnIndexOrThrow("riskScore")),
            trustStatus = status,
            customAlias = it.getString(it.getColumnIndexOrThrow("customAlias")),
            notes = it.getString(it.getColumnIndexOrThrow("notes")),
            isOnline = false,
            latencyMs = it.getLong(it.getColumnIndexOrThrow("latencyMs")),
            lastSeen = it.getLong(it.getColumnIndexOrThrow("lastSeen"))
        )
    }
}
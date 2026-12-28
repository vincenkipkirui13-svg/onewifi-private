package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Retrieves the authenticated home gateway's peer reconciliation queue.
 *
 * Queue records are untrusted coordination data. The foreground service
 * reinstalls already-active assignments after process restarts and completes
 * a signed one-time receipt only for newly pending assignments.
 */
class GatewayPeerSyncApi {
    suspend fun fetchPendingPeers(
        serviceBaseUrl: String,
        deviceCredential: String
    ): GatewayPeerQueue = withContext(Dispatchers.IO) {
        require(serviceBaseUrl.startsWith("https://", ignoreCase = true)) {
            "ONEWIFI peer sync requires HTTPS."
        }
        require(deviceCredential.length in 40..128) {
            "Stored device credential is invalid."
        }

        val endpoint = serviceBaseUrl.trimEnd('/') + "/api/devices/gateway-peers"
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15_000
            readTimeout = 15_000
            setRequestProperty("Authorization", "Bearer $deviceCredential")
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Cache-Control", "no-store")
        }

        try {
            val statusCode = connection.responseCode
            val stream = if (statusCode in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val response = try { JSONObject(responseText) } catch (_: Exception) { JSONObject() }
            if (statusCode !in 200..299) {
                throw EnrollmentException(
                    statusCode,
                    response.optString("error").ifBlank { "Could not retrieve pending peer requests." }
                )
            }

            parseQueueResponse(responseText)
        } finally {
            connection.disconnect()
        }
    }
    // Kept internal so JVM tests can validate untrusted queue payloads directly.
    internal fun parseQueueResponse(responseText: String): GatewayPeerQueue {
        val response = try {
            JsonParser.parseString(responseText).takeIf { it.isJsonObject }?.asJsonObject
        } catch (_: Exception) {
            null
        } ?: JsonObject()

        var rejectedCount = 0
        fun field(item: JsonObject, name: String): String =
            try { item.get(name)?.takeIf { it.isJsonPrimitive }?.asString.orEmpty() }
            catch (_: Exception) { "" }

        val peers = buildList {
            val array = response.getAsJsonArray("peers")
            if (array != null) for (element in array) {
                if (!element.isJsonObject) continue
                val item = element.asJsonObject
                val assignmentId = field(item, "assignment_id")
                val deviceId = field(item, "device_id")
                val name = field(item, "device_name")
                val publicKey = field(item, "public_key")
                val address = field(item, "assigned_address")
                val assignmentStatus = field(item, "assignment_status")
                val validId = assignmentId.matches(Regex("^[0-9a-fA-F-]{36}$")) &&
                    deviceId.matches(Regex("^[0-9a-fA-F-]{36}$"))
                val validName = name.isNotBlank() && name.length <= 64
                val validKey = isCanonicalWireGuardPublicKey(publicKey)
                val validAddress = isReservedPeerAddress(address)
                val validStatus = assignmentStatus == "pending_gateway_installation" || assignmentStatus == "active"
                if (!validId || !validName || !validKey || !validAddress || !validStatus) {
                    rejectedCount += 1
                    continue
                }
                add(GatewayPendingPeer(assignmentId, deviceId, name, publicKey, address, assignmentStatus))
            }
        }
        val revokedPeers = buildList {
            val array = response.getAsJsonArray("revokedPeers")
            if (array != null) for (element in array) {
                if (!element.isJsonObject) continue
                val item = element.asJsonObject
                val assignmentId = field(item, "assignment_id")
                val deviceId = field(item, "device_id")
                val publicKey = field(item, "public_key")
                val validIds = assignmentId.matches(Regex("^[0-9a-fA-F-]{36}$")) &&
                    deviceId.matches(Regex("^[0-9a-fA-F-]{36}$"))
                if (!validIds || !isCanonicalWireGuardPublicKey(publicKey)) {
                    rejectedCount += 1
                    continue
                }
                add(GatewayRevokedPeer(assignmentId, deviceId, publicKey))
            }
        }
        return GatewayPeerQueue(peers, revokedPeers, vpnReady = false, rejectedCount = rejectedCount)
    }

    private fun isCanonicalWireGuardPublicKey(value: String): Boolean {
        if (value.length != 44 || !value.endsWith("=")) return false
        val decoded = try { java.util.Base64.getDecoder().decode(value) }
        catch (_: IllegalArgumentException) { return false }
        return decoded.size == 32 &&
            java.util.Base64.getEncoder().encodeToString(decoded) == value &&
            decoded.any { it.toInt() != 0 }
    }

    private fun isReservedPeerAddress(value: String): Boolean {
        val parts = value.removeSuffix("/32").split(".")
        if (!value.endsWith("/32") || parts.size != 4) return false
        if (parts[0] != "10" || parts[1] != "77" || parts[2] != "0") return false
        val host = parts[3].toIntOrNull() ?: return false
        return parts[3] == host.toString() && host in 2..254
    }

}

data class GatewayPeerQueue(
    val peers: List<GatewayPendingPeer>,
    val revokedPeers: List<GatewayRevokedPeer> = emptyList(),
    val vpnReady: Boolean,
    val rejectedCount: Int
)

data class GatewayPendingPeer(
    val assignmentId: String,
    val deviceId: String,
    val deviceName: String,
    val publicKey: String,
    val assignedAddress: String,
    val assignmentStatus: String
)


data class GatewayRevokedPeer(
    val assignmentId: String,
    val deviceId: String,
    val publicKey: String
)

package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Retrieves the authenticated home gateway's pending peer queue.
 *
 * This is coordination only: receiving a peer record does not install a
 * WireGuard peer. The caller must not acknowledge installation until a
 * real gateway-side WireGuard server adapter confirms that operation.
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

            val array = response.optJSONArray("peers") ?: JSONArray()
            var rejectedCount = 0
            val peers = buildList {
                for (index in 0 until array.length()) {
                    val item = array.optJSONObject(index) ?: continue
                    val assignmentId = item.optString("assignment_id")
                    val deviceId = item.optString("device_id")
                    val name = item.optString("device_name")
                    val publicKey = item.optString("public_key")
                    val address = item.optString("assigned_address")
                    val validId = assignmentId.matches(Regex("^[0-9a-fA-F-]{36}$")) &&
                        deviceId.matches(Regex("^[0-9a-fA-F-]{36}$"))
                    val validName = name.isNotBlank() && name.length <= 64
                    val validKey = isCanonicalWireGuardPublicKey(publicKey)
                    val validAddress = isReservedPeerAddress(address)
                    if (!validId || !validName || !validKey || !validAddress) {
                        rejectedCount += 1
                        continue
                    }
                    add(
                        GatewayPendingPeer(
                            assignmentId = assignmentId,
                            deviceId = deviceId,
                            deviceName = name,
                            publicKey = publicKey,
                            assignedAddress = address
                        )
                    )
                }
            }
            val revokedArray = response.optJSONArray("revokedPeers") ?: JSONArray()
            val revokedPeers = buildList {
                for (index in 0 until revokedArray.length()) {
                    val item = revokedArray.optJSONObject(index) ?: continue
                    val assignmentId = item.optString("assignment_id")
                    val deviceId = item.optString("device_id")
                    val publicKey = item.optString("public_key")
                    val validIds = assignmentId.matches(Regex("^[0-9a-fA-F-]{36}$")) &&
                        deviceId.matches(Regex("^[0-9a-fA-F-]{36}$"))
                    if (!validIds || !isCanonicalWireGuardPublicKey(publicKey)) {
                        rejectedCount += 1
                        continue
                    }
                    add(GatewayRevokedPeer(assignmentId, deviceId, publicKey))
                }
            }
            GatewayPeerQueue(
                peers = peers,
                revokedPeers = revokedPeers,
                vpnReady = false,
                rejectedCount = rejectedCount
            )
        } finally {
            connection.disconnect()
        }
    }
    private fun isCanonicalWireGuardPublicKey(value: String): Boolean {
        if (value.length != 44 || !value.endsWith("=")) return false
        val decoded = try { android.util.Base64.decode(value, android.util.Base64.DEFAULT) }
        catch (_: IllegalArgumentException) { return false }
        return decoded.size == 32 &&
            android.util.Base64.encodeToString(decoded, android.util.Base64.NO_WRAP) == value &&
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
    val assignedAddress: String
)


data class GatewayRevokedPeer(
    val assignmentId: String,
    val deviceId: String,
    val publicKey: String
)

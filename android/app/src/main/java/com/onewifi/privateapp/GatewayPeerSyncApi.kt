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
            val peers = buildList {
                for (index in 0 until array.length()) {
                    val item = array.optJSONObject(index) ?: continue
                    val assignmentId = item.optString("assignment_id")
                    val deviceId = item.optString("device_id")
                    val name = item.optString("device_name")
                    val publicKey = item.optString("public_key")
                    val address = item.optString("assigned_address")
                    if (assignmentId.isBlank() || deviceId.isBlank() ||
                        name.isBlank() || publicKey.isBlank() || address.isBlank()
                    ) continue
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
            GatewayPeerQueue(peers = peers, vpnReady = response.optBoolean("vpnReady", false))
        } finally {
            connection.disconnect()
        }
    }
}

data class GatewayPeerQueue(
    val peers: List<GatewayPendingPeer>,
    val vpnReady: Boolean
)

data class GatewayPendingPeer(
    val assignmentId: String,
    val deviceId: String,
    val deviceName: String,
    val publicKey: String,
    val assignedAddress: String
)

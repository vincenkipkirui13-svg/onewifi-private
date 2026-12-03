package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Requests and retrieves remote peer provisioning metadata.
 * Only public gateway data is accepted; the remote private key is never sent.
 * This API does not start a VPN or claim that traffic is routable.
 */
class RemotePeerProvisioningApi {
    suspend fun requestAssignment(
        serviceBaseUrl: String,
        deviceCredential: String
    ): RemoteProvisioningResult = request(serviceBaseUrl, deviceCredential, "POST")

    suspend fun fetchConfiguration(
        serviceBaseUrl: String,
        deviceCredential: String
    ): RemoteProvisioningResult = request(serviceBaseUrl, deviceCredential, "GET")

    private suspend fun request(
        serviceBaseUrl: String,
        deviceCredential: String,
        method: String
    ): RemoteProvisioningResult = withContext(Dispatchers.IO) {
        require(serviceBaseUrl.startsWith("https://", ignoreCase = true)) {
            "ONEWIFI provisioning requires HTTPS."
        }
        require(deviceCredential.length in 40..128) {
            "Stored device credential is invalid."
        }

        val connection = (URL(serviceBaseUrl.trimEnd('/') + "/api/devices/peer-config")
            .openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 15_000
            readTimeout = 15_000
            setRequestProperty("Authorization", "Bearer $deviceCredential")
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Cache-Control", "no-store")
        }

        try {
            val statusCode = connection.responseCode
            val stream = if (statusCode in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val response = try { JSONObject(body) } catch (_: Exception) { JSONObject() }
            if (statusCode !in 200..299 && statusCode != 409 && statusCode != 202) {
                throw EnrollmentException(
                    statusCode,
                    response.optString("error").ifBlank { "Remote peer provisioning failed." }
                )
            }

            val gateway = response.optJSONObject("gateway")
            val publicKey = gateway?.optString("publicKey").orEmpty()
            val endpointHost = gateway?.optString("endpointHost").orEmpty()
            val endpointPort = gateway?.optInt("endpointPort", -1) ?: -1
            val clientAddress = response.optString("clientAddress")
            val allowedIpsJson = response.optJSONArray("allowedIps")
            val allowedIps = buildList {
                if (allowedIpsJson != null) {
                    for (index in 0 until allowedIpsJson.length()) {
                        val value = allowedIpsJson.optString(index)
                        if (value.isNotBlank()) add(value)
                    }
                }
            }

            val config = if (response.optBoolean("provisioned", false) &&
                response.optString("status") == "peer_installed"
            ) {
                require(isCanonicalWireGuardPublicKey(publicKey)) {
                    "Gateway returned an invalid public key."
                }
                require(endpointHost.matches(Regex("^[A-Za-z0-9.-]{1,253}$")) &&
                    !endpointHost.startsWith(".") && !endpointHost.endsWith(".")
                ) { "Gateway endpoint host is invalid." }
                require(endpointPort in 1..65535) { "Gateway endpoint port is invalid." }
                require(clientAddress.matches(Regex("^10\\.77\\.0\\.(?:[2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])/32$"))) {
                    "Assigned tunnel address is invalid."
                }
                require(allowedIps.isNotEmpty() && allowedIps.all {
                    it == "0.0.0.0/0" || it == "::/0"
                }) { "Gateway returned unsupported route entries." }
                RemotePeerConfiguration(
                    assignmentId = response.optString("assignmentId"),
                    clientAddress = clientAddress,
                    gatewayPublicKey = publicKey,
                    endpointHost = endpointHost,
                    endpointPort = endpointPort,
                    allowedIps = allowedIps
                )
            } else null

            RemoteProvisioningResult(
                status = response.optString("status", "unknown"),
                provisioned = response.optBoolean("provisioned", false),
                vpnReady = false,
                message = response.optString("message").ifBlank {
                    when (response.optString("status")) {
                        "gateway_offline" -> "The home gateway is offline. Ask the owner to bring it online."
                        "awaiting_gateway_installation", "pending_gateway_installation" ->
                            "Request sent. Waiting for the home gateway to install the peer."
                        "gateway_endpoint_unavailable" ->
                            "The gateway is online, but its public connection endpoint has not been verified yet."
                        else -> "Remote peer provisioning is not ready yet."
                    }
                },
                configuration = config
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
}

data class RemoteProvisioningResult(
    val status: String,
    val provisioned: Boolean,
    val vpnReady: Boolean,
    val message: String,
    val configuration: RemotePeerConfiguration?
)

data class RemotePeerConfiguration(
    val assignmentId: String,
    val clientAddress: String,
    val gatewayPublicKey: String,
    val endpointHost: String,
    val endpointPort: Int,
    val allowedIps: List<String>
)

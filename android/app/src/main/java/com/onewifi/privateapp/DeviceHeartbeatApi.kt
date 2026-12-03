package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class DeviceHeartbeatApi {
    suspend fun sendHeartbeat(
        serviceBaseUrl: String,
        deviceCredential: String
    ): HeartbeatResult = withContext(Dispatchers.IO) {
        require(serviceBaseUrl.startsWith("https://", ignoreCase = true)) {
            "ONEWIFI heartbeat requires a trusted HTTPS service URL."
        }
        require(deviceCredential.length in 40..128) {
            "Stored device credential is invalid."
        }

        val endpoint = serviceBaseUrl.trimEnd('/') + "/api/devices/heartbeat"
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15_000
            readTimeout = 15_000
            setRequestProperty("Authorization", "Bearer $deviceCredential")
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Cache-Control", "no-store")
        }

        try {
            val statusCode = connection.responseCode
            val responseStream = if (statusCode in 200..299) connection.inputStream else connection.errorStream
            val responseText = responseStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val response = try { JSONObject(responseText) } catch (_: Exception) { JSONObject() }
            if (statusCode !in 200..299) {
                throw EnrollmentException(
                    statusCode,
                    response.optString("error").ifBlank { "Device heartbeat failed." }
                )
            }
            HeartbeatResult(
                approved = response.optBoolean("approved", false),
                connectionStatus = response.optString("connectionStatus", "unknown"),
                isHomeGateway = response.optBoolean("isHomeGateway", false),
                vpnReady = response.optBoolean("vpnReady", false)
            )
        } finally {
            connection.disconnect()
        }
    }
}

data class HeartbeatResult(
    val approved: Boolean,
    val connectionStatus: String,
    val isHomeGateway: Boolean,
    val vpnReady: Boolean
)

package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class GatewayLeaseApi {
    suspend fun getStatus(baseUrl: String, credential: String): GatewayLeaseStatus =
        request(baseUrl, credential, null)

    suspend fun activate(baseUrl: String, credential: String): GatewayLeaseStatus =
        request(baseUrl, credential, "activate")

    suspend fun release(baseUrl: String, credential: String): GatewayLeaseStatus =
        request(baseUrl, credential, "release")

    private suspend fun request(baseUrl: String, credential: String, action: String?): GatewayLeaseStatus =
        withContext(Dispatchers.IO) {
            require(baseUrl.startsWith("https://", true)) { "Gateway management requires HTTPS." }
            require(credential.length in 40..128) { "Stored device credential is invalid." }
            val connection = (URL(baseUrl.trimEnd('/') + "/api/devices/gateway-lease").openConnection() as HttpURLConnection).apply {
                requestMethod = if (action == null) "GET" else "POST"
                connectTimeout = 15_000
                readTimeout = 15_000
                setRequestProperty("Authorization", "Bearer $credential")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("Cache-Control", "no-store")
                if (action != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                }
            }
            try {
                if (action != null) {
                    connection.outputStream.use { it.write(JSONObject().put("action", action).toString().toByteArray(Charsets.UTF_8)) }
                }
                val code = connection.responseCode
                val stream = if (code in 200..299) connection.inputStream else connection.errorStream
                val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                val json = try { JSONObject(body) } catch (_: Exception) { JSONObject() }
                if (code !in 200..299) throw EnrollmentException(code, json.optString("error").ifBlank { "Gateway role request failed." })
                val gateway = json.optJSONObject("currentGateway") ?: json.optJSONObject("gateway")
                GatewayLeaseStatus(
                    active = if (action == "release") false else (json.optBoolean("activated") || gateway != null),
                    thisDeviceActive = gateway?.optBoolean("isThisDevice", action == "activate") ?: (action == "activate"),
                    deviceName = gateway?.optString("deviceName")?.takeIf { it.isNotBlank() },
                    expiresAt = gateway?.optString("leaseExpiresAt")?.takeIf { it.isNotBlank() },
                    message = json.optString("message").ifBlank {
                        if (action == "release") "This phone released the Home Gateway role."
                        else if (action == "activate") "This phone now holds the temporary Home Gateway role."
                        else if (gateway == null) "No Home Gateway is currently active."
                        else "Active Home Gateway: ${gateway.optString("deviceName", "approved family phone")}."
                    }
                )
            } finally {
                connection.disconnect()
            }
        }
}

data class GatewayLeaseStatus(
    val active: Boolean,
    val thisDeviceActive: Boolean,
    val deviceName: String?,
    val expiresAt: String?,
    val message: String
)

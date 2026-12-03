package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Registers this phone's device-local WireGuard public key after an invitation
 * has been verified. The private key never enters this request.
 *
 * The caller must supply the trusted HTTPS origin of the ONEWIFI coordination
 * service and a short-lived enrollment token returned by invitation verification.
 */
class EnrollmentApi {
    suspend fun registerDevice(
        serviceBaseUrl: String,
        enrollmentToken: String,
        deviceName: String,
        publicKey: String
    ): EnrollmentResult = withContext(Dispatchers.IO) {
        require(serviceBaseUrl.startsWith("https://", ignoreCase = true)) {
            "ONEWIFI enrollment requires a trusted HTTPS service URL."
        }
        require(enrollmentToken.length in 32..256) { "Enrollment token is invalid." }
        require(deviceName.isNotBlank() && deviceName.length <= 64) {
            "Device name must be between 1 and 64 characters."
        }
        require(publicKey.matches(Regex("^[A-Za-z0-9+/]{43}=$"))) {
            "Device public key is invalid."
        }

        val endpoint = serviceBaseUrl.trimEnd('/') + "/api/devices/register"
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15_000
            readTimeout = 15_000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Cache-Control", "no-store")
        }

        try {
            val payload = JSONObject()
                .put("enrollmentToken", enrollmentToken)
                .put("deviceName", deviceName)
                .put("publicKey", publicKey)
                .toString()
            connection.outputStream.use { output ->
                output.write(payload.toByteArray(Charsets.UTF_8))
            }

            val statusCode = connection.responseCode
            val responseStream = if (statusCode in 200..299) {
                connection.inputStream
            } else {
                connection.errorStream
            }
            val responseText = responseStream?.bufferedReader(Charsets.UTF_8)?.use {
                it.readText()
            }.orEmpty()
            val response = try {
                JSONObject(responseText)
            } catch (_: Exception) {
                JSONObject()
            }

            if (statusCode !in 200..299) {
                throw EnrollmentException(
                    statusCode,
                    response.optString("error").ifBlank {
                        "Device enrollment failed. Please try again."
                    }
                )
            }

            val device = response.optJSONObject("device")
                ?: throw EnrollmentException(statusCode, "Enrollment response was incomplete.")
            EnrollmentResult(
                deviceId = device.getString("id"),
                deviceName = device.optString("name", deviceName),
                status = device.optString("status", "pending"),
                vpnReady = response.optBoolean("vpnReady", false),
                deviceCredential = response.getString("deviceCredential")
            )
        } finally {
            connection.disconnect()
        }
    }
}

data class EnrollmentResult(
    val deviceId: String,
    val deviceName: String,
    val status: String,
    val vpnReady: Boolean,
    val deviceCredential: String
)

class EnrollmentException(
    val httpStatus: Int,
    message: String
) : Exception(message)

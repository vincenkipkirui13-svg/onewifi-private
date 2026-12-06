package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Requests a short-lived verifier challenge for the approved home gateway.
 * The returned secret is transient and must never be logged or persisted.
 */
class UdpChallengeApi {
    suspend fun requestChallenge(
        serviceBaseUrl: String,
        deviceCredential: String
    ): UdpChallenge = withContext(Dispatchers.IO) {
        require(serviceBaseUrl.startsWith("https://", ignoreCase = true)) {
            "ONEWIFI UDP challenge requires HTTPS."
        }
        require(deviceCredential.length in 40..128) {
            "Stored device credential is invalid."
        }

        val endpoint = serviceBaseUrl.trimEnd('/') + "/api/devices/udp-challenge"
        val connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15_000
            readTimeout = 15_000
            doOutput = true
            setRequestProperty("Authorization", "Bearer $deviceCredential")
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("Cache-Control", "no-store")
        }

        try {
            connection.outputStream.use { it.write(ByteArray(0)) }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val json = try { JSONObject(body) } catch (_: Exception) { JSONObject() }
            if (status !in 200..299 || !json.optBoolean("challengeIssued", false)) {
                throw EnrollmentException(
                    status,
                    json.optString("status").ifBlank {
                        json.optString("error").ifBlank { "Could not request UDP verifier challenge." }
                    }
                )
            }

            val challenge = UdpChallenge(
                challengeId = json.optString("challengeId"),
                secret = json.optString("secret"),
                verifierHost = json.optString("verifierHost"),
                verifierPort = json.optInt("verifierPort", -1),
                expiresAt = json.optString("expiresAt")
            )
            require(challenge.challengeId.matches(Regex("^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"))) {
                "UDP verifier returned an invalid challenge ID."
            }
            require(challenge.secret.matches(Regex("^[A-Za-z0-9_-]{43}$"))) {
                "UDP verifier returned an invalid challenge secret."
            }
            require(challenge.verifierHost.isNotBlank() && challenge.verifierHost.length <= 253 &&
                challenge.verifierPort in 1..65535) {
                "UDP verifier endpoint is invalid."
            }
            challenge
        } finally {
            connection.disconnect()
        }
    }
}

data class UdpChallenge(
    val challengeId: String,
    val secret: String,
    val verifierHost: String,
    val verifierPort: Int,
    val expiresAt: String
)

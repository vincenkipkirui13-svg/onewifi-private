package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Verifies an invitation using its code and separately shared password.
 * The password is sent only in this HTTPS request and is never put in a link.
 */
class InvitationApi {
    suspend fun verifyInvitation(
        serviceBaseUrl: String,
        code: String,
        password: String
    ): String = withContext(Dispatchers.IO) {
        require(serviceBaseUrl.startsWith("https://", ignoreCase = true)) {
            "ONEWIFI invitation verification requires HTTPS."
        }
        require(code.isNotBlank() && code.length <= 128) { "Enter a valid invitation code." }
        require(password.isNotBlank() && password.length <= 128) { "Enter the invitation password." }

        val connection = (URL(serviceBaseUrl.trimEnd('/') + "/api/invitations/verify")
            .openConnection() as HttpURLConnection).apply {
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
                .put("code", code.trim())
                .put("password", password)
                .toString()
            connection.outputStream.use { it.write(payload.toByteArray(Charsets.UTF_8)) }

            val statusCode = connection.responseCode
            val stream = if (statusCode in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val response = try { JSONObject(responseText) } catch (_: Exception) { JSONObject() }

            if (statusCode !in 200..299 || !response.optBoolean("valid", false)) {
                throw InvitationException(
                    statusCode,
                    response.optString("error").ifBlank { "Invitation verification failed." }
                )
            }
            response.optString("enrollmentToken").takeIf { it.length in 32..256 }
                ?: throw InvitationException(statusCode, "The server returned an invalid enrollment token.")
        } finally {
            connection.disconnect()
        }
    }
}

class InvitationException(val httpStatus: Int, message: String) : Exception(message)

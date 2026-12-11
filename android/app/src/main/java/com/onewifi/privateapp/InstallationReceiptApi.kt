package com.onewifi.privateapp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

internal class InstallationReceiptApi {
    suspend fun registerSigningKey(
        serviceBaseUrl: String,
        credential: String,
        publicKey: String
    ) {
        post(serviceBaseUrl, "/api/devices/gateway-peers", credential,
            JSONObject().put("operation", "register_installation_key").put("publicKey", publicKey))
    }

    suspend fun requestChallenge(
        serviceBaseUrl: String,
        credential: String,
        assignmentId: String
    ): PeerInstallationChallenge {
        val response = post(
            serviceBaseUrl,
            "/api/devices/gateway-peers",
            credential,
            JSONObject().put("operation", "issue_installation_challenge").put("assignmentId", assignmentId)
        )
        check(response.optBoolean("issued")) { "The server did not issue an installation challenge." }
        return PeerInstallationChallenge(
            challengeId = response.getString("challengeId"),
            nonce = response.getString("nonce"),
            assignmentId = response.getString("assignmentId"),
            gatewayDeviceId = response.getString("gatewayDeviceId"),
            remoteDeviceId = response.getString("remoteDeviceId"),
            peerPublicKey = response.getString("peerPublicKey"),
            assignedAddress = response.getString("assignedAddress")
        )
    }

    suspend fun submitReceipt(
        serviceBaseUrl: String,
        credential: String,
        challenge: PeerInstallationChallenge,
        signature: String
    ) {
        val response = post(
            serviceBaseUrl,
            "/api/devices/gateway-peers",
            credential,
            JSONObject()
                .put("operation", "submit_installation_receipt")
                .put("challengeId", challenge.challengeId)
                .put("assignmentId", challenge.assignmentId)
                .put("nonce", challenge.nonce)
                .put("signature", signature)
        )
        check(response.optBoolean("acknowledged")) {
            "The server did not acknowledge the signed installation receipt."
        }
    }

    private suspend fun post(
        serviceBaseUrl: String,
        path: String,
        credential: String,
        body: JSONObject
    ): JSONObject = withContext(Dispatchers.IO) {
        require(serviceBaseUrl.startsWith("https://", ignoreCase = true)) {
            "Installation receipt API requires HTTPS."
        }
        require(credential.length in 40..128) { "Stored device credential is invalid." }
        val connection = (URL(serviceBaseUrl.trimEnd('/') + path).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 15_000
            readTimeout = 15_000
            doOutput = true
            setRequestProperty("Authorization", "Bearer $credential")
            setRequestProperty("Content-Type", "application/json; charset=utf-8")
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Cache-Control", "no-store")
        }
        try {
            connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            val response = try { JSONObject(text) } catch (_: Exception) { JSONObject() }
            if (code !in 200..299) {
                throw InstallationReceiptException(
                    code,
                    response.optString("error").ifBlank {
                        "Secure peer installation acknowledgement failed."
                    }
                )
            }
            response
        } finally {
            connection.disconnect()
        }
    }
}

internal data class PeerInstallationChallenge(
    val challengeId: String,
    val nonce: String,
    val assignmentId: String,
    val gatewayDeviceId: String,
    val remoteDeviceId: String,
    val peerPublicKey: String,
    val assignedAddress: String
)

internal class InstallationReceiptException(
    val httpStatus: Int,
    message: String
) : Exception(message)

internal object InstallationReceiptPayload {
    fun canonical(challenge: PeerInstallationChallenge, gatewayDeviceId: String): String {
        require(challenge.gatewayDeviceId == gatewayDeviceId) { "Installation challenge belongs to a different gateway." }
        val values = listOf(
            challenge.challengeId,
            challenge.nonce,
            challenge.assignmentId,
            gatewayDeviceId,
            challenge.remoteDeviceId,
            challenge.peerPublicKey,
            challenge.assignedAddress
        )
        require(values.all { it.isNotBlank() && !it.contains('\n') && !it.contains('\r') }) {
            "Installation receipt fields are invalid."
        }
        return listOf(
            "ONEWIFI_PEER_INSTALL_RECEIPT_V1",
            challenge.challengeId,
            challenge.nonce,
            challenge.assignmentId,
            gatewayDeviceId,
            challenge.remoteDeviceId,
            challenge.peerPublicKey,
            challenge.assignedAddress,
            "installed"
        ).joinToString("\n")
    }
}

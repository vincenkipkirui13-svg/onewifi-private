package com.onewifi.privateapp

import com.wireguard.config.Config
import java.io.BufferedReader
import java.io.StringReader
import java.util.Base64

/**
 * Converts an approved remote peer assignment into the official WireGuard
 * library's parsed configuration model.
 *
 * This class deliberately does not call Backend.setState(): preparing a
 * configuration is not permission to start a VPN or claim that routing works.
 */
internal object RemoteWireGuardConfigBuilder {
    fun build(
        remote: RemotePeerConfiguration,
        privateKeyBase64: String
    ): Config {
        requireCanonicalKey(privateKeyBase64, "Remote private key")
        requireCanonicalKey(remote.gatewayPublicKey, "Gateway public key")

        require(remote.assignmentId.isNotBlank() && remote.assignmentId.length <= 128) {
            "Peer assignment identifier is invalid."
        }
        require(remote.clientAddress.matches(
            Regex("^10\\.77\\.0\\.(?:[2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])/32$")
        )) { "Assigned tunnel address is outside the reserved ONEWIFI range." }

        require(remote.endpointHost.matches(Regex("^[A-Za-z0-9.-]{1,253}$")) &&
            !remote.endpointHost.startsWith(".") &&
            !remote.endpointHost.endsWith(".") &&
            !remote.endpointHost.contains("..")
        ) { "Gateway endpoint host is invalid." }
        require(remote.endpointPort in 1..65535) { "Gateway endpoint port is invalid." }

        val routes = remote.allowedIps.toSet()
        require(remote.allowedIps.size == routes.size &&
            routes == setOf("0.0.0.0/0", "::/0")
        ) {
            "A full IPv4 and IPv6 route is required to prevent traffic bypass."
        }

        val text = """
            [Interface]
            PrivateKey = $privateKeyBase64
            Address = ${remote.clientAddress}
            MTU = 1280

            [Peer]
            PublicKey = ${remote.gatewayPublicKey}
            Endpoint = ${remote.endpointHost}:${remote.endpointPort}
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
        """.trimIndent()

        return Config.parse(BufferedReader(StringReader(text)))
    }

    private fun requireCanonicalKey(value: String, label: String) {
        require(value.length == 44 && value.endsWith("=")) { "$label is malformed." }
        val decoded = try {
            Base64.getDecoder().decode(value)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("$label is malformed.")
        }
        require(decoded.size == 32 && decoded.any { it.toInt() != 0 } &&
            Base64.getEncoder().encodeToString(decoded) == value
        ) { "$label is not a canonical WireGuard key." }
    }
}

package com.onewifi.privateapp

import android.util.Base64
import java.net.Inet4Address
import java.net.InetAddress

/**
 * Builds the native shared-UDP-listener configuration for an approved peer set.
 *
 * The gateway private key is supplied only from DeviceKeyStore and is kept
 * in this transient TOML string for the foreground service handoff.
 */
internal object GatewayConfigBuilder {
    private const val DEFAULT_LISTEN_PORT = 51820
    private const val MAX_PROTOTYPE_PEERS = 3

    fun build(
        gatewayPrivateKey: String,
        peers: List<GatewayPendingPeer>,
        listenPort: Int = DEFAULT_LISTEN_PORT,
        udpChallenge: UdpChallenge? = null
    ): String {
        requireValidKey(gatewayPrivateKey, "Gateway private key")
        require(peers.isNotEmpty() && peers.size <= MAX_PROTOTYPE_PEERS) {
            "The experimental gateway supports one to three approved peers."
        }
        require(listenPort in 1024..65535) { "Gateway UDP port is invalid." }
        peers.forEach { peer ->
            requireValidKey(peer.publicKey, "Remote peer public key")
            requireValidAssignment(peer.assignedAddress)
        }
        require(peers.map { it.publicKey }.distinct().size == peers.size) {
            "The gateway peer list contains a duplicate public key."
        }
        require(peers.map { it.assignedAddress }.distinct().size == peers.size) {
            "The gateway peer list contains a duplicate tunnel address."
        }

        val probeTable = udpChallenge?.let { challenge ->
            require(challenge.challengeId.matches(Regex("^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$"))) {
                "UDP challenge ID is malformed."
            }
            require(challenge.secret.matches(Regex("^[A-Za-z0-9_-]{43}$"))) {
                "UDP challenge secret is malformed."
            }
            require(challenge.verifierPort in 1..65535) { "UDP verifier port is invalid." }
            val verifierIp = InetAddress.getAllByName(challenge.verifierHost)
                .filterIsInstance<Inet4Address>()
                .firstOrNull()?.hostAddress
                ?: throw IllegalArgumentException("UDP verifier must resolve to an IPv4 address.")
            """
                [udp_probe]
                challenge_id = "${challenge.challengeId}"
                secret = "${challenge.secret}"
                verifier_address = "$verifierIp:${challenge.verifierPort}"
            """.trimIndent()
        }.orEmpty()

        val peerTables = peers.joinToString("\n\n") { peer ->
            """
                [[peers]]
                public_key = "${peer.publicKey}"
                assigned_address = "${peer.assignedAddress.removeSuffix("/32")}"
            """.trimIndent()
        }
        return """
            private_key = "$gatewayPrivateKey"
            bind_ip_port = "0.0.0.0:$listenPort"

            $peerTables

            $probeTable
        """.trimIndent()
    }

    private fun requireValidKey(value: String, label: String) {
        require(value.length == 44 && value.none(Char::isWhitespace)) {
            "$label is malformed."
        }
        val decoded = try {
            Base64.decode(value, Base64.NO_WRAP)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("$label is malformed.")
        }
        require(decoded.size == 32 && decoded.any { it.toInt() != 0 }) {
            "$label is not a valid WireGuard key."
        }
        require(Base64.encodeToString(decoded, Base64.NO_WRAP) == value) {
            "$label is not canonical Base64."
        }
    }

    private fun requireValidAssignment(value: String) {
        val match = Regex("^10\\.77\\.0\\.(\\d{1,3})/32$").matchEntire(value)
            ?: throw IllegalArgumentException("Peer tunnel address is outside the reserved ONEWIFI range.")
        val host = match.groupValues[1].toIntOrNull()
            ?: throw IllegalArgumentException("Peer tunnel address is invalid.")
        require(host in 2..254) {
            "Peer tunnel address is outside the reserved ONEWIFI range."
        }
    }
}

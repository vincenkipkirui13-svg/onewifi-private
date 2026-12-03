package com.onewifi.privateapp

import android.util.Base64

/**
 * Builds a single-peer, inbound-listening wgslirpy configuration.
 *
 * The gateway's private key is supplied only from DeviceKeyStore and is kept
 * in this transient TOML string for the foreground service handoff.
 */
internal object GatewayConfigBuilder {
    private const val GATEWAY_TUNNEL_IP = "10.77.0.1"
    private const val GATEWAY_DNS = "10.77.0.1:53"
    private const val DEFAULT_LISTEN_PORT = 51820

    fun build(
        gatewayPrivateKey: String,
        peer: GatewayPendingPeer,
        listenPort: Int = DEFAULT_LISTEN_PORT
    ): String {
        requireValidKey(gatewayPrivateKey, "Gateway private key")
        requireValidKey(peer.publicKey, "Remote peer public key")
        requireValidAssignment(peer.assignedAddress)
        require(listenPort in 1024..65535) { "Gateway UDP port is invalid." }

        // Omitting peer_endpoint is intentional: wgslirpy listens for the
        // authenticated peer's first UDP packet and learns its source address.
        return """
            private_key = "$gatewayPrivateKey"
            peer_key = "${peer.publicKey}"
            keepalive_interval = 25
            bind_ip_port = "0.0.0.0:$listenPort"
            dns_addr = "$GATEWAY_DNS"
            pingable = "$GATEWAY_TUNNEL_IP"
            mtu = 1280
            tcp_buffer_size = 65536
            incoming_udp = []
            incoming_tcp = []
            transmit_queue_capacity = 256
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

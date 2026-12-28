package com.onewifi.privateapp

import java.net.InetAddress

/**
 * Validated view of one native TCP/UDP socket request.
 *
 * Validation is deliberately completed before the Android service creates or
 * binds a socket. Network-generation and deadline checks are repeated after
 * socket creation by the caller to close the hand-off race.
 */
internal data class GatewayEgressRequest(
    val protocol: String,
    val requestId: Long,
    val networkGeneration: Long,
    val destinationIp: String,
    val destinationPort: Int,
    val deadlineUnixMs: Long
) {
    fun validate(expectedNetworkGeneration: Long, nowUnixMs: Long): InetAddress {
        require(protocol == "tcp" || protocol == "udp") {
            "Unsupported egress transport."
        }
        require(requestId > 0L) { "Egress request identifier is invalid." }
        require(networkGeneration > 0L && networkGeneration == expectedNetworkGeneration) {
            "Egress request belongs to an obsolete home Wi-Fi generation."
        }
        require(destinationPort in 1..65535) { "Egress destination port is invalid." }
        require(deadlineUnixMs > nowUnixMs) {
            "Egress request expired before socket creation."
        }
        return HomeGatewayIpv4AddressParser.parse(destinationIp)
    }
}

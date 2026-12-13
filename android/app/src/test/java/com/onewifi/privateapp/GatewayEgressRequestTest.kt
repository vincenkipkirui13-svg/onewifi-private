package com.onewifi.privateapp

import org.junit.Assert.assertEquals
import org.junit.Test

class GatewayEgressRequestTest {
  private fun assertInvalid(block: () -> Unit) {
    var rejected = false
    try { block() } catch (_: IllegalArgumentException) { rejected = true }
    assertEquals(true, rejected)
  }
    private fun request(
        protocol: String = "udp",
        requestId: Long = 12L,
        generation: Long = 7L,
        destination: String = "1.1.1.1",
        port: Int = 53,
        deadline: Long = 20_000L
    ) = GatewayEgressRequest(protocol, requestId, generation, destination, port, deadline)

    @Test fun acceptsWellFormedTcpAndUdpRequestsForCurrentNetwork() {
        assertEquals("1.1.1.1", request().validate(7L, 10_000L).hostAddress)
        assertEquals("8.8.8.8", request(protocol = "tcp", destination = "8.8.8.8", port = 443)
            .validate(7L, 10_000L).hostAddress)
    }

    @Test fun rejectsUnsupportedProtocolsAndInvalidRequestIdentifiers() {
        assertInvalid { request(protocol = "icmp").validate(7L, 10_000L) }
        assertFailsWith<IllegalArgumentException> { request(requestId = 0L).validate(7L, 10_000L) }
        assertFailsWith<IllegalArgumentException> { request(requestId = -1L).validate(7L, 10_000L) }
    }

    @Test fun rejectsStaleOrInvalidNetworkGenerations() {
        assertFailsWith<IllegalArgumentException> { request(generation = 6L).validate(7L, 10_000L) }
        assertFailsWith<IllegalArgumentException> { request(generation = 0L).validate(0L, 10_000L) }
    }

    @Test fun rejectsInvalidPortsAndExpiredDeadlines() {
        listOf(0, -1, 65536).forEach { port ->
            assertFailsWith<IllegalArgumentException> { request(port = port).validate(7L, 10_000L) }
        }
        assertFailsWith<IllegalArgumentException> { request(deadline = 10_000L).validate(7L, 10_000L) }
        assertFailsWith<IllegalArgumentException> { request(deadline = 9_999L).validate(7L, 10_000L) }
    }

    @Test fun rejectsHostnamesAndNonCanonicalIpv4Destinations() {
        listOf("example.com", "01.1.1.1", "256.1.1.1", "1.1.1", "::1", "127.0.0.1:53").forEach { host ->
            assertFailsWith<IllegalArgumentException> {
                request(destination = host).validate(7L, 10_000L)
            }
        }
    }
}

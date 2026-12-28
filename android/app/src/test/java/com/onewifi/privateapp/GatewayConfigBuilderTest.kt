package com.onewifi.privateapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

class GatewayConfigBuilderTest {
    @Test
    fun buildsConfigurationForAllSixteenSupportedFamilyPeers() {
        val config = GatewayConfigBuilder.build(
            gatewayPrivateKey = key(200),
            peers = peers(16)
        )

        assertEquals(16, Regex("\\[\\[peers]]").findAll(config).count())
        assertTrue(config.contains("10.77.0.17"))
    }

    @Test
    fun rejectsSeventeenthPeerBeforeProducingConfiguration() {
        expectFailure {
            GatewayConfigBuilder.build(
                gatewayPrivateKey = key(200),
                peers = peers(17)
            )
        }
    }

    @Test
    fun rejectsNonCanonicalTunnelAddressOctets() {
        val malformed = peers(1).map { it.copy(assignedAddress = "10.77.0.02/32") }
        expectFailure {
            GatewayConfigBuilder.build(key(200), malformed)
        }
    }

    @Test
    fun rejectsDuplicatePeerKeysAndTunnelAddresses() {
        val duplicateKey = peers(2).toMutableList().also {
            it[1] = it[1].copy(publicKey = it[0].publicKey)
        }
        expectFailure {
            GatewayConfigBuilder.build(key(200), duplicateKey)
        }

        val duplicateAddress = peers(2).toMutableList().also {
            it[1] = it[1].copy(assignedAddress = it[0].assignedAddress)
        }
        expectFailure {
            GatewayConfigBuilder.build(key(200), duplicateAddress)
        }
    }

    private fun peers(count: Int): List<GatewayPendingPeer> =
        (0 until count).map { index ->
            GatewayPendingPeer(
                assignmentId = "assignment-$index",
                deviceId = "00000000-0000-4000-8000-%012d".format(index + 1),
                deviceName = "Family device $index",
                publicKey = key(index + 1),
                assignedAddress = "10.77.0.${index + 2}/32",
                assignmentStatus = "active"
            )
        }

    private fun key(seed: Int): String =
        Base64.getEncoder().encodeToString(ByteArray(32) { (seed + it).toByte() })

    private fun expectFailure(block: () -> Unit) {
        try {
            block()
            fail("Expected invalid gateway peer configuration to be rejected.")
        } catch (_: IllegalArgumentException) {
            // Expected validation failure.
        }
    }
}

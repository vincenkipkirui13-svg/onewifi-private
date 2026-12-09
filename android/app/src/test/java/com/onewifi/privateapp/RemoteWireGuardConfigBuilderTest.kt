package com.onewifi.privateapp

import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

class RemoteWireGuardConfigBuilderTest {
    private val privateKey = key(1)
    private val gatewayPublicKey = key(33)

    @Test
    fun buildsParsedFullTunnelConfigurationWithoutStartingBackend() {
        val config = RemoteWireGuardConfigBuilder.build(
            remote = RemotePeerConfiguration(
                assignmentId = "assignment-test",
                clientAddress = "10.77.0.2/32",
                gatewayPublicKey = gatewayPublicKey,
                endpointHost = "192.0.2.10",
                endpointPort = 51820,
                allowedIps = listOf("0.0.0.0/0", "::/0")
            ),
            privateKeyBase64 = privateKey
        )

        val userspaceConfig = config.toWgUserspaceString()
        assertTrue(userspaceConfig.contains("private_key="))
        assertTrue(userspaceConfig.contains("public_key="))
        assertTrue(userspaceConfig.contains("endpoint=192.0.2.10:51820"))
        assertTrue(userspaceConfig.contains("allowed_ip=0.0.0.0/0"))
        assertTrue(userspaceConfig.contains("allowed_ip=0:0:0:0:0:0:0:0/0"))
        assertTrue(userspaceConfig.contains("persistent_keepalive_interval=25"))
    }

    @Test
    fun rejectsMissingIpv6DefaultRouteToPreventBypass() {
        expectFailure {
            RemoteWireGuardConfigBuilder.build(
                remote = validRemote().copy(allowedIps = listOf("0.0.0.0/0")),
                privateKeyBase64 = privateKey
            )
        }
    }

    @Test
    fun rejectsOutOfRangeAssignedAddress() {
        expectFailure {
            RemoteWireGuardConfigBuilder.build(
                remote = validRemote().copy(clientAddress = "10.77.0.255/32"),
                privateKeyBase64 = privateKey
            )
        }
    }

    @Test
    fun rejectsMalformedKeysAndEndpoint() {
        expectFailure {
            RemoteWireGuardConfigBuilder.build(validRemote(), "not-a-key")
        }
        expectFailure {
            RemoteWireGuardConfigBuilder.build(
                validRemote().copy(endpointHost = "bad.example/extra"),
                privateKey
            )
        }
    }

    private fun validRemote() = RemotePeerConfiguration(
        assignmentId = "assignment-test",
        clientAddress = "10.77.0.2/32",
        gatewayPublicKey = gatewayPublicKey,
        endpointHost = "192.0.2.10",
        endpointPort = 51820,
        allowedIps = listOf("0.0.0.0/0", "::/0")
    )

    private fun key(seed: Int): String =
        Base64.getEncoder().encodeToString(ByteArray(32) { (seed + it).toByte() })

    private fun expectFailure(block: () -> Unit) {
        try {
            block()
            fail("Expected invalid remote tunnel configuration to be rejected.")
        } catch (_: IllegalArgumentException) {
            // Expected: invalid configuration is rejected before backend activation.
        }
    }
}

package com.onewifi.privateapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class InstallationReceiptPayloadTest {
    @Test
    fun canonicalPayloadMatchesServerProtocolFieldOrder() {
        val challenge = PeerInstallationChallenge(
            challengeId = "3d2d70d7-0b86-4e5d-8c34-1a8c6bb49f40",
            nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            assignmentId = "aebc0c5a-16f2-4e1a-94b4-3a6d4eaf88cc",
            gatewayDeviceId = "f24d2b11-7d4b-4f30-8e29-7a6c9d4a6b21",
            remoteDeviceId = "1c6a0a7d-63c9-4fb1-a19e-7e8c3a9d1f40",
            peerPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            assignedAddress = "10.77.0.2/32"
        )
        val expected = listOf(
            "ONEWIFI_PEER_INSTALL_RECEIPT_V1",
            challenge.challengeId,
            challenge.nonce,
            challenge.assignmentId,
            challenge.gatewayDeviceId,
            challenge.remoteDeviceId,
            challenge.peerPublicKey,
            challenge.assignedAddress,
            "installed"
        ).joinToString("\n")
        assertEquals(expected, InstallationReceiptPayload.canonical(challenge, challenge.gatewayDeviceId))
    }

    @Test
    fun rejectsChallengeForAnotherGatewayAndNewlineInjection() {
        val challenge = PeerInstallationChallenge(
            "3d2d70d7-0b86-4e5d-8c34-1a8c6bb49f40",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "aebc0c5a-16f2-4e1a-94b4-3a6d4eaf88cc",
            "f24d2b11-7d4b-4f30-8e29-7a6c9d4a6b21",
            "1c6a0a7d-63c9-4fb1-a19e-7e8c3a9d1f40",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "10.77.0.2/32"
        )
        assertThrows(IllegalArgumentException::class.java) {
            InstallationReceiptPayload.canonical(challenge, "different-gateway")
        }
        assertThrows(IllegalArgumentException::class.java) {
            InstallationReceiptPayload.canonical(challenge.copy(assignedAddress = "10.77.0.2/32\nforged"), challenge.gatewayDeviceId)
        }
    }
}

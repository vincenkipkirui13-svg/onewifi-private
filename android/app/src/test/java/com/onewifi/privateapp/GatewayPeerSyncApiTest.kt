package com.onewifi.privateapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class GatewayPeerSyncApiTest {
    private val api = GatewayPeerSyncApi()
    private val key = "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws="

    @Test
    fun parsesValidRevokedPeerAndKeepsVpnFailClosed() {
        val queue = api.parseQueueResponse(
            """{"peers":[],"revokedPeers":[{"assignment_id":"11111111-1111-4111-8111-111111111111","device_id":"22222222-2222-4222-8222-222222222222","public_key":"$key"}]}"""
        )
        assertTrue(queue.peers.isEmpty())
        assertEquals(1, queue.revokedPeers.size)
        assertEquals("11111111-1111-4111-8111-111111111111", queue.revokedPeers.single().assignmentId)
        assertEquals(key, queue.revokedPeers.single().publicKey)
        assertFalse(queue.vpnReady)
        assertEquals(0, queue.rejectedCount)
    }

    @Test
    fun rejectsMalformedRevocationIdentifiersAndPublicKeys() {
        val queue = api.parseQueueResponse(
            """{"revokedPeers":[{"assignment_id":"not-a-uuid","device_id":"22222222-2222-4222-8222-222222222222","public_key":"$key"},{"assignment_id":"11111111-1111-4111-8111-111111111111","device_id":"22222222-2222-4222-8222-222222222222","public_key":"invalid"}]}"""
        )
        assertTrue(queue.revokedPeers.isEmpty())
        assertEquals(2, queue.rejectedCount)
        assertFalse(queue.vpnReady)
    }

    @Test
    fun rejectsMalformedPendingPeerAndAcceptsValidReservedAddress() {
        val queue = api.parseQueueResponse(
            """{"peers":[{"assignment_id":"11111111-1111-4111-8111-111111111111","device_id":"22222222-2222-4222-8222-222222222222","device_name":"Family phone","public_key":"$key","assigned_address":"10.77.0.2/32","assignment_status":"pending_gateway_installation"},{"assignment_id":"bad","device_id":"bad","device_name":"x","public_key":"$key","assigned_address":"192.168.1.2/32","assignment_status":"active"}]}"""
        )
        assertEquals(1, queue.peers.size)
        assertEquals("10.77.0.2/32", queue.peers.single().assignedAddress)
        assertEquals("pending_gateway_installation", queue.peers.single().assignmentStatus)
        assertEquals(1, queue.rejectedCount)
    }

    @Test
    fun acceptsActiveAssignmentsForGatewayRestartRecovery() {
        val queue = api.parseQueueResponse(
            """{\"peers\":[{\"assignment_id\":\"11111111-1111-4111-8111-111111111111\",\"device_id\":\"22222222-2222-4222-8222-222222222222\",\"device_name\":\"Family phone\",\"public_key\":\"$key\",\"assigned_address\":\"10.77.0.2/32\",\"assignment_status\":\"active\"}]}"""
        )
        assertEquals(1, queue.peers.size)
        assertEquals("active", queue.peers.single().assignmentStatus)
        assertFalse(queue.vpnReady)
    }

    @Test
    fun rejectsUnknownAssignmentStates() {
        val queue = api.parseQueueResponse(
            """{\"peers\":[{\"assignment_id\":\"11111111-1111-4111-8111-111111111111\",\"device_id\":\"22222222-2222-4222-8222-222222222222\",\"device_name\":\"Family phone\",\"public_key\":\"$key\",\"assigned_address\":\"10.77.0.2/32\",\"assignment_status\":\"revoked\"}]}"""
        )
        assertTrue(queue.peers.isEmpty())
        assertEquals(1, queue.rejectedCount)
    }

    @Test
    fun malformedJsonProducesAnEmptyFailClosedQueue() {
        val queue = api.parseQueueResponse("not-json")
        assertTrue(queue.peers.isEmpty())
        assertTrue(queue.revokedPeers.isEmpty())
        assertFalse(queue.vpnReady)
    }
}

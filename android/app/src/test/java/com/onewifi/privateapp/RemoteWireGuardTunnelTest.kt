package com.onewifi.privateapp

import com.wireguard.android.backend.Tunnel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class RemoteWireGuardTunnelTest {
    @Test
    fun exposesStableValidTunnelName() {
        val tunnel = RemoteWireGuardTunnel()

        assertEquals("onewifi-remote", tunnel.name)
        assertFalse(Tunnel.isNameInvalid(tunnel.name))
    }

    @Test
    fun tracksBackendStateChangesAndStartsDown() {
        val tunnel = RemoteWireGuardTunnel()

        assertEquals(Tunnel.State.DOWN, tunnel.state())

        tunnel.onStateChange(Tunnel.State.UP)
        assertEquals(Tunnel.State.UP, tunnel.state())

        tunnel.onStateChange(Tunnel.State.DOWN)
        assertEquals(Tunnel.State.DOWN, tunnel.state())
    }
}

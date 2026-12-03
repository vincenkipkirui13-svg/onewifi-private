package com.onewifi.privateapp

import android.content.Context
import android.net.VpnService
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import java.io.ByteArrayInputStream

/**
 * Thin adapter around the official WireGuard Android tunnel library.
 *
 * Configurations must come from the authenticated ONEWIFI coordination service.
 * Never accept arbitrary configuration text from an exported intent, QR payload,
 * clipboard, or untrusted deep link. Do not log configuration text or private keys.
 *
 * This adapter provides the encrypted client-tunnel primitive only. It does not
 * implement Android IP forwarding/NAT, a home-side WireGuard server, peer discovery,
 * relay fallback, or a complete remote-home-gateway.
 */
class WireGuardTunnelController(context: Context) : Tunnel {
    private val appContext = context.applicationContext
    private val backend = GoBackend(appContext)

    override fun getName(): String = TUNNEL_NAME

    override fun onStateChange(newState: Tunnel.State) {
        // Connection state will be surfaced through the app's state holder in a
        // later integration step. Never infer a successful handshake from UP alone.
    }

    /**
     * Starts a WireGuard client tunnel using a configuration obtained from the
     * authenticated backend. Call from a background thread, never the UI thread.
     */
    @Synchronized
    @Throws(Exception::class)
    fun connect(trustedConfiguration: String) {
        require(trustedConfiguration.isNotBlank()) { "Tunnel configuration is missing." }
        check(VpnService.prepare(appContext) == null) {
            "Android VPN permission is required before connecting."
        }

        val bytes = trustedConfiguration.toByteArray(Charsets.UTF_8)
        val config = ByteArrayInputStream(bytes).use { input ->
            Config.parse(input)
        }
        backend.setState(this, Tunnel.State.UP, config)
    }

    /** Stops this app's WireGuard tunnel. Call from a background thread. */
    @Synchronized
    @Throws(Exception::class)
    fun disconnect() {
        backend.setState(this, Tunnel.State.DOWN, null)
    }

    companion object {
        private const val TUNNEL_NAME = "ONEWIFI"
    }
}

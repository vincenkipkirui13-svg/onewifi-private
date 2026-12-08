package com.onewifi.privateapp

import com.wireguard.android.backend.GoBackend

/**
 * Compile-time compatibility probe for the pinned WireGuard Android tunnel
 * artifact. This deliberately does not instantiate GoBackend, request VPN
 * consent, create a TUN interface, or start a tunnel.
 *
 * The artifact contributes GoBackend.VpnService through its own manifest.
 * Runtime tunnel startup will be implemented separately after gateway-side
 * packet forwarding and peer provisioning are proven.
 */
internal object WireGuardClientCompatibility {
    fun backendClassName(): String = GoBackend::class.java.name

    fun vpnServiceClassName(): String = GoBackend.VpnService::class.java.name
}

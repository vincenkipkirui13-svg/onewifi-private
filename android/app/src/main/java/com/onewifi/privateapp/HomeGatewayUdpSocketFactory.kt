package com.onewifi.privateapp

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import java.net.DatagramSocket
import java.net.InetSocketAddress

internal data class BoundHomeGatewaySocket(val fileDescriptor: Int, val network: Network)

/**
 * Creates the home gateway's UDP socket on the selected physical Wi-Fi network
 * and transfers a duplicated descriptor to native code.
 *
 * The returned descriptor is owned by the caller until it is passed to JNI.
 * After JNI accepts it, Rust owns and must close it exactly once.
 */
internal class HomeGatewayUdpSocketFactory(context: Context) {
    private val connectivityManager =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val networkSelector = HomeWifiNetworkSelector(context)

    fun createBoundSocket(port: Int): BoundHomeGatewaySocket {
        require(port in 1024..65535) { "Gateway UDP port is invalid." }

        val network = networkSelector.requireValidatedHomeWifi()
        requireStillValidWifi(network)
        requireNoActiveVpn()

        val socket = DatagramSocket(null)
        try {
            // Bind the socket to the chosen physical Wi-Fi before binding its port.
            network.bindSocket(socket)
            socket.bind(InetSocketAddress("0.0.0.0", port))

            // Android requires a duplicated descriptor before closing the
            // original DatagramSocket on API levels below 29. Always duplicate
            // so ownership transfer is consistent across supported versions.
            ParcelFileDescriptor.fromDatagramSocket(socket).use { original ->
                original.dup().use { duplicate ->
                    return BoundHomeGatewaySocket(duplicate.detachFd(), network)
                }
            }
        } finally {
            socket.close()
        }
    }

    private fun requireStillValidWifi(network: Network) {
        val capabilities = connectivityManager.getNetworkCapabilities(network)
            ?: throw IllegalStateException("The selected home Wi-Fi network is no longer available.")
        check(
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        ) {
            "The selected home Wi-Fi network is no longer validated."
        }
    }

    private fun requireNoActiveVpn() {
        val active = connectivityManager.activeNetwork ?: return
        val capabilities = connectivityManager.getNetworkCapabilities(active) ?: return
        check(!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            "Turn off the remote VPN connection before starting Home Gateway mode."
        }
    }
}

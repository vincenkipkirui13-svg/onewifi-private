package com.onewifi.privateapp

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.ParcelFileDescriptor
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

internal data class BoundHomeGatewayEgressSocket(val fileDescriptor: Int, val network: Network)

/**
 * Creates outbound TCP/UDP sockets on the selected validated physical home
 * Wi-Fi. The returned descriptor is handed to the native egress broker; once
 * JNI accepts it, Rust owns the descriptor and closes it exactly once.
 * Sockets are rejected if the selected Wi-Fi or active network has changed.
 */
internal class HomeGatewayEgressSocketFactory(context: Context) {
    private val connectivityManager =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val networkSelector = HomeWifiNetworkSelector(context)

    fun createTcpSocket(
        destination: InetAddress,
        port: Int,
        connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS
    ): BoundHomeGatewayEgressSocket {
        HomeGatewayEgressPolicy.validate(destination, port)
        require(connectTimeoutMs in 1..MAX_CONNECT_TIMEOUT_MS) {
            "Egress TCP connection timeout is invalid."
        }
        val network = requireValidatedHomeWifi()
        val socket = Socket()
        try {
            network.bindSocket(socket)
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(destination, port), connectTimeoutMs)
            ParcelFileDescriptor.fromSocket(socket).use { original ->
                original.dup().use { duplicate ->
                    return BoundHomeGatewayEgressSocket(duplicate.detachFd(), network)
                }
            }
        } finally {
            socket.close()
        }
    }

    fun createUdpSocket(destination: InetAddress, port: Int): BoundHomeGatewayEgressSocket {
        HomeGatewayEgressPolicy.validate(destination, port)
        val network = requireValidatedHomeWifi()
        val socket = DatagramSocket(null)
        try {
            network.bindSocket(socket)
            socket.bind(InetSocketAddress(0))
            socket.connect(InetSocketAddress(destination, port))
            ParcelFileDescriptor.fromDatagramSocket(socket).use { original ->
                original.dup().use { duplicate ->
                    return BoundHomeGatewayEgressSocket(duplicate.detachFd(), network)
                }
            }
        } finally {
            socket.close()
        }
    }

    private fun requireValidatedHomeWifi(): Network {
        val network = networkSelector.requireValidatedHomeWifi()
        val capabilities = connectivityManager.getNetworkCapabilities(network)
            ?: throw IllegalStateException("The selected home Wi-Fi network is no longer available.")
        check(
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        ) { "Outbound gateway sockets require validated physical home Wi-Fi." }
        val active = connectivityManager.activeNetwork
        if (active != null) {
            val activeCapabilities = connectivityManager.getNetworkCapabilities(active)
            check(active == network &&
                activeCapabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true
            ) { "The active network changed; home gateway egress is blocked." }
        }
        return network
    }

    companion object {
        // The native broker expires socket hand-offs after five seconds. Keep
        // TCP connect attempts shorter so a slow endpoint cannot monopolize
        // the single Android socket worker beyond the request lifetime.
        const val DEFAULT_CONNECT_TIMEOUT_MS = 4_000
        const val MAX_CONNECT_TIMEOUT_MS = 15_000
    }
}

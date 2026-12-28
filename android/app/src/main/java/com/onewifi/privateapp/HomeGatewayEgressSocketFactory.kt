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
        // A missing active network or missing capabilities is not evidence
        // that the selected Wi-Fi is still the device's usable default route.
        // Fail closed rather than accepting an ambiguous network transition.
        val active = connectivityManager.activeNetwork
        check(active != null && active == network) {
            "The active network changed or is unavailable; home gateway egress is blocked."
        }
        val activeCapabilities = connectivityManager.getNetworkCapabilities(active)
        check(
            activeCapabilities != null &&
                activeCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                activeCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                activeCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                !activeCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        ) { "The active network is not validated physical home Wi-Fi; gateway egress is blocked." }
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


/**
 * Parses only canonical dotted-decimal IPv4 literals. This deliberately avoids
 * InetAddress hostname resolution so malformed/native request data can never
 * trigger DNS lookups on the gateway phone.
 */
internal object HomeGatewayIpv4AddressParser {
    fun parse(value: String): InetAddress {
        val parts = value.split('.')
        require(parts.size == 4) { "Egress destination must be a dotted-decimal IPv4 literal." }
        val octets = ByteArray(4) { index ->
            val part = parts[index]
            require(part.isNotEmpty() && part.all { it in '0'..'9' }) {
                "Egress destination contains a non-decimal IPv4 octet."
            }
            require(part == "0" || !part.startsWith('0')) {
                "Egress destination IPv4 octets must not contain leading zeros."
            }
            val number = part.toIntOrNull()
                ?: throw IllegalArgumentException("Egress destination IPv4 octet is out of range.")
            require(number in 0..255) { "Egress destination IPv4 octet is out of range." }
            number.toByte()
        }
        return InetAddress.getByAddress(octets)
    }
}

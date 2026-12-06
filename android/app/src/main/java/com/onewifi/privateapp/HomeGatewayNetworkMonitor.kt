package com.onewifi.privateapp

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Watches the exact Wi-Fi network bound to the home UDP socket.
 * Any loss, validation downgrade, or replacement stops the native listener.
 */
internal class HomeGatewayNetworkMonitor(
    context: Context,
    private val selectedNetwork: Network,
    private val onNetworkLost: (String) -> Unit
) : AutoCloseable {
    private val connectivityManager =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val stopped = AtomicBoolean(false)

    private val wifiCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (network != selectedNetwork) {
                fail("A different Wi-Fi network became available; the gateway was stopped.")
            }
        }

        override fun onLost(network: Network) {
            if (network == selectedNetwork) {
                fail("The selected home Wi-Fi disconnected; the gateway was stopped.")
            }
        }

        override fun onCapabilitiesChanged(
            network: Network,
            capabilities: NetworkCapabilities
        ) {
            if (network == selectedNetwork && !isValidatedWifi(capabilities)) {
                fail("The selected home Wi-Fi lost validation; the gateway was stopped.")
            }
        }
    }

    private val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (network != selectedNetwork) {
                fail("The active network changed away from home Wi-Fi; the gateway was stopped.")
            }
        }

        override fun onLost(network: Network) {
            if (network == selectedNetwork) {
                fail("The active home Wi-Fi network was lost; the gateway was stopped.")
            }
        }

        override fun onCapabilitiesChanged(
            network: Network,
            capabilities: NetworkCapabilities
        ) {
            if (network == selectedNetwork && !isValidatedWifi(capabilities)) {
                fail("Home Wi-Fi is no longer validated; the gateway was stopped.")
            }
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                fail("A VPN became active; the home gateway was stopped.")
            }
        }
    }

    fun start() {
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            .build()
        connectivityManager.registerNetworkCallback(request, wifiCallback)
        try {
            connectivityManager.registerDefaultNetworkCallback(defaultCallback)
            val capabilities = connectivityManager.getNetworkCapabilities(selectedNetwork)
            if (capabilities == null || !isValidatedWifi(capabilities)) {
                fail("The selected home Wi-Fi is no longer validated; the gateway was stopped.")
            }
            val active = connectivityManager.activeNetwork
            if (active != selectedNetwork) {
                fail("Home Wi-Fi is no longer the active network; the gateway was stopped.")
            }
        } catch (error: Exception) {
            close()
            throw error
        }
    }

    private fun isValidatedWifi(capabilities: NetworkCapabilities): Boolean =
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
            !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)

    private fun fail(reason: String) {
        if (stopped.compareAndSet(false, true)) onNetworkLost(reason)
    }

    override fun close() {
        stopped.set(true)
        try {
            connectivityManager.unregisterNetworkCallback(wifiCallback)
        } catch (_: IllegalArgumentException) {
            // Callback was not registered or was already unregistered.
        }
        try {
            connectivityManager.unregisterNetworkCallback(defaultCallback)
        } catch (_: IllegalArgumentException) {
            // Callback was not registered or was already unregistered.
        }
    }
}

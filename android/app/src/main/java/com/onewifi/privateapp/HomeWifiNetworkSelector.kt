package com.onewifi.privateapp

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities

/**
 * Selects the physical, validated Wi-Fi network that the home gateway is
 * intended to use for outbound traffic.
 *
 * This deliberately does not fall back to cellular, an arbitrary default
 * network, or a VPN transport. Callers must still protect each egress socket
 * from VPN capture before connecting it, then bind it to the returned Network.
 * No packet forwarding is implemented by this selector.
 */
internal class HomeWifiNetworkSelector(context: Context) {
    private val connectivityManager =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)

    fun requireValidatedHomeWifi(): Network {
        val wifiNetworks = connectivityManager.allNetworks.filter { network ->
            val capabilities = connectivityManager.getNetworkCapabilities(network)
                ?: return@filter false

            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }

        val active = connectivityManager.activeNetwork
        if (active != null && active in wifiNetworks) {
            return active
        }

        return when (wifiNetworks.size) {
            1 -> wifiNetworks.single()
            0 -> throw IllegalStateException(
                "No validated Wi-Fi network is available for the home gateway."
            )
            else -> throw IllegalStateException(
                "More than one validated Wi-Fi network is available; explicit selection is required."
            )
        }
    }
}

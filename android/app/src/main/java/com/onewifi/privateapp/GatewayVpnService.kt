package com.onewifi.privateapp

import android.net.VpnService
import android.content.Intent

/**
 * Android VPN service registration point.
 *
 * This foundation deliberately does not call Builder.establish(), create routes,
 * or forward packets. The WireGuard tunnel engine and gateway forwarding must be
 * integrated and tested before this service is allowed to carry user traffic.
 */
class GatewayVpnService : VpnService() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Fail closed until the real, audited tunnel engine is integrated.
        stopSelf(startId)
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        stopSelf()
        super.onRevoke()
    }
}

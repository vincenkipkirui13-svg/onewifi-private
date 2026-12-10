package com.onewifi.privateapp

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** Fail-closed destination policy for future gateway egress sockets. */
internal object HomeGatewayEgressPolicy {
    fun validate(address: InetAddress, port: Int) {
        require(port in 1..65535) { "Egress destination port is invalid." }
        require(isPublicUnicast(address)) {
            "Egress destination must be a globally routable unicast address."
        }
    }

    internal fun isPublicUnicast(address: InetAddress): Boolean {
        if (address.isAnyLocalAddress || address.isLoopbackAddress ||
            address.isLinkLocalAddress || address.isSiteLocalAddress ||
            address.isMulticastAddress
        ) return false
        return when (address) {
            is Inet4Address -> isPublicIpv4(address.address)
            is Inet6Address -> isPublicIpv6(address.address)
            else -> false
        }
    }

    private fun isPublicIpv4(bytes: ByteArray): Boolean {
        if (bytes.size != 4) return false
        val a = bytes[0].toInt() and 0xff
        val b = bytes[1].toInt() and 0xff
        val c = bytes[2].toInt() and 0xff
        if (a == 0 || a == 10 || a == 127 || a >= 224) return false
        if (a == 100 && b in 64..127) return false
        if (a == 169 && b == 254) return false
        if (a == 172 && b in 16..31) return false
        if (a == 192 && (b == 0 || b == 168)) return false
        if (a == 192 && b == 88 && c == 99) return false
        if (a == 198 && (b == 18 || b == 19)) return false
        if (a == 203 && b == 0 && c == 113) return false
        if (a == 198 && b == 51 && c == 100) return false
        return true
    }

    private fun isPublicIpv6(bytes: ByteArray): Boolean {
        if (bytes.size != 16) return false
        val first = bytes[0].toInt() and 0xff
        val second = bytes[1].toInt() and 0xff
        val third = bytes[2].toInt() and 0xff
        val fourth = bytes[3].toInt() and 0xff
        if (first !in 0x20..0x3f) return false
        // IANA special-purpose 2001::/23 and deprecated 6to4 2002::/16.
        if (first == 0x20 && second == 0x01 && third <= 0x01) return false
        if (first == 0x20 && second == 0x02) return false
        // Documentation prefix 2001:db8::/32.
        if (first == 0x20 && second == 0x01 &&
            third == 0x0d && fourth == 0xb8
        ) return false
        return true
    }
}

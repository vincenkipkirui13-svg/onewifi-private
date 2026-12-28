package com.onewifi.privateapp

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** Fail-closed destination policy for experimental TCP/UDP gateway egress sockets. */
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
        // IETF protocol assignments (192.0.0.0/24) and TEST-NET-1 (192.0.2.0/24).
        if (a == 192 && b == 0 && (c == 0 || c == 2)) return false
        if (a == 192 && b == 168) return false
        if (a == 192 && b == 88 && c == 99) return false
        // AMT relay anycast is special-use, not general public unicast.
        if (a == 192 && b == 52 && c == 193) return false
        // AS112-v4 and other special-use destinations are not public egress.
        if (a == 192 && b == 31 && c == 196) return false
        if (a == 192 && b == 175 && c == 48) return false
        if (a == 198 && (b == 18 || b == 19)) return false
        if (a == 203 && b == 0 && c == 113) return false
        if (a >= 240) return false
        if (a == 198 && b == 51 && c == 100) return false
        return true
    }

    private fun isPublicIpv6(bytes: ByteArray): Boolean {
        if (bytes.size != 16) return false
        val first = bytes[0].toInt() and 0xff
        val second = bytes[1].toInt() and 0xff
        // NAT64 translation prefixes can encode private or otherwise blocked
        // IPv4 destinations while appearing as IPv6 addresses. Check these
        // reserved prefixes before the general global-unicast range filter.
        // Block the well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48.
        if (first == 0x00 && second == 0x64 &&
            (bytes[2].toInt() and 0xff) == 0xff &&
            (bytes[3].toInt() and 0xff) == 0x9b
        ) {
            val thirdWord = bytes[4].toInt() and 0xff
            val fourthWord = bytes[5].toInt() and 0xff
            if ((thirdWord == 0 && fourthWord == 0 &&
                    bytes.sliceArray(6..11).all { it == 0.toByte() }) ||
                (thirdWord == 0 && fourthWord == 1)
            ) return false
        }

        if (first !in 0x20..0x3f) return false

        // Exclude IETF protocol-assignment/special-purpose space 2001::/23.
        if (first == 0x20 && second == 0x01 &&
            (bytes[2].toInt() and 0xff) < 0x02
        ) return false

        // Exclude 6to4 transition addresses (2002::/16).
        if (first == 0x20 && second == 0x02) return false

        // Documentation prefixes (2001:db8::/32 and 3fff::/20).
        if (first == 0x20 && second == 0x01 &&
            (bytes[2].toInt() and 0xff) == 0x0d &&
            (bytes[3].toInt() and 0xff) == 0xb8
        ) return false

        // Documentation-only IPv6 allocation (3fff::/20).
        if (first == 0x3f && (second and 0xf0) == 0xf0) return false
        return true
    }
}
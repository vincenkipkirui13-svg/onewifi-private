package com.onewifi.privateapp

import java.net.InetAddress
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HomeGatewayEgressPolicyTest {
    @Test fun acceptsPublicIpv4AndIpv6Destinations() {
        assertTrue(HomeGatewayEgressPolicy.isPublicUnicast(InetAddress.getByName("1.1.1.1")))
        assertTrue(HomeGatewayEgressPolicy.isPublicUnicast(InetAddress.getByName("192.0.1.1")))
        assertTrue(HomeGatewayEgressPolicy.isPublicUnicast(InetAddress.getByName("2606:4700:4700::1111")))
    }

    @Test fun rejectsPrivateLocalAndSpecialIpv4Ranges() {
        val blocked = listOf("10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1",
            "169.254.1.1", "100.64.0.1", "198.18.0.1", "224.0.0.1", "0.0.0.0",
            "255.255.255.255", "192.0.0.1", "192.0.2.1", "192.31.196.1", "192.52.193.1", "192.88.99.1",
            "192.175.48.1", "198.51.100.1", "203.0.113.1", "240.0.0.1")
        blocked.forEach { address ->
            assertFalse("$address must be blocked", HomeGatewayEgressPolicy.isPublicUnicast(InetAddress.getByName(address)))
        }
    }

    @Test fun rejectsNonGlobalIpv6Ranges() {
        val blocked = listOf(
            "::", "::1", "fe80::1", "fc00::1", "ff02::1",
            "2001:db8::1", "2001::1", "2001:1::1", "2002:c000:0204::1",
            "64:ff9b::a00:1", "64:ff9b:1::a00:1",
            "3fff::1", "3fff:ffff::1"
        )
        blocked.forEach { address ->
            assertFalse("$address must be blocked", HomeGatewayEgressPolicy.isPublicUnicast(InetAddress.getByName(address)))
        }
    }

    @Test fun parsesOnlyCanonicalIpv4LiteralsWithoutHostnameResolution() {
        assertTrue(HomeGatewayIpv4AddressParser.parse("1.1.1.1").hostAddress == "1.1.1.1")
        assertTrue(HomeGatewayIpv4AddressParser.parse("255.255.255.255").hostAddress == "255.255.255.255")
        val invalid = listOf(
            "example.com", "1.1.1", "256.1.1.1", "01.1.1.1", "1.1.1.-1", "1.1.1.1.",
            "::1", "1.1.1.1:80", " 1.1.1.1", "1.1.1.1 ", "+1.1.1.1",
            "1..1.1", "1.1.1.999", "１２.1.1.1"
        )
        invalid.forEach { value ->
            try {
                HomeGatewayIpv4AddressParser.parse(value)
                throw AssertionError("$value must be rejected")
            } catch (_: IllegalArgumentException) { }
        }
    }

    @Test fun tcpConnectTimeoutFitsInsideNativeSocketHandoffDeadline() {
        assertTrue(
            "TCP connect timeout must leave time for the native five-second handoff to complete",
            HomeGatewayEgressSocketFactory.DEFAULT_CONNECT_TIMEOUT_MS < 5_000
        )
    }

    @Test fun validatesPortRange() {
        val publicAddress = InetAddress.getByName("1.1.1.1")
        listOf(0, -1, 65536).forEach { port ->
            try {
                HomeGatewayEgressPolicy.validate(publicAddress, port)
                throw AssertionError("Port $port should be rejected")
            } catch (_: IllegalArgumentException) { }
        }
        HomeGatewayEgressPolicy.validate(publicAddress, 443)
    }
}
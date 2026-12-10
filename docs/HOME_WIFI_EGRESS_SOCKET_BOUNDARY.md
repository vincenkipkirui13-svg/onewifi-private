# Home-Wi-Fi-bound egress socket boundary

**Status:** Android socket factory and destination policy implemented as groundwork. The native userspace packet stack does not yet request these sockets; this is not end-to-end forwarding.

## Socket creation contract

- Resolve a destination only through a resolver bound to the selected Android Network (DNS integration remains pending).
- Pass a resolved InetAddress and nonzero destination port to HomeGatewayEgressSocketFactory.
- Reject loopback, private, link-local, multicast, unspecified, CGNAT/shared, documentation, and other non-global destinations before opening a socket.
- Re-check that the selected network is validated physical Wi-Fi and remains the active non-VPN network.
- Bind each TCP or UDP socket to that exact Android Network before connecting.
- Duplicate the descriptor and transfer ownership explicitly; close the Kotlin socket and original descriptor wrapper on every path.
- Native code must adopt the descriptor once, enforce per-flow byte/time limits, and close it on flow expiry, peer revocation, Wi-Fi loss, lease loss, or service shutdown.

## Security limits

This policy intentionally rejects private and local destinations to prevent an authenticated family peer from using ONEWIFI as a proxy into the home LAN or Android loopback services. It also rejects CGNAT/shared IPv4 space and non-global IPv6 ranges. DNS resolution and rebinding defenses must be implemented before this policy is used in a live packet path.

## Still not implemented

- JNI request/response broker from the Rust stack to this Android factory.
- Per-flow socket admission and quotas connected to FlowPolicy.
- TCP/UDP packet-to-socket framing, response reinjection and cleanup.
- DNS resolver bound to the selected Wi-Fi.
- End-to-end HTTPS/DNS validation and public endpoint/relay reachability.

vpnReady must remain false. No UI or service path should claim traffic is forwarded.

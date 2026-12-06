# ONEWIFI user-space network stack spike assessment

Status: evaluation only. No production dependency has been added and no packet forwarding is enabled.

Date reviewed: 2026-12-06

## Candidate

Evaluate `netstack-smoltcp` 0.2.5 as an isolated prototype behind an ONEWIFI-owned adapter. Do not treat this as approval for production use.

Repository: https://github.com/cavivie/netstack-smoltcp
License declared by upstream: MIT OR Apache-2.0.
Declared minimum Rust version: 1.91.
Its manifest depends on smoltcp 0.14 and exposes optional TCP and UDP handling, packet input/output, a TCP listener, and a UDP socket. Upstream lists `aarch64-linux-android` as a supported target. Upstream's latest changelog entry reviewed here is 0.2.5 (2026-11-05), updating smoltcp to 0.14.

## Fit with ONEWIFI

Potentially useful:
- Converts IP packets from a virtual packet interface into TCP streams and UDP datagrams.
- Exposes packet input/output and stream/datagram APIs that can be adapted to ONEWIFI's authenticated peer registry.
- The declared Android arm64 target matches the current CI native target.
- The permissive dual license is compatible in principle, subject to checking the exact dependency and license files before vendoring or release.

Not solved by this crate:
- It is not a complete VPN gateway, NAT implementation, or Android Wi-Fi egress manager.
- ONEWIFI still owns peer authentication, per-peer source ownership, outbound destination policy, per-peer flow tracking, reverse-flow routing, DNS policy, and socket lifecycle.
- It does not itself prove that an outbound socket uses the intended home Wi-Fi network or avoids VPN capture.
- It does not provide end-to-end return packet delivery to the correct WireGuard peer without ONEWIFI's dispatcher and flow mapping.

## Important risks and constraints

1. The upstream crate requires Rust 1.91. Current CI uses the stable Rust toolchain, so the spike must record the actual compiler version and fail clearly if it is below 1.91.
2. The upstream README says Android arm64 is supported, but its platform list also says only popular targets are mainly tested. A successful cross-compile is necessary but not sufficient; run Android device tests.
3. smoltcp documents TCP limitations including no congestion control, no SACK, and no packetization-layer path MTU discovery. These are material performance and reliability concerns for a general internet tunnel. The spike must not imply production-grade general TCP behavior.
4. Audit the exact release source, transitive dependencies, license files, open issues, and maintenance activity before pinning or shipping it.
5. Android egress must be explicit. Where a VpnService owns the relevant sockets, use its protect mechanism to prevent tunnel recursion; bind sockets to the selected Android Network when Wi-Fi selection is required. Check every return value and fail closed. Do not assume protect() or network binding is available from an unrelated service context.

## Isolated spike scope

Keep the experiment separate from `android/gateway-native/Cargo.toml` and the production listener.

1. Create a small standalone Rust spike crate pinned to `netstack-smoltcp = 0.2.5`.
2. Compile and run host-side tests using synthetic IPv4 TCP and UDP packets; verify packet-in, stream/datagram extraction, packet-out, malformed input rejection, and bounded resource behavior.
3. Cross-compile the spike for `aarch64-linux-android` with the same NDK/toolchain family used by ONEWIFI CI.
4. Add an Android-only socket experiment that proves the egress socket is bound to the chosen Wi-Fi Network and, if it is owned by a VpnService, protected from VPN capture. No real user traffic or forwarding is enabled.
5. Measure memory/CPU with multiple simultaneous synthetic flows and document unsupported behavior, MTU, fragmentation, DNS, ICMP, IPv6, timeout, and cancellation semantics.
6. Reject the candidate if its API cannot support strict per-peer flow ownership, deterministic shutdown, bounded memory, or Android egress control.

## Promotion gate

Only consider integration after all spike tests pass, the exact dependency tree and licenses are reviewed, TCP limitations are accepted or another stack is chosen, and the Android socket behavior is verified on a real device. Any later production integration must retain ONEWIFI's existing per-peer flow authorization and revocation checks.

Until then, the UDP listener continues to discard authenticated inner packets. ONEWIFI does not yet provide remote internet access through the home phone.

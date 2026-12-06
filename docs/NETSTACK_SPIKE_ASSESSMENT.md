# ONEWIFI user-space network stack spike assessment

Status: evaluation only. No production dependency has been added and no packet forwarding is enabled.

Date reviewed: 2026-12-06

## Candidate

Evaluate `netstack-smoltcp` 0.2.5 as an isolated prototype behind an ONEWIFI-owned adapter. Do not treat this as approval for production use.

Upstream: https://github.com/cavivie/netstack-smoltcp
License declared upstream: MIT OR Apache-2.0.
Declared minimum Rust version: 1.91.
The manifest depends on smoltcp 0.14. Upstream exposes packet input/output, TCP listener/stream, UDP socket, IP filters, and lists `aarch64-linux-android` as a supported target. The reviewed changelog's latest entry is 0.2.5 (2026-11-05), updating smoltcp to 0.14.

## Fit with ONEWIFI

Potentially useful:
- Converts IP packets from a virtual packet interface into TCP streams and UDP datagrams.
- Exposes packet input/output and stream/datagram APIs that can be adapted to ONEWIFI's authenticated peer registry.
- The declared Android arm64 target matches the current CI native target.
- The permissive dual license is compatible in principle, subject to checking exact release and transitive license files before shipping.

Not solved by this crate:
- It is not a complete VPN gateway, NAT implementation, or Android Wi-Fi egress manager.
- ONEWIFI still owns peer authentication, per-peer source ownership, outbound destination policy, per-peer flow tracking, reverse-flow routing, DNS policy, and socket lifecycle.
- It does not prove outbound sockets use the intended home Wi-Fi network or avoid VPN capture.
- It does not deliver return packets to the correct WireGuard peer without ONEWIFI's dispatcher and flow mapping.

## Important risks and constraints

1. The crate requires Rust 1.91. Current CI uses the stable Rust toolchain; the spike records the actual compiler version and must fail clearly below 1.91.
2. Android arm64 is listed as supported, but upstream says only popular targets are mainly tested. Cross-compilation is necessary, not sufficient; real-device testing remains required.
3. smoltcp documents TCP limitations including no congestion control, no SACK, and no packetization-layer path MTU discovery. These are material performance and reliability concerns for a general internet tunnel.
4. **Resource-exhaustion concern found in upstream TCP path:** the reviewed implementation uses unbounded Tokio channels for accepted TCP streams and socket creation, plus a dynamically growing TCP socket map. The per-socket buffers are configurable, but the number of simultaneous connections is not bounded by the exposed builder API. This is not acceptable for ONEWIFI's untrusted peer traffic until ONEWIFI adds a strict admission/concurrency cap or a different implementation is selected. The isolated spike must stress connection floods and demonstrate a hard global cap before promotion.
5. Audit exact release source, transitive dependencies, license files, open issues, and maintenance activity before pinning or shipping.
6. Android egress must be explicit. Where a VpnService owns the relevant sockets, use its protect mechanism to prevent tunnel recursion; bind sockets to the selected Android Network when Wi-Fi selection is required. Check every return value and fail closed. Do not assume protect() is available from an unrelated service context.

## Isolated spike scope

Keep the experiment separate from `android/gateway-native/Cargo.toml` and the production listener.

1. Pin `netstack-smoltcp = 0.2.5` in a standalone experiment crate.
2. Compile and test the builder/API surface with synthetic TCP/UDP stack configuration.
3. Cross-compile the experiment for `aarch64-linux-android` using the same NDK/toolchain family as ONEWIFI CI.
4. Add packet-level tests for TCP/UDP extraction, packet-out, malformed input, and bounded resources before attempting Android egress.
5. Add a separate Android-only socket experiment to prove binding to the selected Wi-Fi Network and, if owned by a VpnService, protection from VPN capture. No real user traffic or forwarding is enabled.
6. Measure memory/CPU with multiple simultaneous synthetic flows and document unsupported behavior, MTU, fragmentation, DNS, ICMP, IPv6, timeout, and cancellation semantics.
7. Reject the candidate if its API cannot support strict per-peer flow ownership, deterministic shutdown, bounded memory, or Android egress control.

## Promotion gate

Only consider integration after all spike tests pass, the exact dependency tree and licenses are reviewed, TCP limitations are accepted or another stack is chosen, the TCP concurrency cap is proven, and Android socket behavior is verified on a real device. Any later production integration must retain ONEWIFI's existing per-peer flow authorization and revocation checks.

Until then, the UDP listener continues to discard authenticated inner packets. ONEWIFI does not yet provide remote internet access through the home phone.

# ONEWIFI user-space network stack spike assessment

Status: evaluation only. No production dependency has been added and no packet forwarding is enabled.

Date reviewed: 2026-12-06

## Candidate A: netstack-smoltcp wrapper

Evaluate `netstack-smoltcp` 0.2.5 only as an isolated prototype behind an ONEWIFI-owned adapter. Do not treat it as approved for production use.

Upstream: https://github.com/cavivie/netstack-smoltcp
License declared upstream: MIT OR Apache-2.0.
Declared minimum Rust version: 1.91.
The manifest depends on smoltcp 0.14. Upstream exposes packet input/output, TCP listener/stream, UDP socket, IP filters, and lists `aarch64-linux-android` as a supported target. The reviewed changelog's latest entry is 0.2.5 (2026-11-05), updating smoltcp to 0.14.

### Fit and verified spike scope

The wrapper converts IP packets from a virtual packet interface into TCP streams and UDP datagrams. It exposes packet input/output and stream/datagram APIs that could be adapted to ONEWIFI's authenticated peer registry.

The isolated experiment now:
- Initializes the wrapper's TCP/UDP builder.
- Confirms invalid ICMP-without-TCP configuration is rejected.
- Injects a synthetic IPv4 UDP packet and checks the extracted payload and socket addresses.
- Injects a UDP response and checks that a valid IPv4 UDP response packet is emitted.
- Cross-compiles for Android arm64 in CI.

Build #322 passed all workflow steps, including these tests and debug APK assembly. This proves only the isolated library API and synthetic packet path; it does not prove Android egress, NAT, internet connectivity, or real-device operation.

### Important wrapper risk

**Do not promote this wrapper to production.** Its reviewed TCP implementation uses unbounded Tokio channels for accepted TCP streams and socket creation, plus a dynamically growing TCP socket map. The builder API does not expose a hard global concurrent TCP connection limit. Per-socket buffer sizes do not cap the number of sockets. This is not acceptable for ONEWIFI's untrusted peer traffic until a strict global admission cap and deterministic shutdown can be demonstrated.

Other limitations and constraints:
- smoltcp's documented TCP limitations include no SACK and no packetization-layer path MTU discovery. Congestion control support must be checked against the exact version/configuration rather than inferred from the wrapper.
- Audit exact release source, transitive dependencies, license files, open issues, and maintenance activity before pinning or shipping.
- Android egress must be explicit. Where a VpnService owns the relevant sockets, use its protect mechanism to prevent tunnel recursion; bind sockets to the selected Android Network when Wi-Fi selection is required. Check every return value and fail closed. Do not assume protect() is available from an unrelated service context.

## Candidate B: direct smoltcp 0.14 with ONEWIFI-owned bounded socket admission

The next candidate to investigate is using smoltcp directly, without the `netstack-smoltcp` wrapper's TCP listener/stream dispatcher.

smoltcp 0.14 exposes `SocketStorage::EMPTY` and permits `SocketSet::new` to be backed by a fixed-size storage slice. Its documented `SocketSet::add` panics if that fixed storage is full. Therefore ONEWIFI must check capacity and reject a new connection **before** calling `add`; the panic must never be used as normal admission control.

Proposed prototype constraints:
1. Allocate a fixed number of socket slots at stack construction. No dynamically growing socket storage.
2. Define a small, explicit maximum number of active TCP sockets across all peers, not merely per peer.
3. Reserve capacity before creating a TCP socket; reject/drop new SYN/connection attempts when full.
4. Track each socket handle with its authenticated ONEWIFI peer owner and exact flow tuple.
5. Release the slot on every close, timeout, peer revocation, stack shutdown, and error path.
6. Bound packet queues and all per-socket RX/TX buffers; calculate the worst-case memory budget before enabling the feature.
7. Add stress tests proving that connection floods never exceed the socket cap or memory budget and that one peer cannot consume another peer's reserved capacity.
8. Cross-compile for Android arm64, then test the stack and egress abstraction on a real Android device before any production integration.

This is a design direction, not yet an implementation or a claim that direct smoltcp solves NAT, Android egress, or reverse-flow routing. The exact smoltcp feature set, interface/device adapter, poll loop, buffer sizing, license tree, and behavior under resource pressure still require verification.

## What neither candidate solves by itself

Neither crate is a complete VPN gateway, NAT implementation, or Android Wi-Fi egress manager. ONEWIFI still owns:
- Peer authentication and per-peer source ownership.
- Destination policy and per-peer flow tracking.
- Reverse-flow routing to the correct authenticated peer.
- DNS policy and IPv6 behavior.
- Protected egress socket lifecycle and Wi-Fi network binding.
- Stop/crash/Wi-Fi-loss behavior and deterministic cleanup.

## Android egress requirements

The Android home service needs a deliberate path from authenticated WireGuard plaintext to the selected home Wi-Fi network and back. Where a VpnService owns the egress sockets, protect them from VPN capture and bind them to the intended Android Network where required. Check every return value and fail closed. No user traffic should be sent during the isolated spike.

## Promotion gate

Do not integrate either candidate into the production gateway until:
- The selected stack has a hard global socket and memory bound, proven by flood tests.
- Peer ownership and reverse-flow isolation tests pass.
- Deterministic cleanup is proven for peer revocation, timeouts, Wi-Fi loss, and shutdown.
- Exact dependency tree and licenses are reviewed.
- Android socket protection and Wi-Fi binding are verified on a real device.
- DNS, MTU/fragmentation, ICMP, IPv6, and failure behavior are specified and tested.

Until then, the UDP listener continues to discard authenticated inner packets. ONEWIFI does not yet provide remote internet access through the home phone.

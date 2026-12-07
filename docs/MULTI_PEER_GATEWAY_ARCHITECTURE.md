# ONEWIFI Multi-Peer Android Gateway Architecture

Date: 2026-12-03
Status: Architecture direction selected for a controlled prototype; not production-approved.

## Decision

Replace the current one-peer `libwgslirpy` gateway experiment with a purpose-built multi-peer userspace gateway built around Cloudflare BoringTun and a single Android UDP listener. Keep the existing `libwgslirpy` bridge isolated as a one-peer experiment until the replacement passes its own tests; do not connect the existing peer queue to it.

The strongest reference found is the public Apache-2.0 Android project `ian52n/vpn-frontend`. Its exit-node service uses one UDP socket, a single Rust BoringTun `TunnelManager` that owns multiple per-peer `Tunn` sessions, a peer-key map, an IP-to-peer map, and shared TCP/UDP forwarding managers. Its README reports real TCP/UDP internet forwarding between two physical phones, but it is explicitly a prototype, uses same-LAN HTTP peer discovery, and does not establish production-grade multi-device or internet-wide discovery. Treat it as an implementation reference, not as a dependency or proof that ONEWIFI is ready.

Reference sources:
- https://github.com/ian52n/vpn-frontend
- https://github.com/cloudflare/boringtun
- https://github.com/vi/wgslirpy
- https://github.com/vi/wgserve

## Target data plane

```
Remote Android A (WireGuard client) ─┐
Remote Android B (WireGuard client) ─┼─ encrypted UDP ─> Home Android
Remote Android C (WireGuard client) ─┘                    |
                                                        one UDP socket
                                                             |
                                                 multi-peer BoringTun manager
                                                             |
                                               authenticated inner IP packet
                                                             |
                                           per-peer address + flow ownership
                                                             |
                                             shared TCP proxy / UDP NAT
                                                             |
                                          ordinary home-phone network sockets
                                                             |
                                                    home Wi-Fi internet
```

The home phone must not route packets into its own Android `VpnService` TUN. It terminates WireGuard in userspace and opens normal outbound sockets on the selected Android `Network`. This avoids assuming root access, iptables, or kernel IP forwarding are available.

## Native manager responsibilities

Implement a dedicated Rust `MultiPeerGateway` with these responsibilities:

1. Own exactly one gateway private key and derive its public key once.
2. Own one UDP socket/listener for the gateway endpoint; never launch one independent engine per family member on the same port.
3. Maintain a bounded registry keyed by canonical peer public key and a reverse map from assigned tunnel IP to peer identity.
4. Create one BoringTun `Tunn` state machine per approved peer, with unique local indices and independently tracked handshake/session state.
5. Authenticate and demultiplex inbound WireGuard messages to the correct peer session. Do not use an unbounded linear trial across every peer for every packet. If initial handshake packets require candidate trials, cap peer count and rate-limit that path; use receiver-index routing for established sessions after validating the protocol handling.
6. Associate each peer's authenticated remote UDP endpoint with that peer only. Do not let one peer's packets overwrite another peer's endpoint.
7. Route each decrypted packet using its validated source tunnel IP and peer ownership. Reject packets whose source address does not belong to the authenticated peer.
8. Encrypt each response with the owning peer's session and send it to that peer's last authenticated endpoint.
9. Support safe peer add, revoke/remove, endpoint change, idle expiry, and shutdown without restarting unrelated peers.
10. Keep packet processing, timers, peer registry changes, and socket lifecycle synchronized without holding global locks during blocking network I/O.

## Shared userspace forwarding

Use a shared forwarding layer rather than one forwarding manager per peer:
- TCP connection keys must include the remote peer identity or tunnel source address, source port, destination address, and destination port.
- UDP NAT flow keys must include the same peer identity dimensions so two clients cannot collide.
- Every flow stores the owning peer identity and the return path must encrypt to that peer only.
- Enforce bounded TCP/UDP flow counts, idle timeouts, socket cleanup, packet-size limits, and per-peer quotas.
- Bind outbound sockets to the selected Android `Network` when available. Rebuild/rebind safely when the underlying network changes.
- Begin with IPv4 TCP/UDP and DNS validation. IPv6, ICMP, fragmentation, PMTU, and advanced protocol support remain explicit later test gates rather than silently claimed features.

## Peer installation and backend safety

The existing backend remains the source of owner approval and address allocation. The home gateway must:
- fetch only authenticated, owner-approved, non-revoked peer assignments;
- validate public keys, unique assigned addresses, peer IDs, and address-pool bounds before native registration;
- install a peer into the live native manager and receive a local success result;
- verify that the native manager reports that exact peer as installed;
- only then send a device-authenticated installation receipt to the backend;
- remove the peer locally before or as part of revocation, and fail closed if removal cannot be confirmed.

A queue fetch is not an installation receipt. A heartbeat is not an installation receipt. A successful API response is not proof that packets are being forwarded. The backend must continue reporting `vpnReady=false` until independent reachability and end-to-end egress checks are added.

## NAT traversal and relay

The multi-peer gateway does not solve reachability. A home phone behind carrier-grade NAT or a restrictive router may not accept inbound UDP. Vercel remains control-plane only and must never relay VPN packets.

A separate transport phase must test:
1. same-LAN UDP first, to validate the data plane independently of NAT;
2. external-network direct UDP reachability;
3. authenticated endpoint discovery using the same WireGuard UDP socket or an authenticated relay-registration challenge;
4. relay fallback on a UDP-capable host only if direct paths fail, with explicit bandwidth cost, privacy, abuse controls, and egress-preservation design.

If a relay is needed, it forwards encrypted WireGuard datagrams; the home phone still terminates the tunnel and performs internet egress so the public egress remains the home network.

## Security and resource limits

- Private keys remain device-local; never include them in QR codes, invitations, logs, crash reports, backend payloads, or peer configuration responses.
- Use Android Keystore-backed storage for the home gateway private key.
- Use a strict maximum peer count for the first prototype (initial test target: 2 peers, then 3); do not imply unlimited family devices.
- Validate canonical WireGuard public keys and unique /32 tunnel addresses before peer creation.
- Rate-limit unauthenticated UDP and handshake attempts; apply per-peer packet and flow limits.
- Never trust a tunnel source IP until BoringTun authenticates the packet and peer ownership is checked.
- Avoid logging full public IPs, peer keys, packet contents, or private configuration in ordinary logs.
- Stop all forwarding and report not-ready if peer ownership, session state, or return routing is ambiguous.

## Prototype test gates

1. Native Rust unit tests: add two peers, reject duplicate keys/IPs, reject malformed keys/addresses, route peer IP ownership, revoke one peer without affecting another.
2. BoringTun integration tests: two independent peers complete handshakes against one gateway identity and one UDP listener; transport packets are demultiplexed correctly.
3. Packet isolation tests: A's packet can never be encrypted or returned to B; spoofed source IPs are rejected.
4. Forwarding tests: two peers concurrently resolve DNS and open HTTPS/TCP connections; UDP flow return packets reach the correct peer.
5. Resource tests: peer and flow limits, idle expiry, malformed packet floods, and clean service shutdown.
6. Android arm64 build and APK packaging.
7. Same-LAN real-device test with two remote Android devices.
8. External-network test with egress IP verification against the home phone's selected network.
9. Screen-off, Wi-Fi change, process death, battery, thermal, and reconnect tests.

Passing a Rust build or simulated unit test does not satisfy real-device egress gates.

## Known limitations of the reference implementation

The reference project's `TunnelManager` demonstrates the multi-peer shape, but its current packet receive path iterates through every peer session trying to decapsulate a packet. That is a useful prototype starting point, not a production demultiplexer. Its README reports tests between two physical phones but does not claim a validated multi-remote-peer stress test or production internet discovery. ONEWIFI must add bounded peer counts, safer packet/session routing, per-peer isolation tests, revocation, and external-network tests before adopting this design.

## Current ONEWIFI status

- Existing `wgslirpy` native adapter: one peer per engine; experimental only.
- Backend device approval, heartbeat, peer assignment, and fail-closed endpoint metadata: implemented.
- Gateway peer queue validation: implemented.
- Installation acknowledgement: deliberately blocked until native installation can be proven.
- Multi-peer BoringTun replacement: bounded session registry and an in-memory inbound packet-processing core are implemented; receiver-index packets target one peer, handshake initiations use bounded candidate checks, and queued network responses are drained. UDP socket ownership, endpoint tracking, handshake flood controls, timers, forwarding and end-to-end tests are still not implemented.
- Actual remote traffic through home Wi-Fi: not yet verified.

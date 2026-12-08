# Gateway userspace netstack compatibility spike

**Status:** dependency and target-compatibility evaluation only. This does not route ONEWIFI traffic.

## Candidate

The native gateway crate pins `nym-smol-core = 1.21.6` as an isolated candidate. Its published API describes a pure-Rust userspace TCP/IP stack that accepts raw IP packets over a transport-agnostic channel and exposes Tokio TCP/UDP sockets plus tunnel-scoped DNS resolution. It is built on smoltcp and tokio-smoltcp.

Upstream references:
- https://docs.rs/crate/nym-smol-core/1.21.6
- https://docs.rs/nym-smol-core/1.21.6/nym_smol_core/

## Why evaluate it

The gateway receives authenticated inner IP packets from BoringTun. A userspace stack could terminate TCP/UDP flows and create ordinary outbound sockets that are explicitly bound to the validated home Wi-Fi network. This is preferable to assuming an unrooted Android app can enable kernel IP forwarding or NAT.

## What this change proves

- Cargo can resolve and compile the pinned dependency for the host test target and Android arm64 target in CI.
- The dependency remains isolated: no packet is passed to it, no socket is opened, and no DNS query is sent.
- The existing WireGuard UDP listener continues to discard authenticated inner packets.
- The backend must continue reporting `vpnReady: false`.

## Required next proof

1. Build a host-only crossed-stack test with in-memory packet channels: send a synthetic TCP flow and UDP/DNS request into the stack and verify the socket side receives them.
2. Add a gateway adapter that binds outbound sockets to the Android Wi-Fi `Network` (not cellular or a VPN), and prove TCP, UDP and DNS round trips on a test network.
3. Feed replies back into the stack and then through the correct authenticated WireGuard peer session.
4. Test lease loss, peer revocation, Wi-Fi loss, MTU, IPv4 fragmentation policy, and resource bounds.
5. Only after real end-to-end tests pass may any readiness flag change.

## Explicit non-goals

- No runtime dependency integration or packet forwarding.
- No NAT or relay selection.
- No VPN permission request or TUN creation.
- No production traffic routing and no claim of working remote internet access.

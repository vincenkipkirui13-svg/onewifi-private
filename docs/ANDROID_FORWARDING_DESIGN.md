# ONEWIFI Android home-gateway forwarding design

Status: design only; no forwarding is enabled by this document.

## Current verified boundary

- The Android home service owns one UDP socket and a bounded BoringTun peer registry.
- Authenticated peer packets are validated for IPv4 shape and assigned source address.
- Unsupported IPv6 and malformed IPv4 payloads are dropped.
- The listener currently discards authenticated inner packets. A bound UDP socket and a successful WireGuard handshake do not mean internet forwarding works.
- `WireGuardTunnelController` wraps the official Android GoBackend as a client tunnel. It is not the home-side router or an IP forwarding engine.

## The missing network path

A remote peer's decrypted IP packet needs a deliberate path from the home-side WireGuard session to the home phone's Wi-Fi egress, and the reply needs the reverse path:

`remote peer -> authenticated WireGuard -> policy/routing -> home Wi-Fi egress -> internet`

`internet reply -> home Wi-Fi ingress -> reverse mapping -> authenticated WireGuard peer -> remote peer`

The current native UDP listener has no TUN file descriptor, no IP router, no NAT/connection tracking, and no return-packet path. Do not connect decrypted packets directly to arbitrary sockets or claim that a TUN descriptor alone solves internet egress.

## Android platform constraint

Android `VpnService` creates a virtual interface for an app to read and write IP packets. It does not grant a normal app general kernel IP-forwarding/NAT privileges on the physical Wi-Fi interface. Writing a packet into a VPN TUN is not equivalent to forwarding that packet out through Wi-Fi. A non-root design therefore needs a supported user-space IP/network stack or a deliberately scoped proxy design, plus protected egress sockets and reverse-flow handling.

The existing GoBackend adapter is useful for a remote client tunnel, but it does not implement this home-gateway forwarding path.

## Candidate implementation approaches

1. **User-space IP stack and NAT/connection tracking (candidate for full-tunnel behavior).**
   - Feed authenticated IPv4 packets into a maintained user-space stack.
   - Bind outbound TCP/UDP sockets to the underlying Wi-Fi network where supported; protect them from being captured by any app VPN.
   - Maintain per-peer source ownership and flow state so replies are mapped only to the originating peer.
   - Explicitly define DNS, ICMP, MTU/fragmentation, TCP retransmission, UDP timeouts, and IPv6 policy.
   - Evaluate library maturity, Android compatibility, license, maintenance, and testability before selecting a dependency.

2. **Application-level proxy (smaller scope, not a general VPN).**
   - Provide explicitly supported TCP/UDP proxy flows rather than arbitrary IP routing.
   - Clearly disclose protocol limitations; ordinary device apps will not transparently use this without proxy configuration or a local client component.

3. **Root/kernel forwarding (not the default).**
   - Requires root or privileged system integration and is unsuitable as the baseline for ordinary family Android phones.

No approach is selected yet. Do not add a TUN-to-Wi-Fi forwarding implementation until the approach is selected and the security/test plan is reviewed.

## Android home-Wi-Fi selection prototype

The Android app now has a small, fail-closed `HomeWifiNetworkSelector` that selects only a validated network advertising both Wi-Fi transport and internet capability. It prefers the active network only when that active network is itself the validated Wi-Fi network. It refuses to guess if no suitable Wi-Fi exists or multiple candidates make selection ambiguous.

This is only network selection; it does **not** open sockets, protect sockets, or forward packets. The next Android integration must:

1. Obtain the selected `Network` while the owner-visible Home Gateway service is active.
2. Ensure every outbound socket is excluded from VPN capture with the owning `VpnService.protect(...)` API **before** connecting.
3. Bind that socket to the selected Wi-Fi `Network` before connecting or sending.
4. Check every protection/binding result and close the socket on any failure.
5. Monitor network changes and stop forwarding if the selected Wi-Fi disappears or loses validated internet capability.

Important ownership issue: the current Tokio UDP listener creates and binds its own socket in Rust. Kotlin cannot call `VpnService.protect(Socket)` on that Rust-owned socket directly. Before production egress, either create/protect/bind the socket in Android and pass an owned file descriptor into Rust with explicit lifetime/close rules, or implement and verify an equivalent native descriptor-protection bridge. Do not add a second uncoordinated VPN service or start forwarding based only on network selection.

## Required safety properties before forwarding

- A peer can emit only from its assigned tunnel address; peers cannot spoof one another.
- Return packets are delivered only to the peer owning the corresponding authenticated flow.
- Egress sockets cannot loop back into the tunnel.
- Stop, crash, Wi-Fi loss, roaming, and process death fail closed; no traffic silently escapes.
- IPv6 is either fully supported end-to-end or explicitly blocked with tests and clear UI.
- DNS behavior and leak prevention are specified and tested.
- MTU, fragmentation, packet-size limits, rate limits, and memory bounds are enforced.
- No packet payloads, private keys, or credentials are written to logs.
- The UI distinguishes UDP listener readiness, authenticated peer activity, and verified internet forwarding.

## Staged acceptance plan

1. Select and document the user-space stack/proxy approach and its license.
2. Build deterministic host-side tests for routing policy, source ownership, return-flow ownership, malformed packets, and resource limits.
3. Add an Android egress abstraction with tests proving sockets are protected from VPN capture and bound to the intended underlying network.
4. Add a disabled-by-default TUN adapter and prove start/stop, descriptor ownership, and fail-closed behavior on real Android devices.
5. Test controlled destinations and return traffic on real devices and multiple Wi-Fi/mobile network conditions.
6. Only then expose an explicit experimental forwarding toggle. Do not advertise a working remote internet connection until end-to-end tests pass.

## Current product status

ONEWIFI's home UDP listener and peer authentication are experimental foundations only. The app does not yet provide a working remote internet connection through the home phone.

## Candidate evaluation (December 2026)

The first implementation candidate is **netstack-smoltcp**, behind a small ONEWIFI-owned adapter. Its published project describes a user-space stack that converts IP packets into TCP streams and UDP datagrams, exposes packet input/output, and lists Android among its supported targets. It is dual-licensed MIT/Apache-2.0. This makes it a more suitable first prototype to evaluate than adopting a whole unrelated VPN application.

This is a **prototype candidate, not a production dependency decision**. The underlying smoltcp project documents TCP limitations, including no congestion control and no selective acknowledgements. Those limitations can affect performance and behavior on real internet paths. Before adoption, pin an exact version, inspect its transitive dependencies and license files, test Android arm64 builds, and measure memory/CPU under multiple simultaneous peers.

The prototype must connect the authenticated WireGuard peer address to the stack's packet interface, dispatch accepted TCP streams and UDP datagrams to outbound sockets, and construct replies only for the owning peer. Android's network binding APIs should select the home Wi-Fi network for egress; if a VPN service is active on that phone, outbound sockets must also be protected from VPN capture. DNS must be handled explicitly rather than relying on an implicit resolver path.

Do not add this crate to Cargo.toml yet. First implement a dependency-free flow-policy contract and host-side tests for peer ownership, destination policy, flow limits, expiry, and return-path isolation. Then build a separate throwaway spike to validate the candidate library and Android socket behavior. Promote it into the app only if the spike passes.

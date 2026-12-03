# Android Home Gateway Feasibility Decision

Date: 2026-12-03
Status: Prototype candidate selected; production transport not approved.

## Goal

Run a home-side WireGuard endpoint on an unrooted Android phone, accept an authenticated remote family peer, and proxy that peer's TCP/UDP internet traffic through the phone's ordinary Wi-Fi/mobile network without relying on Linux root-level forwarding or NAT rules.

## Findings

### Android platform boundary

Android's `VpnService` API creates a local TUN interface for traffic belonging to the VPN application/device. The app reads outgoing IP packets and writes incoming packets through the returned file descriptor. It does not expose a general-purpose API for installing kernel routes, enabling IP forwarding, or configuring iptables/NAT for arbitrary incoming peers.

The current ONEWIFI `GoBackend` dependency is the official WireGuard Android client backend. Its public API controls a client tunnel and its Android VPN interface; it is not a multi-client WireGuard server/gateway API.

### Candidate: wgslirpy / wgserve

- `vi/wgslirpy` is a Rust userspace WireGuard gateway. It uses BoringTun for WireGuard and smoltcp to decode TCP/UDP flows, then proxies those flows through ordinary host sockets. This matches the unrooted Android gateway problem more closely than kernel forwarding.
- `vi/wgserve` is an Android JNI wrapper around `libwgslirpy`, using Rust + Tokio. Its source demonstrates one possible Android native integration path.
- The upstream project documents one WireGuard peer per running wgslirpy instance. A multi-family-device design would therefore need either multiple isolated instances/listening ports or an upstream/library extension that supports multiple peers.
- The upstream project has a small codebase and its latest source history is from 2023. The Android wrapper targets an older Android Gradle/SDK setup. It is a proof-of-concept candidate, not a production-ready dependency.
- The documented implementation proxies TCP and UDP but does not provide general ICMP support. DNS, IPv4/IPv6 behavior, MTU, UDP NAT traversal, sleep/wake, and sustained throughput require independent tests.
- A home phone behind carrier-grade NAT or a restrictive router may still be unreachable. A separate NAT-traversal/relay design remains necessary; Vercel is only the control plane and must not carry VPN packets.

## Prototype integration progress

An isolated Android arm64 Rust/JNI proof-of-concept crate now exists at `android/gateway-native`, using the published `libwgslirpy` library. A narrow Kotlin bridge exposes create/configure/run/stop/destroy operations. The Android CI workflow cross-compiles the native library for arm64 and packages it into the debug APK. A local `GatewayConfigBuilder` now validates the single queued peer's canonical WireGuard public key and reserved `10.77.0.2/32`–`10.77.0.254/32` address, then creates an inbound-listening configuration with no fixed peer endpoint. The gateway private key is obtained from the device's encrypted local key store for this in-process builder only; it is not sent to the backend.

This is engine scaffolding only:
- The app does not start the native gateway automatically. The service is explicitly started only when a validated configuration is supplied; no such end-user flow is wired yet.
- A private, non-exported Android foreground service now owns the experimental native engine lifecycle. It requires an in-memory configuration supplied by a visible in-process caller; no configuration is persisted or placed in an Intent. No production caller currently supplies a peer configuration, so the service cannot yet be started by normal app UI.
- No real endpoint discovery, NAT traversal, or relay is implemented. The engine can learn the remote UDP source address after an authenticated peer initiates contact, but the home gateway still needs a reachable public UDP endpoint or a separately designed relay. A separate STUN socket cannot safely advertise the WireGuard socket's mapped UDP port; endpoint discovery must use the same bound socket or a relay/challenge design. The heartbeat API now always stores `transportReady: false` and ignores client-supplied endpoint claims until a server-verified reachability check exists.
- The validated configuration builder is not yet connected to the foreground service or an owner-facing start action. No peer installation acknowledgement is sent.
- The native engine supports one peer per instance, not a multi-peer server.
- No real-device traffic, DNS, sleep/wake, or egress test has passed yet.

The foreground service declares the Android 14+ connected-device service type and required permissions. It owns the blocking native call on a dedicated worker thread and shows a persistent notification. Stop requests are retained across the native startup race. The bridge must run its blocking native call off the UI thread. Its configuration contains a private key and must never be logged or sent to the coordination backend. Destroy the native handle only after the blocking run call has returned.

## Decision

Do not replace the current client tunnel or enable peer acknowledgements yet.

Build an isolated, one-peer Android proof of concept around the wgslirpy userspace engine. Keep it behind an explicit experimental Home Gateway state and do not publish a gateway endpoint or mark a peer installed until all local checks pass.

If the prototype cannot be built and maintained against the current Android toolchain, or if multi-peer isolation proves unreliable, evaluate a small always-on home router/Linux gateway as the supported gateway option instead of pretending an ordinary Android phone can provide kernel NAT.

## Required proof-of-concept gates

1. Build the Rust engine for Android arm64 and integrate it through a narrow JNI/Kotlin interface.
2. Keep the home gateway private key in Android Keystore-backed storage; never place it in source control, QR codes, dashboard data, or logs.
3. Start and stop the engine only from a foreground service with a persistent notification and explicit user action.
4. Establish one remote peer using device-bound public keys and a short-lived authenticated configuration.
5. Verify TCP and UDP traffic from the remote device exits through the home phone's active network. Compare public egress IPs from the remote device and home network.
6. Verify DNS behavior, MTU, reconnect after Wi-Fi changes, screen-off behavior, process death, battery use, and Android 8+ foreground-service requirements.
7. Test at least two independent remote peers before designing multi-device production provisioning.
8. Test from a genuinely external network and under CGNAT. Add a relay only after its data-plane cost and privacy model are understood.

## Safety invariants

- Until every proof gate passes, ONEWIFI must report VPN/gateway as not ready.
- Never acknowledge a peer installation based only on a queue fetch or a successful API heartbeat.
- Never return client private keys from the backend.
- Never route traffic to a gateway that has not been owner-approved, recently authenticated, and explicitly started by its owner.
- Failure must be closed: no fake connected state and no fallback that silently leaks traffic outside the intended tunnel.


## Remote Android peer provisioning client

The Android remote-mode screen now exposes an authenticated request/check action for approved remote devices. It calls `POST /api/devices/peer-config` to request or reuse a peer assignment, then calls `GET` only when the assignment is already reported as installed. The Kotlin client validates the returned gateway public key, endpoint hostname and port, assigned tunnel address, and allowed-route values before representing any peer configuration in memory.

The client never sends the remote device's private key and never starts the VPN from this response. Expected waiting states (gateway offline, awaiting gateway installation, or endpoint not verified) are displayed as non-connected states. The API's current heartbeat policy deliberately keeps `transportReady=false`, so an endpoint is not released until a future server-verified reachability mechanism is implemented. Even if peer parameters become available later, the tunnel must remain inactive until the gateway data plane and end-to-end egress are tested.


## Gateway peer installation safety gate

The Android home gateway now validates each queued peer record before showing it as eligible: assignment/device identifiers, a canonical non-zero 32-byte WireGuard public key, a bounded device name, and a tunnel address in the reserved `10.77.0.2/32`–`10.77.0.254/32` range. Malformed records are rejected and counted locally.

The gateway acknowledgement endpoint deliberately refuses to mark a peer assignment active. A device-authenticated POST is not proof that a WireGuard peer was installed, and the current native adapter has no authenticated installation receipt. The API therefore returns `gateway_installation_unverified` and keeps `vpnReady=false`.

### Multi-device engine blocker

The current `libwgslirpy` implementation accepts one peer public key per engine instance; its upstream project describes maintaining a WireGuard connection with one peer. It is therefore not safe to start one instance per family member on the same UDP listen port, nor to claim multi-device support by merely fetching multiple peer records. A proper multi-peer server/hub implementation is required before gateway installation can be wired to the UI. See the upstream project description and crate documentation: https://github.com/vi/wgslirpy and https://docs.rs/libwgslirpy/0.2.0/libwgslirpy/.

No peer is acknowledged, no VPN is activated, and no traffic is routed by this stage.

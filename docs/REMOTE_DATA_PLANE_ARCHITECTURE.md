# ONEWIFI remote data-plane architecture spike

**Status:** investigation plan; no production tunnel is implemented by this document.

## Current implementation boundary

The Android app currently has a control plane (enrollment, owner approval, one short-lived home-gateway lease, heartbeat, Wi-Fi validation and service lifecycle). The experimental native UDP listener is not an IP router and does not forward inner packets. The API must continue to report `vpnReady: false`.

The app already declares the official WireGuard Android tunnel artifact:

```kotlin
implementation("com.wireguard.android:tunnel:1.0.20260102")
```

The WireGuard Android `GoBackend` is a userspace WireGuard backend that establishes an Android `VpnService` TUN interface, applies interface addresses, DNS servers and routes, then starts wireguard-go. This is a plausible client-side building block, not proof that the same library provides a gateway-side IP router.

References:
- WireGuard Android source mirror (the project identifies the upstream repository): https://github.com/WireGuard/wireguard-android
- GoBackend implementation: https://github.com/WireGuard/wireguard-android/blob/master/tunnel/src/main/java/com/wireguard/android/backend/GoBackend.java
- Published tunnel API documentation: https://javadoc.io/doc/com.wireguard.android/tunnel/1.0.20260102/

## Architecture questions that must be proven before implementation

### 1. Remote-client tunnel

- Use Android `VpnService` and the supported WireGuard userspace backend to capture the remote phone's IP packets.
- Generate and retain the remote private key on that phone. Only its public key may be registered with the control plane or shared with the gateway.
- Establish the VPN only after explicit Android user consent and an approved, unexpired family-device authorization.
- Build configuration from authenticated, short-lived server-side peer assignments. Never put private keys, bearer credentials, or invitation passwords in logs, QR codes, analytics, or dashboard HTML.

### 2. Home-phone gateway data plane

The current Android gateway service does not create an IP forwarding path. A gateway-side implementation must prove how decrypted packets are delivered to the internet and how replies are routed back.

Investigate a userspace IP stack / socket-forwarding design (for example, a maintained userspace network stack) alongside a supported WireGuard userspace endpoint. Do not assume Android kernel IP forwarding or NAT is available to an ordinary unrooted app. Do not silently enable a second Android VPN or capture the gateway phone's ordinary traffic.

The spike must demonstrate TCP, UDP and DNS round trips on a test network before any feature is labelled ready.

### 3. Reachability and NAT traversal

A phone connected to home Wi-Fi may be behind router NAT or carrier-grade NAT. A WireGuard UDP endpoint is not automatically reachable from the remote phone. Measure direct inbound reachability on the intended home networks and document failure cases.

If direct connectivity cannot be relied upon, evaluate an authenticated relay/rendezvous path. A relay must forward encrypted tunnel packets only; it must not terminate or inspect user traffic. Estimate hosting, bandwidth, abuse controls and operational cost before selecting it. Do not add an unapproved paid service.

### 4. Lifecycle and fail-closed rules

- Preserve the single active gateway lease and its server-side atomic handover.
- Do not accept packets from unapproved/revoked devices or stale peer assignments.
- Tear down the tunnel on lease loss/expiry, Wi-Fi loss, gateway replacement, user stop, VPN permission revocation, or process/service failure.
- Ensure handover cannot leave two gateways accepting traffic simultaneously.
- Keep `vpnReady: false` until an end-to-end remote HTTPS test, DNS test, return-flow test, and failure/teardown tests all pass.

## Ordered proof-of-concept work

1. **Client library compatibility:** compile a minimal isolated integration against the pinned tunnel artifact; verify its required manifest service, permissions, API surface, ABI packaging and lifecycle on the project's minSdk/targetSdk.
2. **Gateway packet-path prototype:** separately prove a userspace gateway can receive a test packet from the WireGuard peer and make an outbound TCP/UDP request through the selected physical Wi-Fi, with reply delivery.
3. **Reachability test:** prove direct peer connectivity on at least two real network combinations; record NAT/CGNAT failures and relay requirement.
4. **Security review:** public-key enrollment, peer authorization, replay resistance, key rotation, credential redaction, MTU, IPv4/IPv6 and DNS policy.
5. **Integrated tests:** only after steps 1–4 pass, connect both phone roles to the existing lease/handover control plane.

## Acceptance tests before declaring ONEWIFI usable

- A remote approved phone loads a known HTTPS page through the home Wi-Fi path.
- DNS resolution succeeds through the configured tunnel DNS path.
- TCP and UDP return traffic work; MTU/fragmentation behavior is tested.
- Gateway egress is demonstrably the selected home Wi-Fi, not cellular or another VPN.
- Gateway replacement, release, revocation, lease expiry and Wi-Fi loss stop the old data path.
- Unauthorized peers and stale/replayed authorization are rejected.
- Private keys and device bearer credentials never appear in logs or user-visible output.

## Explicit non-goals for this spike

- No production traffic routing.
- No claim that the experimental UDP listener is a VPN.
- No automatic boot start or bypass of Android VPN consent.
- No paid relay or cloud service without an explicit cost/hosting decision.

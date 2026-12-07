# ONEWIFI Private

**One connection. Wherever life takes you.**

ONEWIFI Private is a private-family connectivity project. The long-term goal is to let invited family devices securely route their internet traffic through an always-on Android phone connected to the home router.

## Current milestone: device onboarding and gateway management

This repository currently contains the first responsive dashboard prototype:
- One application with manually selected Home Mode and Remote Mode.
- Home gateway preparation checklist.
- Server-side invitation creation with a cryptographically random code, SHA-256 code lookup hash, scrypt password hash, 48-hour expiry, and one-use limit.
- Invitation verification with a 15-minute enrollment token and database-backed attempt throttling.
- One-time Android device registration; devices remain pending until the native gateway is installed and connected.
- Owner-authenticated device inventory, gateway selection, and device access revocation.
- Database-backed invitation attempt throttling and one-time enrollment tokens.
- Responsive desktop and mobile layouts.

**Important:** The app is not yet a VPN. It does not establish a tunnel or route internet traffic through the home network. Device registration records an Android device as pending; owner management can select the intended home gateway or revoke a device. These controls do not install or activate the native gateway.

## Planned architecture

1. **Web dashboard:** React + Vite, deployed on Vercel.
2. **Coordination backend:** secure invitation creation/verification, device registration, access revocation, and connection coordination.
3. **Android application:** Kotlin native app using Android `VpnService` and a WireGuard-based encrypted tunnel.
4. **Connectivity:** direct peer-to-peer tunnel when possible, with a relay fallback where required.
5. **Verification:** confirm that a remote device's public internet traffic exits through the home connection.

Vercel should host the dashboard and coordination APIs, not carry the family members' VPN traffic.

## Security requirements before real use

- Generate invitation secrets using cryptographically secure randomness on the server.
- Store password hashes, never plaintext passwords.
- Use expiring, revocable invitations and per-device credentials.
- Rate-limit password attempts and avoid logging invitation secrets.
- Encrypt tunnel traffic end-to-end.
- Clearly show connection state only after the tunnel is actually established.

## Device and network constraints

A phone being connected to home WiFi does not automatically mean Android will forward remote clients' internet traffic. Android gateway forwarding, battery/background restrictions, carrier-grade NAT, router behavior, and relay requirements must be tested on the actual home phone and network before promising full functionality.

The home Android phone model and Android version will be confirmed later. The initial dashboard is device-independent.

## Development

```bash
npm install
npm run dev
```

Production build:

```bash
npm run build
```

## Android application foundation

The native Android project is in `android/` and uses Kotlin, Jetpack Compose, Android's `VpnService` consent flow, and the official WireGuard tunnel library.

Current Android foundation:
- Native Home Mode and Remote Mode screens.
- Android VPN permission request and permission-state display.
- WireGuard tunnel controller adapter for trusted, authenticated configurations.
- Device-local WireGuard keypair generation. The private key is encrypted at rest using an AES key held by Android Keystore.
- HTTPS invitation verification and device enrollment inside the Android app. The invitation code arrives through a verified-domain-style HTTPS intent or the private `onewifi://join` scheme; the password is entered separately in the app.
- Device enrollment submits a short-lived one-use token and the device's public key only. Browser-based invitation verification is intentionally disabled so it cannot consume a one-use invitation before the Android device registers.
- Backend registration validates the public key, atomically consumes the one-time enrollment token, and records the device as a pending remote client.
- Node tests cover valid, malformed, non-canonical, wrong-length, and all-zero public keys.
- GitHub Actions runs the Node validation tests, assembles the Android debug APK, and uploads the artifact.

Build from the repository root on a machine with JDK 17, Android SDK platform 35, and Gradle 8.9:

```bash
gradle -p android :app:assembleDebug
```

The debug APK is produced at `android/app/build/outputs/apk/debug/app-debug.apk`.

**Still not implemented or verified:** automatic Android App Links domain verification (requires a production signing certificate fingerprint and `/.well-known/assetlinks.json`), a WireGuard server on the home phone, gateway packet forwarding/NAT, complete peer configuration with a real home endpoint, peer discovery, relay fallback, persistent background operation/reconnect, and real public-IP egress verification. The current HTTPS intent filter may offer ONEWIFI as an app choice; the private `onewifi://join` scheme is also supported. No tunnel is activated. Do not use this build as a working VPN.

Never place private keys in source control, QR codes, logs, or client-visible dashboard data.


## Secure device coordination foundation

The development branch now includes device-bound API credentials and gateway presence coordination:
- Each successful Android enrollment receives a random 256-bit device credential once. The backend stores only its SHA-256 hash with a 90-day expiry.
- Android encrypts the credential at rest with the same Android Keystore-backed AES-GCM key used for the local WireGuard identity.
- Owners explicitly approve pending devices before they can report as active or be selected as the home gateway.
- Android sends authenticated HTTPS heartbeats every 30 seconds while the app is in the foreground. The owner device list treats a device as online only when an approved device has checked in within the last 90 seconds.
- Revoking a device also revokes its API credentials and marks its gateway presence offline.
- The additive schema migration is migrations/002_device_credentials.sql.

**Important limitations:** foreground heartbeat is not yet a persistent background service. A device may show offline when Android stops the app or the process is killed. The home phone does not yet publish a live WireGuard server endpoint, install remote peers, or forward packets. No peer configuration is issued until those prerequisites can be authenticated and verified. No VPN or internet sharing is active.


### Peer provisioning control plane

- Migration 003 adds a per-device WireGuard peer assignment queue with unique client assignment and gateway-address constraints.
- An approved remote device can request an assignment only while the selected home gateway is recently online. The backend reserves a private tunnel address and queues the remote device's public key for the home gateway.
- The authenticated home gateway can retrieve pending peer records and acknowledge installation. A remote device can retrieve peer parameters only after the gateway acknowledges installation and reports a validated endpoint host/port with transport readiness.
- Peer responses contain only the gateway public key, endpoint, client tunnel address, and allowed routes. A client private key is never generated or returned by the server.
- Changing or revoking a gateway retires associated peer assignments. Revoking a remote device also retires its assignment.

The Android home-gateway WireGuard server, background peer polling/installation, and endpoint discovery are not implemented yet. The API intentionally returns a not-ready response until the home gateway reports a real endpoint and acknowledges installation. The current app does not report transport readiness, so this control plane cannot activate a tunnel by itself.


### Android home-gateway peer queue sync

The Android Home Mode screen now detects whether the enrolled, owner-approved device is the selected home gateway. While the app is foregrounded it refreshes the authenticated heartbeat and, for the selected gateway only, retrieves the pending peer queue. Owners can also manually refresh the queue. The app currently displays the pending count and a clear not-installed status.

This is intentionally not a peer installer. The current Android WireGuard `GoBackend` integration is a client-tunnel primitive; it does not expose a supported API to run a WireGuard server that accepts incoming family peers and forwards their traffic through the phone's Wi-Fi. The Android sync client therefore does not acknowledge a peer as installed. A separate gateway-side transport/server implementation must be selected and tested before acknowledgement or peer configuration release can be enabled.


### Android home-gateway feasibility decision

The next transport prototype is being evaluated separately from the existing WireGuard client tunnel. Android's `VpnService` does not provide general kernel forwarding/NAT controls, and the current WireGuard `GoBackend` is a client-tunnel backend rather than a multi-client server.

A userspace candidate, `wgslirpy` (with the `wgserve` Android JNI example), can accept WireGuard traffic and proxy TCP/UDP through ordinary host sockets without root. It is an older, limited-scope project and documents one peer per instance, so it is only a one-peer proof-of-concept candidate. It is not yet approved for production or multi-device use.

See [docs/ANDROID_GATEWAY_FEASIBILITY.md](docs/ANDROID_GATEWAY_FEASIBILITY.md) for the decision, risks, proof gates, and fail-closed requirements. Until those gates pass, ONEWIFI must continue to show the gateway/VPN as not ready and must not acknowledge peer installation.

The isolated Android arm64 native proof-of-concept now has a Rust/JNI crate under `android/gateway-native`, a guarded Kotlin bridge, and a private non-exported foreground service that owns the native engine lifecycle on a worker thread. The service declares Android 14+ connected-device foreground-service requirements and shows a persistent notification. Configuration is accepted in process memory only; it is never placed in an Intent or persisted. No normal app UI or production provisioning flow supplies a validated peer configuration yet, so the service is not user-startable and no VPN traffic is enabled. The one-peer limitation and remaining validation gates are documented in the feasibility note.

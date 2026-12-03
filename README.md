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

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

The native Android project is in `android/` and uses Kotlin, Jetpack Compose, and Android's `VpnService` consent flow.

Current Android foundation:
- Native Home Mode and Remote Mode screens.
- Android VPN permission request and permission-state display.
- VPN service declaration registered with Android.
- A fail-closed service placeholder that stops if started; it does not create a tunnel or route packets.
- GitHub Actions build workflow for the Android debug APK.

Build from the repository root on a machine with JDK 17, Android SDK platform 35, and Gradle 8.9:

```bash
gradle -p android :app:assembleDebug
```

The debug APK is produced at `android/app/build/outputs/apk/debug/app-debug.apk`.

**Not implemented yet:** WireGuard tunnel engine, gateway packet forwarding, remote peer connection, relay fallback, persistent background operation, and real public-IP egress verification. Android VPN permission alone does not mean the phone is acting as a gateway. Do not use this foundation build as a working VPN.


## WireGuard engine integration milestone

The Android app now embeds the official WireGuard Android tunnel library from Maven Central and registers its `GoBackend.VpnService`. A small Kotlin adapter parses a configuration supplied by a future authenticated backend and can request tunnel start/stop after Android VPN consent.

This is an engine integration foundation, **not a working ONEWIFI remote gateway**. The app does not yet provision peer keys/configurations, run a WireGuard server on the home phone, forward/NAT remote-device packets through the phone's WiFi connection, discover peers, provide relay fallback, or verify public-IP egress. The controller is not wired to a user-facing connect action until secure provisioning and gateway-side forwarding are implemented. Never place private keys in source control, QR codes, logs, or client-visible dashboard data.

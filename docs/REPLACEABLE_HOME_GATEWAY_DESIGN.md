# ONEWIFI Replaceable Home Gateway Design

## Goal

A family network must not be tied to one Android handset. Any owner-approved Android device may temporarily host the home gateway while it is physically connected to the trusted home Wi-Fi. The owner may be away; another approved family member at home can activate their own phone as the bridge.

## Product behaviour

- Any compatible, enrolled, owner-approved Android device may request the Home Gateway role.
- There is at most one active gateway per family network in the first release.
- The current gateway can release its role; an owner can also switch or revoke it.
- A replacement request performs a server-coordinated handover. The old gateway is retired before the new gateway is considered selected.
- A gateway must prove current presence with authenticated heartbeats. A stale or expired lease is not treated as online.
- The Android app must verify that it is connected to a validated physical Wi-Fi network before starting its local gateway listener.
- Remote devices remain associated with the currently active gateway only. Assignments tied to the previous gateway are retired during handover and must be provisioned again for the replacement.
- Gateway selection, gateway presence, UDP listener readiness, peer installation, and internet forwarding are separate states. The app must never display VPN-ready or connected internet-sharing status merely because a phone holds the gateway role.

## Roles and lifecycle

1. **Enrolled**: the device has a device-bound API credential and a local WireGuard identity.
2. **Pending approval**: the owner has not yet approved it; it cannot become a gateway.
3. **Approved member**: it may request gateway activation.
4. **Gateway candidate**: the app checks permission, validated Wi-Fi, power/background constraints, and current server state.
5. **Active gateway**: the backend grants the single network-wide gateway lease to that device.
6. **Offline / lease expired**: heartbeats stop; the backend stops treating the gateway as available. It must not silently assume another phone is forwarding traffic.
7. **Released / replaced / revoked**: the gateway role is removed, its peer assignments are retired, and a replacement may claim the role.

## Secure activation and handover

- Device activation uses its device-specific bearer credential over HTTPS; the owner dashboard secret is never embedded in Android.
- Only an owner-approved, non-revoked device may request activation.
- The backend must serialize gateway claims per owner/network and enforce a single active gateway at the database level. Do not implement handover as two independent client calls that can race.
- A gateway lease has a server-controlled expiry. Authenticated heartbeats renew it; client-supplied timestamps or lease durations are ignored.
- A takeover must atomically retire the previous selection and its peer assignments before granting the new selection. If the transaction fails, the previous selection remains intact or the network is left safely with no active gateway; never allow two active gateways.
- The gateway device must explicitly confirm the local service has stopped when it releases or loses the role. Server role removal alone cannot remotely kill a process on an offline phone; the app must stop when it next receives the changed role, and the lease expiry keeps the control plane fail-closed.
- Revocation immediately invalidates the device credential and retires its gateway role and peer assignments.

## User experience

Home Mode should show:
- whether this phone is approved;
- whether it is eligible to become the home gateway;
- a clear **Activate this phone as Home Gateway** action;
- whether another phone currently holds the role (device name and last heartbeat);
- a **Release Home Gateway** action when this phone holds the role;
- a clear warning if Wi-Fi is not validated or the phone is not currently online.

The owner dashboard should show the current gateway, its last heartbeat, and controls to revoke a device or initiate a controlled switch. It should no longer imply that a permanent phone selection alone starts a working gateway.

## Network and safety constraints

- A bridge phone must remain at the home location, connected to the home router, powered, and allowed to keep its foreground service alive.
- Android battery optimisation and manufacturer background restrictions may interrupt operation; the UI must expose offline status rather than claiming availability.
- The first release supports one active bridge, not simultaneous gateways or automatic load balancing.
- No router configuration is assumed. Carrier-grade NAT/firewall restrictions may still prevent inbound reachability; a verified relay or rendezvous design may be required.
- A phone can be a bridge only while it has the necessary Android and hardware capabilities. "Any phone" means any compatible, supported Android phone, not literally every handset.
- Existing experimental UDP listener support is not proof of a complete WireGuard server, peer installation, packet forwarding, NAT, DNS, or public internet egress. Those remain separate milestones and must be tested end-to-end before describing ONEWIFI as working remote internet.

## Implementation sequence

1. Add database-backed gateway lease fields and enforce a single active gateway per owner.
2. Add authenticated device claim/release/status APIs with transactional handover and automated race/authorization tests.
3. Update Android Home Mode to request and release the role, and stop its listener whenever the server says the device is no longer the active gateway.
4. Update the owner dashboard to show the temporary active gateway and provide controlled handover/revocation.
5. Test handover, stale leases, Wi-Fi loss, revoked credentials, and simultaneous claim attempts.
6. Only then continue with verified peer installation and end-to-end packet forwarding.

## Current implementation status

- Added migration 006 with a single-row-per-family gateway lease and database functions for atomic claim/handover and release.
- Added authenticated Android device API at `/api/devices/gateway-lease` for current lease status, activation, and release.
- Existing owner gateway-selection API now uses the same atomic handover function rather than independently flipping device flags.
- Authenticated foreground heartbeats renew the 90-second lease only while the device still owns a valid lease.
- Gateway replacement retires the previous gateway's peer assignments and marks its gateway presence offline.
- The API always returns `vpnReady: false`; gateway role ownership is not proof of a running listener or internet forwarding.

**Not yet complete:** migration 006 must be applied to the Neon database; Android Home Mode has not yet been connected to this API; UI handover controls, automated database concurrency tests, and physical-device handover tests remain outstanding. No internet forwarding is activated.

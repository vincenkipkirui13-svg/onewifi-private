# ONEWIFI two-phone gateway handover test

## Purpose

Verify that two owner-approved Android devices can take turns holding the single Home Gateway lease. This test verifies control-plane handover only; it does not prove that remote internet traffic is forwarded.

## Preconditions

- The development API is deployed with the same branch as the Android test APK.
- The owner dashboard has a valid `ONEWIFI_OWNER_SECRET` configured server-side.
- The API has the existing Neon `DATABASE_URL` configured.
- Two Android phones have installed the development APK.
- Both phones have joined using separate valid invitations and appear in the owner dashboard.
- Both devices are owner-approved and show status `active`.
- Both phones have internet access while testing the control API.

## Test A — first phone claims the gateway

1. On Phone A, open ONEWIFI Home mode.
2. Tap **Activate this phone as Home Gateway**.
3. Confirm the dashboard reports Phone A as the current gateway.
4. Confirm Phone A reports the gateway role as active.
5. Wait for at least one heartbeat interval and confirm Phone A still owns the lease.

Expected: Phone A owns the single active lease; Phone B is not a gateway.

## Test B — replacement phone takes over

1. Leave Phone A running.
2. On Phone B, open ONEWIFI Home mode.
3. Tap **Activate this phone as Home Gateway**.
4. Confirm Phone B is now the current gateway.
5. Wait up to 60 seconds for Phone A's foreground service to observe the lost lease and stop its experimental UDP listener.
6. Refresh both phones' status.

Expected: Phone B owns the lease. Phone A reports that it is no longer the Home Gateway. There must never be two valid active leases for the same owner.

## Test C — release and reactivation

1. On Phone B, tap **Release Home Gateway role**.
2. Confirm the dashboard reports no active gateway.
3. Activate Phone A again.
4. Confirm Phone A becomes the sole active gateway.

Expected: Release clears the active lease and a later approved phone can claim it.

## Test D — revoke the active gateway

1. With one phone holding the lease, revoke that phone from the owner dashboard.
2. Confirm its device status becomes revoked and its gateway lease/status and peer assignments are retired.
3. Confirm the revoked phone cannot activate the gateway again.

Expected: Revocation removes gateway authority and the device credential can no longer authenticate.

## Evidence to record

- Phone A and Phone B model / Android version.
- APK commit SHA.
- API deployment commit SHA.
- Time each activation/release/revocation was performed.
- Screenshots of each phone's status and the owner dashboard device list.
- Any HTTP error message, without sharing bearer credentials or invitation passwords.

## Safety limits

- Do not treat the experimental UDP listener as a working VPN.
- Do not use this test to route personal or production traffic.
- All API responses currently report `vpnReady: false`; actual packet forwarding, NAT, DNS and return-flow handling remain separate unfinished work.

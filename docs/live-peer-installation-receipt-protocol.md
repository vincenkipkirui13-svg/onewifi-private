# ONEWIFI live peer installation and signed receipt protocol

Status: implemented in the current feature branch. The prior full Android CI run passed; the latest restart-recovery changes require their own fresh CI pass. Production migration and live integration gates remain before deployment.

## End-to-end sequence

1. The authenticated active home gateway fetches its peer reconciliation queue with `GET /api/devices/gateway-peers`; the queue includes both pending assignments and already-active assignments for recovery after a service/process restart. The same route accepts signed-installation POST operations selected by an explicit `operation` field.
2. The Android foreground service waits until the Rust UDP listener reports that its socket is bound.
3. Kotlin sends the peer key and assigned address to JNI. The Rust listener serially applies the peer to `MultiPeerSessionRegistry`; JNI returns only after the listener reports the result. A timeout is an unknown outcome, never success.
4. The gateway creates a dedicated P-256 ECDSA signing key in Android Keystore. This key is separate from the WireGuard X25519 identity. The public SPKI key is registered through `POST /api/devices/gateway-peers` with `operation: register_installation_key`, authenticated with the gateway's device credential.
5. After native installation succeeds, the service requests `POST /api/devices/gateway-peers` with `operation: issue_installation_challenge` for that assignment. The server issues a random 256-bit nonce, stores only its SHA-256 hash, and binds the challenge to the authenticated gateway, owner, assignment, remote device, public WireGuard key, and assigned address. It expires after two minutes.
6. Android builds the exact newline-delimited, domain-separated `ONEWIFI_PEER_INSTALL_RECEIPT_V1` payload and signs it with `SHA256withECDSA`.
7. The service posts the challenge ID, assignment ID, nonce, and signature to `POST /api/devices/gateway-peers` with `operation: submit_installation_receipt`.
8. For a pending assignment, the server verifies the signature against the public key already registered to that gateway. A single conditional SQL statement consumes the challenge and activates only the exact pending assignment while the gateway lease and heartbeat are still valid and the remote device remains active.
9. On later service/process starts, the gateway reinstalls assignments already marked active into its fresh native registry without requesting a new installation challenge. Pending assignments still require the signed receipt before activation.
10. The remote peer configuration endpoint can return peer configuration only after the assignment becomes active.

## Database prerequisite

Apply `migrations/007_gateway_peer_installation_receipts.sql` to the ONEWIFI Neon database before deploying the API changes. The migration adds the gateway signing public-key columns and one-time installation challenge table. It is not applied automatically by the application.

## Security and correctness

- The server never trusts a public key supplied only with a receipt; it uses the key registered against the authenticated gateway device.
- The signing key is P-256 ECDSA in Android Keystore. Android Keystore backing may be hardware-backed or software-backed depending on the device; this protocol does not claim hardware attestation.
- The challenge is random, short-lived, single-use, and bound to all assignment fields. A new challenge invalidates any previous outstanding challenge for that assignment.
- The receipt signature binds protocol version, challenge ID, nonce, assignment ID, gateway ID, remote device ID, peer public key, assigned address, and the literal installation result.
- The server checks the current gateway lease, fresh gateway heartbeat, active remote device, exact pending assignment, and unchanged gateway signing key during activation.
- A matching duplicate receipt is idempotent after activation. Expired, replayed, mismatched, revoked, or stale-lease receipts cannot activate an assignment.
- Native exact key/address retries are idempotent. A key/address mismatch is rejected.
- Gateway capacity is bounded to sixteen peers in the native registry and the peer-assignment API. Assignment allocation takes the same per-owner advisory lock used by gateway handover, then checks capacity before allocating an address, so concurrent enrollment cannot overfill the active gateway.
- Revocations are applied after active-peer restoration and pending additions in each polling cycle. Server-side activation independently requires the assignment to remain pending, so a revoked assignment cannot be reactivated by a stale receipt.
- The reconciliation queue includes only active or pending assignments whose remote device is still active; revoked assignments are returned separately for native removal.
- Credentials, private keys, signing material, nonces, and signatures are not logged.
- `vpnReady` remains false. Peer installation acknowledgement is not proof of public endpoint reachability, tunnel establishment, DNS, IPv4/IPv6 routing, or end-to-end internet forwarding.

## Tests and release gates

- Node tests cover canonical receipt payload generation, P-256 signature verification, altered payload rejection, malformed keys, and newline injection. Injectable handler contract tests use a mocked Neon client; they are not full live HTTP/database integration tests.
- Android JVM tests cover queue validation, active-assignment restart recovery, rejection of unknown assignment states, exact payload field ordering, and gateway binding. Node handler contract tests cover active/pending reconciliation responses and stale gateway rejection.
- Android JVM tests cover exact payload field ordering and gateway binding.
- Full Android CI must pass on the final PR head, including native Rust tests, arm64 build, APK assembly, and Android unit tests. Run #488 passed on commit `6fbd8b6`; subsequent documentation and restart-recovery commits need a fresh pass.
- Disposable Neon SQL integration checks have exercised challenge replacement, exact activation, duplicate/replay rejection, expired challenges, stale leases, revoked assignments, both per-owner advisory-lock handover race orderings, and a concurrent remote-device revocation race. When activation acquired the lock first, the subsequent handover revoked the old gateway's assignment. When handover acquired the lock first, receipt activation returned no rows and left the challenge unconsumed. When device revocation acquired the lock first, receipt activation also returned no rows; the remote device and assignment remained revoked and the challenge remained unconsumed. Full HTTP-handler integration tests remain required.
- Apply the migration before deploying these API routes. Keep PR #55 unmerged until the database integration tests and full Android CI pass.

## Important limitation

A signed receipt proves that the registered gateway application key authorized the claim after its local native call returned success. It is not remote hardware attestation of Rust memory or proof that packets can traverse the internet.

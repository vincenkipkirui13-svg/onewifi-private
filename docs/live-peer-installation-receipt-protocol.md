# ONEWIFI live peer installation and receipt protocol

Status: proposed design; not enabled in production.

## Problem

The gateway peer queue is intentionally read-only for installation acknowledgement. A gateway must not mark an assignment active merely because an HTTP client says it installed a peer. The current native registry supports bounded peer sessions and live revocation, but it has no live add-peer command from Kotlin.

## Required sequence

1. The gateway authenticates with its existing device credential and fetches pending assignments.
2. The gateway validates each assignment's UUIDs, canonical WireGuard public key, and reserved address. The API currently returns CIDR values such as `10.77.0.2/32`; the native registry receives only the host IPv4 address after strict `/32` parsing.
3. Kotlin submits an add command to the running Rust listener. The listener—not the JNI enqueue operation—must call `MultiPeerSessionRegistry::add_peer`.
4. The listener returns a bounded, explicit result. JNI must wait for that result with a deadline. A timeout is an unknown outcome, never success.
5. Only after a positive listener result may the Android service request a one-time server challenge for that exact assignment.
6. The service creates a receipt over a canonical, domain-separated payload containing protocol version, challenge nonce, assignment ID, gateway device ID, remote device ID, peer public key, assigned address, and installation result.
7. The receipt must be signed by a dedicated gateway installation-signing key held by Android Keystore. It must not reuse the WireGuard X25519 private key as a signing key.
8. The server verifies the signature against a public key registered to the authenticated gateway device, consumes the one-time challenge, and atomically changes only the matching pending assignment to `active`.
9. The remote peer configuration endpoint may release configuration only after that transaction succeeds.

## Security and correctness requirements

- The signing public key must be registered during authenticated gateway enrollment and bound to the gateway device row. A key supplied only alongside the receipt is not trusted.
- Prefer a hardware-backed Android Keystore key where supported; record whether hardware backing is available. Define a documented software-backed fallback policy before release.
- Challenge records must be short-lived, one-use, and bound to owner, gateway, assignment, remote device, public key, and address. Use a unique outstanding challenge per assignment or serialize challenge issuance.
- The server must compare every signed field with the database row; it must never trust client-supplied ownership or status.
- The update must be transactional and conditional on `status = 'pending_gateway_installation'`, the gateway lease being current, the remote device remaining active, and the assignment belonging to that gateway.
- Duplicate receipts should return an idempotent already-active result only when the stored assignment and receipt identity match. A replay for a different assignment must fail.
- Native add-peer must be idempotent only when both public key and assigned address match. A key/address mismatch is a hard error.
- Revocation must cancel per-peer flows and prevent later installation acknowledgement from reactivating the revoked assignment.
- Keep `vpnReady=false`. A successful peer registration is not proof of public endpoint reachability, tunnel establishment, DNS, IPv4/IPv6 routing, or end-to-end internet forwarding.
- Do not log credentials, private keys, signing material, challenge secrets, or complete receipts.

## Implementation slices

A. Add a bounded live add-peer command channel to `GatewayInstance` and `run_udp_listener_inner`, with request/response oneshot and a deadline. Keep revoke and add commands serialized in the listener's select loop.

B. Expose `nativeAddPeer` through JNI and Kotlin. Parse `/32` at the API boundary and validate the canonical address again in Rust. Add native tests for success, duplicate key, duplicate address, invalid key/address, capacity, and add-after-revoke.

C. Add a gateway installation-signing key lifecycle using Android Keystore, authenticated registration of its public key, and JVM tests for canonical receipt payloads.

D. Add one-time server challenge and transactional receipt verification. Add API tests for invalid signature, expired/replayed challenge, changed assignment fields, revoked device, stale lease, duplicate receipt, and concurrent acknowledgement.

E. Wire the service worker to perform A–D in order. A failure at any stage leaves the assignment pending and does not set `vpnReady`.

F. Run full Android CI and API tests; only then open a PR for review. Do not merge or distribute an APK until the release gates are met.

## Important limitation

A signed receipt proves that the registered gateway application key authorized the claim after its local native call returned success. It is not remote hardware attestation of Rust memory or proof that packets can traverse the internet. Product status and UI wording must reflect that distinction.
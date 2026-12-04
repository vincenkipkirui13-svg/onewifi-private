# ONEWIFI UDP verifier service contract

Status: design contract only. No verifier is deployed and no endpoint can currently become verified.

## Deployment boundary

Run this as a separate long-lived service with a stable public UDP address. Do not implement the UDP listener as a Vercel serverless function. The service is a control-plane reachability probe only: it must never forward, proxy, inspect, or retain WireGuard user traffic.

The service must bind one UDP socket and use that exact socket for both receiving a gateway registration and sending the challenge to the observed source tuple. A second socket or a STUN-only socket cannot prove the mapping used by the WireGuard listener.

## Protocol version 1

All datagrams use a bounded binary frame with a fixed magic value, version, message type, challenge UUID, and strictly bounded payload. Reject unknown versions/types, malformed lengths, oversized datagrams, and trailing bytes. Do not parse arbitrary JSON from unauthenticated UDP input.

1. **Issue challenge over HTTPS.** The gateway authenticates with its device credential. The control plane creates a cryptographically random 256-bit secret and random challenge ID, stores only SHA-256(secret), binds the row to the exact active gateway device, and expires it after at most 90 seconds. The control plane registers the challenge ID, gateway device ID, secret, and expiry with the verifier over an authenticated server-to-server HTTPS request; the verifier holds the secret in memory only. Return the secret once to that gateway only. Apply per-device issuance limits and permit only one live challenge per gateway.
2. **Register from the listener socket.** The Android gateway sends the challenge ID and a MAC over the registration frame using the challenge secret, from the same bound UDP socket used by BoringTun. The verifier derives the source IP and port from the datagram metadata. It must ignore any endpoint fields in the payload.
3. **Probe the observed tuple.** The verifier generates a cryptographically random 256-bit nonce and sends a challenge to the observed source IP and port from the same socket. The gateway accepts the frame only if the challenge ID matches its outstanding challenge and responds with HMAC-SHA-256 over a domain-separated encoding of protocol version, challenge ID, nonce, and message type.
4. **Validate and report.** The verifier validates the response MAC using constant-time comparison, nonce, challenge ID, source tuple, and local deadline. It then reports the challenge ID and observed IP/port to a private HTTPS callback using a verifier-only credential. Never accept a callback from the Android app.
5. **Consume atomically.** The backend updates the matching challenge only if it is unused, unexpired, bound to the same active home-gateway device, and the device heartbeat is fresh. Challenge consumption and endpoint update must be one atomic database operation. A replay or concurrent callback must update zero rows.
6. **Expire readiness.** Store a short endpoint-verification expiry (maximum five minutes). Peer configuration is eligible only while both the heartbeat and endpoint proof are fresh. Wi-Fi change, gateway switch, revocation, failed probe, or expiry invalidates the proof and requires a new challenge.

## Required security controls

- Use HMAC-SHA-256 with domain separation and a documented canonical byte encoding. Never concatenate ambiguous strings.
- Compare MACs in constant time and use cryptographically secure random values for challenge IDs, secrets, and nonces.
- Bind every challenge to one gateway device and one outstanding challenge; reject replay, wrong-source responses, expired challenges, and duplicate callbacks.
- Apply per-device and per-source rate limits, bounded pending-challenge memory, datagram size limits, and abuse telemetry that excludes secrets.
- Keep the verifier callback credential server-side only. Rotate it without exposing it to Android clients or public build artifacts.
- Do not log challenge secrets, HMAC inputs, full datagrams, or private device credentials.
- Do not trust IP/port values supplied by the gateway. Only the verifier-observed source tuple may be reported.
- A successful HTTPS heartbeat is not UDP reachability. A verifier success is not proof that every remote carrier/network can connect.

## Verifier service interface\n\nThe standalone Node.js process exposes `GET /health` for an infrastructure health check and `POST /v1/challenges/register` for authenticated backend registration. Registration requires a bearer secret and accepts a canonical challenge UUID, gateway device ID, 32-byte base64url secret, and expiry no more than 90 seconds ahead. It keeps a bounded in-memory challenge map; process restart intentionally discards all outstanding challenges. The UDP protocol uses a fixed `OWF1` magic value, protocol version, message type, 16-byte challenge ID, and exact per-message payload lengths. Registration is 22 bytes, challenge 54 bytes, and response 86 bytes. The response HMAC-SHA-256 is domain-separated and covers the challenge ID and nonce.\n\nRequired environment variables: `PORT` (HTTP port), `UDP_PORT` (UDP port), `HOST` (bind address), `VERIFIER_SHARED_SECRET` (backend-to-verifier registration credential), `VERIFIER_CALLBACK_URL` (private backend callback HTTPS URL), and `VERIFIER_CALLBACK_TOKEN` (verifier-to-backend credential). Both secrets must be at least 32 characters. Never put these values in Android builds, browser bundles, or public repository files. Deploy the process on infrastructure that supports persistent UDP sockets and stable public UDP ingress; a serverless HTTP-only deployment is unsuitable.\n\n## Backend callback contract

The private callback accepts only: protocol version, challenge ID, observed IP address, observed UDP port, and verifier authentication. It must reject hostnames, invalid IP literals, ports outside 1–65535, unknown challenges, stale gateway heartbeats, revoked/non-home devices, and expired challenges. It returns no endpoint data to the verifier beyond a minimal success/failure response.

The backend must not expose a public endpoint that lets a device set `transportReady`, endpoint host, endpoint port, or verification expiry. Only the private verifier callback may promote endpoint metadata. All peer-config reads must independently check that the stored verification expiry is still in the future.

## Test gates before enabling

1. Unit tests for canonical frame parsing, malformed lengths, unknown versions, HMAC correctness, constant-time comparison wrapper, nonce mismatch, wrong challenge ID, wrong source tuple, expiry, and replay.
2. Integration test proving registration and challenge response use the same bound UDP socket.
3. Backend tests proving one-time atomic consumption, gateway binding, heartbeat freshness, revocation rejection, invalid IP/port rejection, and callback authentication.
4. External-network test from at least two unrelated internet connections; document failures caused by symmetric NAT/CGNAT without marking the gateway ready.
5. Verify that endpoint expiry, Wi-Fi/network changes, gateway switching, and revocation immediately prevent peer-config release.

## Known limitation and fallback

This service proves that a gateway responded to a probe sent from the verifier's network vantage point. It does not guarantee reachability from every remote family network and cannot solve symmetric NAT or carrier-grade NAT. A relay may be required for those cases, but it must be designed as a separate data plane with explicit privacy, bandwidth, abuse, and cost controls. The verifier itself must never relay VPN packets.

Until the service is deployed and every gate above passes, ONEWIFI must remain fail-closed: no verified endpoint, no peer-installation acknowledgement, and no VPN-ready status.

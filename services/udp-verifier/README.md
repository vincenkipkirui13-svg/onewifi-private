# ONEWIFI UDP verifier

This directory is a standalone Node.js service. Deploy it separately from the Vercel control plane on infrastructure that supports persistent public UDP sockets.

## Railway service setup

- Create a separate Railway service from this repository.
- Set the service root directory to `/services/udp-verifier`.
- Use Node.js 20 or newer; the start command is `npm start`.
- Expose the HTTP health endpoint on the Railway-provided `PORT`.
- Configure a public UDP ingress for `UDP_PORT` (default 51821). The public UDP address/port must remain stable.
- Do not put the Vercel app or Android client secrets in this service.

## Required variables

- `PORT`: HTTP listener port supplied by Railway.
- `UDP_PORT`: public UDP listener port; default 51821.
- `HOST`: bind address; default 0.0.0.0.
- `VERIFIER_SHARED_SECRET`: random server-to-server credential used only by the Vercel challenge-issuance route.
- `VERIFIER_CALLBACK_URL`: HTTPS URL of `/api/internal/udp-verifier-result`.
- `VERIFIER_CALLBACK_TOKEN`: separate random server-to-server credential used only for verifier callbacks.

Both credentials must be at least 32 characters and must be configured as private service variables. Generate independent values; never reuse the device credential or the other verifier secret.

## Current limitations

The service stores outstanding challenges in memory, so restarts intentionally discard them. It does not relay VPN traffic. Its UDP listener is IPv4-only in this prototype. Do not enable endpoint readiness until the database migration is applied, the Vercel environment variables are configured, Android sends the protocol from the actual WireGuard UDP socket, and external-network tests pass.

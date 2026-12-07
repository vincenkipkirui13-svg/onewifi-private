# ONEWIFI UDP verifier

This directory is a standalone Node.js service. It must run on a virtual private server or cloud VM with a stable public IPv4 address and direct inbound UDP support.

## Hosting requirements

Do not deploy this service on Vercel serverless functions or Railway public networking. Railway documents HTTP/HTTPS ingress and TCP proxying, not a public UDP proxy. The verifier needs an actual UDP socket reachable from Android gateways.

Use a VPS/cloud VM where you can:
- Assign a stable public IPv4 address.
- Open the chosen UDP port (default 51821) in both the provider firewall and host firewall.
- Keep a long-running Node.js process alive with a service manager such as systemd.
- Allow outbound HTTPS to the private Vercel callback endpoint.
- Expose the HTTP health endpoint over a protected management path or localhost; do not expose challenge registration publicly without its bearer credential.

Use Node.js 20 or newer. From this directory run `npm start`. The process binds HTTP to `0.0.0.0:$PORT` and UDP to `0.0.0.0:$UDP_PORT`.

## Required variables

- `PORT`: HTTP listener port; default 8080.
- `UDP_PORT`: public UDP listener port; default 51821.
- `HOST`: bind address; default 0.0.0.0.
- `VERIFIER_SHARED_SECRET`: random server-to-server credential used only by the Vercel challenge-issuance route.
- `VERIFIER_CALLBACK_URL`: HTTPS URL of `/api/internal/udp-verifier-result`.
- `VERIFIER_CALLBACK_TOKEN`: separate random server-to-server credential used only for verifier callbacks.

Both credentials must be at least 32 characters and must be configured as private environment variables. Generate independent values; never reuse the device credential or the other verifier secret.

## Current limitations

The service stores outstanding challenges in memory, so restarts intentionally discard them. It does not relay VPN traffic. Its UDP listener is IPv4-only in this prototype. Do not enable endpoint readiness until the database migration is applied, the Vercel environment variables are configured, Android sends the protocol from the actual WireGuard UDP socket, and external-network tests pass.

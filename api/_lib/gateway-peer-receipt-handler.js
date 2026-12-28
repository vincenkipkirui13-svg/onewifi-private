import { authenticateDevice } from './device-auth.js';
import {
  sha256Hex,
  installationReceiptPayload,
  verifyInstallationReceipt
} from './installation-receipt.js';

const defaultNeonClient = async (url) => {
  const { neon } = await import('@neondatabase/serverless');
  return neon(url);
};

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

export function createGatewayPeerReceiptHandler({ neonClient = defaultNeonClient, authenticate = authenticateDevice } = {}) {
  return async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const challengeId = String(body.challengeId || '');
    const assignmentId = String(body.assignmentId || '');
    const nonce = String(body.nonce || '');
    const signature = String(body.signature || '');
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    if (!uuid.test(challengeId) || !uuid.test(assignmentId) ||
        !/^[A-Za-z0-9_-]{40,64}$/.test(nonce) ||
        !/^[A-Za-z0-9_-]{10,120}$/.test(signature)) {
      return json(res, 400, { acknowledged: false, error: 'Receipt fields are malformed.' });
    }

    const sql = await neonClient(process.env.DATABASE_URL);
    const device = await authenticate(sql, req);
    if (!device) return json(res, 401, { error: 'Device authentication failed.' });
    if (device.status !== 'active' || !device.is_home_gateway) {
      return json(res, 403, { error: 'Only the approved home gateway can submit installation receipts.' });
    }

    const challenges = await sql`
      SELECT c.challenge_id, c.assignment_id, c.gateway_device_id,
             c.remote_device_id, c.peer_public_key, c.assigned_address,
             c.nonce_hash, c.expires_at, c.consumed_at, c.receipt_hash,
             p.status AS assignment_status,
             gateway.installation_signing_public_key
      FROM gateway_peer_installation_challenges c
      JOIN wireguard_peer_assignments p ON p.id = c.assignment_id
      JOIN registered_devices gateway
        ON gateway.id = c.gateway_device_id AND gateway.owner_id = c.owner_id
      WHERE c.challenge_id = ${challengeId}::uuid
        AND c.assignment_id = ${assignmentId}::uuid
        AND c.gateway_device_id = ${device.id}::uuid
        AND c.owner_id = ${device.owner_id}
      LIMIT 1
    `;
    if (!challenges.length) return json(res, 404, { acknowledged: false, error: 'Installation challenge was not found for this gateway.' });
    const challenge = challenges[0];
    if (sha256Hex(nonce) !== challenge.nonce_hash) {
      return json(res, 401, { acknowledged: false, error: 'Installation challenge nonce is invalid.' });
    }

    let payload;
    try {
      payload = installationReceiptPayload({
        challengeId: challenge.challenge_id,
        nonce,
        assignmentId: challenge.assignment_id,
        gatewayDeviceId: challenge.gateway_device_id,
        remoteDeviceId: challenge.remote_device_id,
        peerPublicKey: challenge.peer_public_key,
        assignedAddress: String(challenge.assigned_address)
      });
    } catch {
      return json(res, 400, { acknowledged: false, error: 'Installation challenge data is invalid.' });
    }
    if (!verifyInstallationReceipt(challenge.installation_signing_public_key, payload, signature)) {
      return json(res, 401, { acknowledged: false, error: 'Installation receipt signature is invalid.' });
    }

    const receiptHash = sha256Hex(signature);
    if (challenge.consumed_at) {
      if (challenge.receipt_hash === receiptHash && challenge.assignment_status === 'active') {
        return json(res, 200, { acknowledged: true, alreadyActive: true, assignmentId, vpnReady: false });
      }
      return json(res, 409, { acknowledged: false, error: 'Installation challenge has already been consumed.' });
    }
    if (new Date(challenge.expires_at).getTime() <= Date.now()) {
      return json(res, 409, { acknowledged: false, error: 'Installation challenge has expired. Request a new challenge.' });
    }

    // One atomic statement consumes the challenge and conditionally activates
    // only the exact pending assignment while the same gateway lease is live.
    const activated = await sql`
      WITH owner_lock AS MATERIALIZED (
        SELECT pg_advisory_xact_lock(
          hashtextextended('onewifi-home-gateway:' || ${device.owner_id}, 0)
        )
      ),
      claimed AS (
        UPDATE gateway_peer_installation_challenges c
        SET consumed_at = now(), receipt_hash = ${receiptHash}
        FROM owner_lock
        CROSS JOIN wireguard_peer_assignments p
        JOIN registered_devices remote
          ON remote.id = p.remote_device_id AND remote.owner_id = p.owner_id
        JOIN registered_devices gateway
          ON gateway.id = p.gateway_device_id AND gateway.owner_id = p.owner_id
        JOIN home_gateway_leases lease
          ON lease.owner_id = p.owner_id AND lease.device_id = p.gateway_device_id
        JOIN gateway_status status
          ON status.owner_id = p.owner_id AND status.device_id = p.gateway_device_id
        WHERE c.challenge_id = ${challengeId}::uuid
          AND c.assignment_id = ${assignmentId}::uuid
          AND c.gateway_device_id = ${device.id}::uuid
          AND c.owner_id = ${device.owner_id}
          AND c.nonce_hash = ${sha256Hex(nonce)}
          AND c.consumed_at IS NULL
          AND c.expires_at > now()
          AND p.id = c.assignment_id
          AND p.status = 'pending_gateway_installation'
          AND p.owner_id = c.owner_id
          AND p.gateway_device_id = c.gateway_device_id
          AND p.remote_device_id = c.remote_device_id
          AND p.assigned_address = c.assigned_address
          AND remote.status = 'active'
          AND remote.public_key = c.peer_public_key
          AND gateway.status = 'active'
          AND gateway.is_home_gateway = true
          AND gateway.installation_signing_public_key = ${challenge.installation_signing_public_key}
          AND lease.status = 'active'
          AND lease.lease_expires_at > now()
          AND status.status = 'online'
          AND status.last_heartbeat_at > now() - interval '90 seconds'
        RETURNING c.assignment_id, c.owner_id, c.gateway_device_id,
                  c.remote_device_id, c.assigned_address
      ),
      activated AS (
        UPDATE wireguard_peer_assignments p
        SET status = 'active', installed_at = now(), updated_at = now()
        FROM claimed c
        WHERE p.id = c.assignment_id
          AND p.owner_id = c.owner_id
          AND p.gateway_device_id = c.gateway_device_id
          AND p.remote_device_id = c.remote_device_id
          AND p.assigned_address = c.assigned_address
          AND p.status = 'pending_gateway_installation'
        RETURNING p.id
      )
      SELECT id FROM activated
    `;
    if (!activated.length) {
      return json(res, 409, { acknowledged: false, status: 'assignment_no_longer_pending_or_gateway_lease_stale', vpnReady: false });
    }
    return json(res, 200, {
      acknowledged: true,
      assignmentId: activated[0].id,
      status: 'active',
      vpnReady: false,
      message: 'The signed gateway installation receipt was verified. Tunnel reachability and internet forwarding are still unverified.'
    });
  } catch (error) {
    console.error('ONEWIFI installation receipt failed', error?.message || error);
    return json(res, 500, { acknowledged: false, error: 'Could not verify the peer installation receipt.' });
  }
  };
}

export default createGatewayPeerReceiptHandler();

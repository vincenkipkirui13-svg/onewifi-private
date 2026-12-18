import { randomBytes, randomUUID } from 'node:crypto';
import { authenticateDevice } from './device-auth.js';
import { sha256Hex } from './installation-receipt.js';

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

export function createGatewayPeerChallengeHandler({ neonClient = defaultNeonClient, authenticate = authenticateDevice, makeRandomBytes = randomBytes, makeRandomUUID = randomUUID } = {}) {
  return async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const assignmentId = String(body.assignmentId || '');
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(assignmentId)) {
      return json(res, 400, { error: 'A valid peer assignment ID is required.' });
    }

    const sql = await neonClient(process.env.DATABASE_URL);
    const device = await authenticate(sql, req);
    if (!device) return json(res, 401, { error: 'Device authentication failed.' });
    if (device.status !== 'active' || !device.is_home_gateway) {
      return json(res, 403, { error: 'Only the approved home gateway can request installation challenges.' });
    }

    const challengeId = makeRandomUUID();
    const nonce = makeRandomBytes(32).toString('base64url');
    const rows = await sql`
      INSERT INTO gateway_peer_installation_challenges (
        challenge_id, owner_id, assignment_id, gateway_device_id,
        remote_device_id, peer_public_key, assigned_address,
        nonce_hash, expires_at
      )
      SELECT
        ${challengeId}::uuid, p.owner_id, p.id, p.gateway_device_id,
        p.remote_device_id, remote.public_key, p.assigned_address,
        ${sha256Hex(nonce)}, now() + interval '2 minutes'
      FROM wireguard_peer_assignments p
      JOIN registered_devices remote
        ON remote.id = p.remote_device_id AND remote.owner_id = p.owner_id
      JOIN registered_devices gateway
        ON gateway.id = p.gateway_device_id AND gateway.owner_id = p.owner_id
      JOIN home_gateway_leases lease
        ON lease.owner_id = p.owner_id AND lease.device_id = p.gateway_device_id
      JOIN gateway_status status
        ON status.owner_id = p.owner_id AND status.device_id = p.gateway_device_id
      WHERE p.id = ${assignmentId}::uuid
        AND p.owner_id = ${device.owner_id}
        AND p.gateway_device_id = ${device.id}::uuid
        AND p.status = 'pending_gateway_installation'
        AND remote.status = 'active'
        AND remote.public_key IS NOT NULL
        AND gateway.status = 'active'
        AND gateway.is_home_gateway = true
        AND gateway.installation_signing_public_key IS NOT NULL
        AND lease.status = 'active'
        AND lease.lease_expires_at > now()
        AND status.status = 'online'
        AND status.last_heartbeat_at > now() - interval '90 seconds'
      ON CONFLICT (assignment_id) WHERE consumed_at IS NULL
      DO UPDATE SET
        challenge_id = EXCLUDED.challenge_id,
        owner_id = EXCLUDED.owner_id,
        gateway_device_id = EXCLUDED.gateway_device_id,
        remote_device_id = EXCLUDED.remote_device_id,
        peer_public_key = EXCLUDED.peer_public_key,
        assigned_address = EXCLUDED.assigned_address,
        nonce_hash = EXCLUDED.nonce_hash,
        expires_at = EXCLUDED.expires_at,
        created_at = now()
      RETURNING challenge_id, assignment_id, gateway_device_id, remote_device_id,
                peer_public_key, assigned_address, expires_at
    `;
    if (!rows.length) {
      return json(res, 409, { issued: false, status: 'assignment_not_eligible', message: 'The assignment is not pending for this active gateway, or the gateway signing key/lease is unavailable.' });
    }
    return json(res, 200, {
      issued: true,
      algorithm: 'ES256',
      challengeId: rows[0].challenge_id,
      nonce,
      assignmentId: rows[0].assignment_id,
      gatewayDeviceId: rows[0].gateway_device_id,
      remoteDeviceId: rows[0].remote_device_id,
      peerPublicKey: rows[0].peer_public_key,
      assignedAddress: rows[0].assigned_address,
      expiresAt: rows[0].expires_at,
      vpnReady: false
    });
  } catch (error) {
    console.error('ONEWIFI installation challenge failed', error?.message || error);
    return json(res, 500, { error: 'Could not issue a peer installation challenge.' });
  }
  };
}

export default createGatewayPeerChallengeHandler();

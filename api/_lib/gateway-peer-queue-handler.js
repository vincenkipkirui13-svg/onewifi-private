import { authenticateDevice } from './device-auth.js';

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

const defaultNeonClient = async (url) => {
  const { neon } = await import('@neondatabase/serverless');
  return neon(url);
};

export function createGatewayPeerQueueHandler({ neonClient = defaultNeonClient, authenticate = authenticateDevice } = {}) {
  return async function handler(req, res) {
  if (!['GET', 'POST'].includes(req.method)) return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });

  try {
    const sql = await neonClient(process.env.DATABASE_URL);
    const device = await authenticate(sql, req);
    if (!device) return json(res, 401, { error: 'Device authentication failed.' });
    if (device.status !== 'active' || !device.is_home_gateway) {
      return json(res, 403, { error: 'Only the approved home gateway can manage pending peers.' });
    }

    const gateway = await sql`
      SELECT status.id FROM gateway_status status
      JOIN home_gateway_leases lease
        ON lease.owner_id = status.owner_id AND lease.device_id = status.device_id
       AND lease.status = 'active' AND lease.lease_expires_at > now()
      WHERE status.owner_id = ${device.owner_id}
        AND status.device_id = ${device.id}::uuid
        AND status.status = 'online'
        AND status.last_heartbeat_at > now() - interval '90 seconds'
      LIMIT 1
    `;
    if (!gateway.length) return json(res, 409, { error: 'Gateway presence is stale. Send a heartbeat before syncing peers.' });

    if (req.method === 'GET') {
      const peers = await sql`
        SELECT p.id AS assignment_id, p.assigned_address, p.status AS assignment_status,
               d.id AS device_id, d.device_name, d.public_key, p.created_at
        FROM wireguard_peer_assignments p
        JOIN registered_devices d ON d.id = p.remote_device_id AND d.owner_id = p.owner_id
        WHERE p.owner_id = ${device.owner_id}
          AND p.gateway_device_id = ${device.id}::uuid
          AND p.status IN ('pending_gateway_installation', 'active')
          AND d.status = 'active'
        ORDER BY p.created_at ASC
        LIMIT 100
      `;
      const revokedPeers = await sql`
        SELECT p.id AS assignment_id, d.id AS device_id, d.public_key
        FROM wireguard_peer_assignments p
        JOIN registered_devices d ON d.id = p.remote_device_id AND d.owner_id = p.owner_id
        WHERE p.owner_id = ${device.owner_id}
          AND p.gateway_device_id = ${device.id}::uuid
          AND p.status = 'revoked'
          AND d.public_key IS NOT NULL
        ORDER BY p.updated_at DESC
        LIMIT 100
      `;
      return json(res, 200, {
        peers,
        count: peers.length,
        revokedPeers,
        vpnReady: false
      });
    }

    // Unknown POST operations remain fail-closed. New peer activation must
    // use the dedicated signed installation-receipt handler.
    return json(res, 409, {
      acknowledged: false,
      status: 'gateway_installation_unverified',
      vpnReady: false,
      message: 'Unknown peer operation; use the signed installation-receipt protocol.'
    });

  } catch (error) {
    console.error('ONEWIFI gateway peer sync failed', error?.message || error);
    return json(res, 500, { error: 'Could not synchronize gateway peers.' });
  }
  };
}

export default createGatewayPeerQueueHandler();

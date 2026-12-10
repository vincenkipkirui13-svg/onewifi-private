import { neon } from '@neondatabase/serverless';
import { authenticateDevice } from '../_lib/device-auth.js';

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

export default async function handler(req, res) {
  if (!['GET', 'POST'].includes(req.method)) return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });

  try {
    const sql = neon(process.env.DATABASE_URL);
    const device = await authenticateDevice(sql, req);
    if (!device) return json(res, 401, { error: 'Device authentication failed.' });
    if (device.status !== 'active' || !device.is_home_gateway) {
      return json(res, 403, { error: 'Only the approved home gateway can manage pending peers.' });
    }

    const gateway = await sql`
      SELECT id FROM gateway_status
      WHERE owner_id = ${device.owner_id}
        AND device_id = ${device.id}::uuid
        AND status = 'online'
        AND last_heartbeat_at > now() - interval '90 seconds'
      LIMIT 1
    `;
    if (!gateway.length) return json(res, 409, { error: 'Gateway presence is stale. Send a heartbeat before syncing peers.' });

    if (req.method === 'GET') {
      const peers = await sql`
        SELECT p.id AS assignment_id, p.assigned_address, d.id AS device_id,
               d.device_name, d.public_key, p.created_at
        FROM wireguard_peer_assignments p
        JOIN registered_devices d ON d.id = p.remote_device_id AND d.owner_id = p.owner_id
        WHERE p.owner_id = ${device.owner_id}
          AND p.gateway_device_id = ${device.id}::uuid
          AND p.status = 'pending_gateway_installation'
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

    // Do not trust a device-side assertion as proof that the native
    // WireGuard peer was installed. The native engine currently supports a
    // bounded multi-peer prototype, but it is not wired to this queue and
    // has no authenticated installation receipt. Keep acknowledgement
    // disabled until that receipt is implemented and independently verified.
    return json(res, 409, {
      acknowledged: false,
      status: 'gateway_installation_unverified',
      vpnReady: false,
      message: 'Peer installation cannot be acknowledged until the gateway engine reports a verified installation.'
    });

  } catch (error) {
    console.error('ONEWIFI gateway peer sync failed', error?.message || error);
    return json(res, 500, { error: 'Could not synchronize gateway peers.' });
  }
}

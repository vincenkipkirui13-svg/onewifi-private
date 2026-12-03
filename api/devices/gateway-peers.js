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
      return json(res, 200, { peers, count: peers.length, vpnReady: false });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const assignmentId = String(body.assignmentId || '');
    if (!/^[0-9a-f-]{36}$/i.test(assignmentId)) {
      return json(res, 400, { error: 'A valid peer assignment ID is required.' });
    }
    const rows = await sql`
      UPDATE wireguard_peer_assignments
      SET status = 'active', installed_at = now(), updated_at = now()
      WHERE id = ${assignmentId}::uuid
        AND owner_id = ${device.owner_id}
        AND gateway_device_id = ${device.id}::uuid
        AND status = 'pending_gateway_installation'
        AND EXISTS (
          SELECT 1 FROM registered_devices remote
          WHERE remote.id = wireguard_peer_assignments.remote_device_id
            AND remote.status = 'active'
            AND remote.public_key IS NOT NULL
        )
      RETURNING id, assigned_address, status, installed_at
    `;
    if (!rows.length) return json(res, 404, { error: 'Pending peer assignment was not found or is no longer eligible.' });
    return json(res, 200, { acknowledged: true, peer: rows[0], vpnReady: false });
  } catch (error) {
    console.error('ONEWIFI gateway peer sync failed', error?.message || error);
    return json(res, 500, { error: 'Could not synchronize gateway peers.' });
  }
}

import { neon } from '@neondatabase/serverless';
import { authenticateDevice } from '../_lib/device-auth.js';

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

export default async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });

  try {
    const sql = neon(process.env.DATABASE_URL);
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const device = await authenticateDevice(sql, req);
    if (!device) return json(res, 401, { error: 'Device authentication failed. Re-enrol this device if its credential has expired.' });

    const updated = await sql`
      UPDATE registered_devices
      SET last_seen_at = now()
      WHERE id = ${device.id}::uuid
        AND owner_id = ${device.owner_id}
        AND status = 'active'
      RETURNING id, status,\n        (is_home_gateway AND EXISTS (\n          SELECT 1 FROM home_gateway_leases l\n          WHERE l.owner_id = registered_devices.owner_id\n            AND l.device_id = registered_devices.id\n            AND l.status = 'active'\n            AND l.lease_expires_at > now()\n        )) AS is_home_gateway,\n        last_seen_at
    `;

    if (!updated.length) {
      return json(res, 200, {
        authenticated: true,
        approved: false,
        connectionStatus: 'pending_approval',
        vpnReady: false
      });
    }

    const current = updated[0];
    if (current.is_home_gateway) {
      // A device heartbeat is not proof that an inbound UDP endpoint is
      // reachable. Never trust a client-supplied transportReady assertion.
      // Only the private UDP-verifier callback can promote endpoint metadata;
      // the heartbeat itself must never assert reachability.
      const endpointMetadata = JSON.stringify({ transportReady: false });
      await sql`
        INSERT INTO gateway_status (owner_id, device_id, status, endpoint_metadata, last_heartbeat_at, updated_at)
        VALUES (${device.owner_id}, ${device.id}::uuid, 'online', ${endpointMetadata}::jsonb, now(), now())
        ON CONFLICT (owner_id) DO UPDATE SET
          device_id = EXCLUDED.device_id,
          status = 'online',
          endpoint_metadata = CASE
            WHEN gateway_status.endpoint_metadata->>'transportReady' = 'true'
              AND (gateway_status.endpoint_metadata->>'verificationExpiresAt')::timestamptz > now()
            THEN gateway_status.endpoint_metadata
            ELSE EXCLUDED.endpoint_metadata
          END,
          last_heartbeat_at = now(),
          updated_at = now()
      `;
    }

    return json(res, 200, {
      authenticated: true,
      approved: true,
      deviceId: current.id,
      connectionStatus: 'online',
      isHomeGateway: current.is_home_gateway,
      vpnReady: false,
      heartbeatIntervalSeconds: 30
    });
  } catch (error) {
    console.error('ONEWIFI heartbeat failed', error?.message || error);
    return json(res, 500, { error: 'Could not update device heartbeat.' });
  }
}

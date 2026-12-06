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
      RETURNING id, status,
        (is_home_gateway AND EXISTS (
          SELECT 1 FROM home_gateway_leases l
          WHERE l.owner_id = registered_devices.owner_id
            AND l.device_id = registered_devices.id
            AND l.status = 'active'
            AND l.lease_expires_at > now()
        )) AS is_home_gateway,
        last_seen_at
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
      // Renew the lease and publish heartbeat status in one SQL statement.
      // This closes a handover race: if another phone claims the gateway first,
      // the UPDATE returns no row and the former phone cannot overwrite the new
      // gateway's online status.
      const endpointMetadata = JSON.stringify({ transportReady: false });
      await sql`
        WITH renewed AS (
          UPDATE home_gateway_leases
          SET lease_expires_at = now() + interval '90 seconds', updated_at = now()
          WHERE owner_id = ${device.owner_id}
            AND device_id = ${device.id}::uuid
            AND status = 'active'
            AND lease_expires_at > now()
          RETURNING owner_id, device_id
        )
        INSERT INTO gateway_status (owner_id, device_id, status, endpoint_metadata, last_heartbeat_at, updated_at)
        SELECT owner_id, device_id, 'online', ${endpointMetadata}::jsonb, now(), now()
        FROM renewed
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
      // The heartbeat is not proof that an inbound UDP endpoint is reachable.
      // It never asserts transportReady; only the private verifier may do so.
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

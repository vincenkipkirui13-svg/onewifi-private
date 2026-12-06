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
      RETURNING id, status, last_seen_at
    `;

    if (!updated.length) {
      return json(res, 200, {
        authenticated: true,
        approved: false,
        connectionStatus: 'pending_approval',
        vpnReady: false
      });
    }

    // Renew only if this device is still the active, unexpired lease holder.
    // Publishing gateway status from the same CTE prevents a replaced phone
    // from marking itself online after a handover.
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

    // Use a separate SQL statement so PostgreSQL takes a fresh READ COMMITTED
    // snapshot after any concurrent gateway claim has committed. A SELECT in
    // the renewal statement could still observe that statement's older
    // snapshot and briefly report the replaced phone as the active gateway.
    const leaseRows = await sql`
      SELECT EXISTS (
        SELECT 1
        FROM home_gateway_leases l
        WHERE l.owner_id = ${device.owner_id}
          AND l.device_id = ${device.id}::uuid
          AND l.status = 'active'
          AND l.lease_expires_at > now()
      ) AS is_home_gateway
    `;
    const isHomeGateway = leaseRows[0]?.is_home_gateway === true;

    return json(res, 200, {
      authenticated: true,
      approved: true,
      deviceId: updated[0].id,
      connectionStatus: 'online',
      isHomeGateway,
      vpnReady: false,
      heartbeatIntervalSeconds: 30
    });
  } catch (error) {
    console.error('ONEWIFI heartbeat failed', error?.message || error);
    return json(res, 500, { error: 'Could not update device heartbeat.' });
  }
}

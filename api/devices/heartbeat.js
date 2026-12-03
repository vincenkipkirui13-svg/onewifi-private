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
      RETURNING id, status, is_home_gateway, last_seen_at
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
      const endpointHost = String(body.endpointHost || '').trim();
      const endpointPort = Number(body.endpointPort);
      const transportReady = body.transportReady === true &&
        /^[A-Za-z0-9.-]{1,253}$/.test(endpointHost) &&
        Number.isInteger(endpointPort) && endpointPort >= 1 && endpointPort <= 65535;
      const endpointMetadata = JSON.stringify(transportReady
        ? { endpointHost, endpointPort, transportReady: true }
        : { transportReady: false });
      await sql`
        INSERT INTO gateway_status (owner_id, device_id, status, endpoint_metadata, last_heartbeat_at, updated_at)
        VALUES (${device.owner_id}, ${device.id}::uuid, 'online', ${endpointMetadata}::jsonb, now(), now())
        ON CONFLICT (owner_id) DO UPDATE SET
          device_id = EXCLUDED.device_id,
          status = 'online',
          endpoint_metadata = EXCLUDED.endpoint_metadata,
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

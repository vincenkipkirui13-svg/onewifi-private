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
    if (device.status !== 'active') return json(res, 403, { error: 'Only owner-approved devices can manage the home gateway role.' });

    if (req.method === 'GET') {
      const rows = await sql`
        SELECT l.owner_id, l.device_id, d.device_name, l.status, l.lease_expires_at,
               (l.status = 'active' AND l.lease_expires_at > now()) AS lease_valid,
               (l.device_id = ${device.id}::uuid AND l.status = 'active' AND l.lease_expires_at > now()) AS is_this_device
        FROM home_gateway_leases l
        LEFT JOIN registered_devices d ON d.id = l.device_id AND d.owner_id = l.owner_id
        WHERE l.owner_id = ${device.owner_id}
        LIMIT 1
      `;
      const current = rows[0] || null;
      return json(res, 200, {
        approved: true,
        currentGateway: current && current.lease_valid ? {
          deviceId: current.device_id,
          deviceName: current.device_name,
          leaseExpiresAt: current.lease_expires_at,
          isThisDevice: current.is_this_device
        } : null,
        canActivateThisDevice: !current?.lease_valid || current.device_id === device.id,
        vpnReady: false
      });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const action = String(body.action || '');
    if (action === 'activate') {
      const rows = await sql`SELECT * FROM onewifi_claim_home_gateway(${device.owner_id}, ${device.id}::uuid)`;
      const result = rows[0];
      return json(res, 200, {
        activated: true,
        gateway: {
          deviceId: result.selected_device_id,
          deviceName: result.selected_device_name,
          leaseExpiresAt: result.lease_expires_at
        },
        replacedDeviceId: result.previous_device_id,
        vpnReady: false,
        message: 'This phone holds the temporary Home Gateway role. The native listener and internet forwarding are separate readiness checks.'
      });
    }

    if (action === 'release') {
      const rows = await sql`SELECT onewifi_release_home_gateway(${device.owner_id}, ${device.id}::uuid) AS released`;
      if (!rows[0]?.released) return json(res, 409, { error: 'This phone is not the active Home Gateway.' });
      return json(res, 200, { released: true, vpnReady: false });
    }

    return json(res, 400, { error: 'Action must be activate or release.' });
  } catch (error) {
    if (error?.code === 'P0002') return json(res, 403, { error: 'This device is not approved or its device credential has expired.' });
    console.error('ONEWIFI gateway lease request failed', error?.message || error);
    return json(res, 500, { error: 'Could not update the Home Gateway role.' });
  }
}

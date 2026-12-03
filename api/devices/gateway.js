import { neon } from '@neondatabase/serverless';
import { timingSafeEqual } from 'node:crypto';

const json = (res, status, body) => { res.statusCode = status; res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store'); res.end(JSON.stringify(body)); };
function authorized(req) {
  const supplied = String(req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
  const expected = String(process.env.ONEWIFI_OWNER_SECRET || '');
  const a = Buffer.from(supplied); const b = Buffer.from(expected);
  return !!expected && a.length === b.length && timingSafeEqual(a, b);
}
export default async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!authorized(req)) return json(res, 401, { error: 'Owner authentication failed.' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const id = String(body.deviceId || '');
    if (!/^[0-9a-f-]{36}$/i.test(id)) return json(res, 400, { error: 'A valid device ID is required.' });
    const sql = neon(process.env.DATABASE_URL);
    const rows = await sql`
      UPDATE registered_devices
      SET is_home_gateway = (id = ${id}::uuid)
      WHERE owner_id = 'primary-owner'
        AND status <> 'revoked'
        AND EXISTS (
          SELECT 1 FROM registered_devices target
          WHERE target.id = ${id}::uuid
            AND target.owner_id = 'primary-owner'
            AND target.status <> 'revoked'
        )
      RETURNING id, device_name, status, is_home_gateway
    `;
    if (!rows.length) return json(res, 404, { error: 'Device was not found or has been revoked.' });
    return json(res, 200, { selected: true, gateway: rows.find(device => device.is_home_gateway) || null, vpnReady: false });
  } catch (error) {
    console.error('ONEWIFI gateway selection failed', error?.message || error);
    return json(res, 500, { error: 'Could not select the home gateway.' });
  }
}

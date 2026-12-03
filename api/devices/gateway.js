import { neon } from '@neondatabase/serverless';
import { timingSafeEqual } from 'node:crypto';

const json = (res, status, body) => { res.statusCode = status; res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store'); res.end(JSON.stringify(body)); };
function authorized(req) {
  const supplied = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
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
    const target = await sql`SELECT id FROM registered_devices WHERE id = ${id}::uuid AND owner_id = 'primary-owner' AND status = 'active' LIMIT 1`;
    if (!target.length) return json(res, 404, { error: 'Device was not found or has been revoked.' });
    // Retire any peer assignments tied to the previous gateway before switching.
    const previous = await sql`SELECT id FROM registered_devices WHERE owner_id = 'primary-owner' AND is_home_gateway = true AND id <> ${id}::uuid`;
    if (previous.length) {
      await sql`UPDATE wireguard_peer_assignments SET status = 'revoked', updated_at = now() WHERE gateway_device_id = ${previous[0].id}::uuid AND status <> 'revoked'`;
      await sql`UPDATE gateway_status SET status = 'offline', updated_at = now() WHERE device_id = ${previous[0].id}::uuid`;
    }
    // Clear the old selection before setting the new one to respect the one-gateway unique index.
    await sql`UPDATE registered_devices SET is_home_gateway = false WHERE owner_id = 'primary-owner' AND is_home_gateway = true`;
    const rows = await sql`
      UPDATE registered_devices
      SET is_home_gateway = true
      WHERE id = ${id}::uuid AND owner_id = 'primary-owner' AND status = 'active'
      RETURNING id, device_name, status, is_home_gateway
    `;
    if (!rows.length) return json(res, 404, { error: 'Device was not found or has been revoked.' });
    return json(res, 200, { selected: true, gateway: rows[0], vpnReady: false });
  } catch (error) {
    console.error('ONEWIFI gateway selection failed', error?.message || error);
    return json(res, 500, { error: 'Could not select the home gateway.' });
  }
}

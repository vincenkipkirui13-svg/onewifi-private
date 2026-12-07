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
  if (!['GET'].includes(req.method)) return json(res, 405, { error: 'Method not allowed' });
  if (!authorized(req)) return json(res, 401, { error: 'Owner authentication failed.' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const sql = neon(process.env.DATABASE_URL);
    const devices = await sql`
      SELECT id, device_name, device_type, status, is_home_gateway, created_at, last_seen_at,
             CASE WHEN status = 'active' AND last_seen_at > now() - interval '90 seconds' THEN 'online' ELSE 'offline' END AS connection_status
      FROM registered_devices
      WHERE owner_id = 'primary-owner'
      ORDER BY created_at DESC
      LIMIT 100
    `;
    return json(res, 200, { devices });
  } catch (error) {
    console.error('ONEWIFI device list failed', error?.message || error);
    return json(res, 500, { error: 'Could not load devices.' });
  }
}

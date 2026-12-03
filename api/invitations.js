import { neon } from '@neondatabase/serverless';
import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);
const json = (res, status, body) => { res.statusCode = status; res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store'); res.end(JSON.stringify(body)); };
const hash = value => createHash('sha256').update(value).digest('hex');
async function passwordHash(password) {
  const salt = randomBytes(16);
  const derived = await scrypt(password, salt, 64);
  return 'scrypt$' + salt.toString('hex') + '$' + Buffer.from(derived).toString('hex');
}
function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length && timingSafeEqual(left, right);
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  const supplied = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!process.env.ONEWIFI_OWNER_SECRET || !safeEqual(supplied, process.env.ONEWIFI_OWNER_SECRET)) return json(res, 401, { error: 'Owner authentication failed.' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const password = String(body.password || '');
    if (password.length < 8 || password.length > 128) return json(res, 400, { error: 'Use an invitation password between 8 and 128 characters.' });
    const code = randomBytes(18).toString('base64url').toUpperCase();
    const sql = neon(process.env.DATABASE_URL);
    const pHash = await passwordHash(password);
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString();
    const rows = await sql`INSERT INTO network_invitations (owner_id, code_hash, password_hash, expires_at, max_uses) VALUES ('primary-owner', ${hash(code)}, ${pHash}, ${expiresAt}, 1) RETURNING id, expires_at`;
    return json(res, 201, { id: rows[0].id, code, expiresAt: rows[0].expires_at });
  } catch (error) {
    console.error('ONEWIFI invitation create failed', error?.message || error);
    return json(res, 500, { error: 'Could not create invitation. Please try again.' });
  }
}

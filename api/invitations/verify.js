import { neon } from '@neondatabase/serverless';
import { createHash, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);
const json = (res, status, body) => { res.statusCode = status; res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store'); res.end(JSON.stringify(body)); };
const hash = value => createHash('sha256').update(value).digest('hex');
async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const expected = Buffer.from(parts[2], 'hex');
  const actual = Buffer.from(await scrypt(password, Buffer.from(parts[1], 'hex'), expected.length));
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    let code = String(body.code || '').trim().toUpperCase();
    if (code.includes('/')) {
      try { const url = new URL(code); const hashQuery = url.hash.includes('?') ? url.hash.split('?').slice(1).join('?') : ''; code = url.searchParams.get('code') || new URLSearchParams(hashQuery).get('code') || ''; } catch {}
    }
    const password = String(body.password || '');
    if (!code || !password || code.length > 128 || password.length > 128) return json(res, 400, { error: 'Enter a valid invitation code and password.' });
    const sql = neon(process.env.DATABASE_URL);
    const rows = await sql`SELECT id, password_hash, expires_at, max_uses, use_count FROM network_invitations WHERE code_hash = ${hash(code)} AND revoked_at IS NULL AND expires_at > now() AND use_count < max_uses LIMIT 1`;
    if (!rows.length || !(await verifyPassword(password, rows[0].password_hash))) return json(res, 401, { error: 'Invitation is invalid, expired, or the password is incorrect.' });
    return json(res, 200, { valid: true, invitationId: rows[0].id, expiresAt: rows[0].expires_at, message: 'Invitation verified. Device registration and VPN setup are the next steps.' });
  } catch (error) {
    console.error('ONEWIFI invitation verify failed', error?.message || error);
    return json(res, 500, { error: 'Could not verify invitation. Please try again.' });
  }
}

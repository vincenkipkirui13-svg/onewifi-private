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

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const expected = Buffer.from(parts[2], 'hex');
  const actual = Buffer.from(await scrypt(password, Buffer.from(parts[1], 'hex'), expected.length));
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length && timingSafeEqual(left, right);
}

async function createInvitation(req, res) {
  const supplied = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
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

async function verifyInvitation(req, res) {
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    let code = String(body.code || '').trim().toUpperCase();
    if (code.includes('/')) {
      try {
        const url = new URL(code);
        const hashQuery = url.hash.includes('?') ? url.hash.split('?').slice(1).join('?') : '';
        code = url.searchParams.get('code') || new URLSearchParams(hashQuery).get('code') || '';
      } catch {}
    }
    const password = String(body.password || '');
    if (!code || !password || code.length > 128 || password.length > 128) return json(res, 400, { error: 'Enter a valid invitation code and password.' });

    const sql = neon(process.env.DATABASE_URL);
    const codeHash = hash(code);
    const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    const ipHash = hash(forwarded || 'unknown-client');
    const attempts = await sql`
      INSERT INTO invitation_attempts (code_hash, ip_hash, attempt_count, window_started_at, updated_at)
      VALUES (${codeHash}, ${ipHash}, 1, now(), now())
      ON CONFLICT (code_hash, ip_hash) DO UPDATE SET
        attempt_count = CASE WHEN invitation_attempts.window_started_at < now() - interval '15 minutes' THEN 1 ELSE invitation_attempts.attempt_count + 1 END,
        window_started_at = CASE WHEN invitation_attempts.window_started_at < now() - interval '15 minutes' THEN now() ELSE invitation_attempts.window_started_at END,
        updated_at = now()
      RETURNING attempt_count
    `;
    if (Number(attempts[0]?.attempt_count || 0) > 8) return json(res, 429, { error: 'Too many attempts. Wait 15 minutes before trying again.' });

    const rows = await sql`SELECT password_hash FROM network_invitations WHERE code_hash = ${codeHash} AND revoked_at IS NULL AND expires_at > now() AND use_count < max_uses LIMIT 1`;
    if (!rows.length || !(await verifyPassword(password, rows[0].password_hash))) return json(res, 401, { error: 'Invitation is invalid, expired, or the password is incorrect.' });

    const enrollmentToken = randomBytes(32).toString('base64url');
    const tokenHash = hash(enrollmentToken);
    const issued = await sql`
      WITH consumed AS (
        UPDATE network_invitations
        SET use_count = use_count + 1
        WHERE code_hash = ${codeHash}
          AND revoked_at IS NULL
          AND expires_at > now()
          AND use_count < max_uses
        RETURNING id, owner_id
      )
      INSERT INTO device_enrollment_tokens (owner_id, invitation_id, token_hash, expires_at)
      SELECT owner_id, id, ${tokenHash}, now() + interval '15 minutes' FROM consumed
      RETURNING id, expires_at
    `;
    if (!issued.length) return json(res, 401, { error: 'This invitation has already been used, expired, or revoked.' });
    return json(res, 200, {
      valid: true,
      enrollmentToken,
      enrollmentExpiresAt: issued[0].expires_at,
      message: 'Invitation verified. Register this device within 15 minutes.'
    });
  } catch (error) {
    console.error('ONEWIFI invitation verify failed', error?.message || error);
    return json(res, 500, { error: 'Could not verify invitation. Please try again.' });
  }
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  const operation = String(req.query?.operation || '');
  if (operation === 'verify') return verifyInvitation(req, res);
  if (!operation) return createInvitation(req, res);
  return json(res, 404, { error: 'Unknown invitation operation.' });
}

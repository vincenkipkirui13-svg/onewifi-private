import { neon } from '@neondatabase/serverless';
import { createHash } from 'node:crypto';

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};
const hash = value => createHash('sha256').update(value).digest('hex');

function isWireGuardPublicKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) return false;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 32 &&
    decoded.toString('base64') === value &&
    decoded.some(byte => byte !== 0);
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const token = String(body.enrollmentToken || '');
    const deviceName = String(body.deviceName || '').trim();
    const publicKey = body.publicKey;

    if (token.length < 32 || token.length > 256) {
      return json(res, 400, { error: 'A valid enrollment token is required.' });
    }
    if (!deviceName || deviceName.length > 64) {
      return json(res, 400, { error: 'Device name must be between 1 and 64 characters.' });
    }
    if (!isWireGuardPublicKey(publicKey)) {
      return json(res, 400, { error: 'A valid WireGuard public key is required.' });
    }

    const sql = neon(process.env.DATABASE_URL);
    const rows = await sql`
      WITH consumed AS (
        UPDATE device_enrollment_tokens
        SET consumed_at = now()
        WHERE token_hash = ${hash(token)}
          AND consumed_at IS NULL
          AND expires_at > now()
        RETURNING owner_id, invitation_id
      )
      INSERT INTO registered_devices
        (owner_id, invitation_id, device_name, device_type, public_key, status)
      SELECT owner_id, invitation_id, ${deviceName}, 'remote_client', ${publicKey}, 'pending'
      FROM consumed
      RETURNING id, device_name, device_type, public_key, status, created_at
    `;
    if (!rows.length) {
      return json(res, 401, { error: 'Enrollment token is invalid, expired, or already used. Verify the invitation again.' });
    }
    return json(res, 201, {
      registered: true,
      device: {
        id: rows[0].id,
        name: rows[0].device_name,
        type: rows[0].device_type,
        publicKey: rows[0].public_key,
        status: rows[0].status,
        createdAt: rows[0].created_at
      },
      vpnReady: false,
      message: 'Device identity registered securely. The home gateway has not provisioned a peer or activated a tunnel.'
    });
  } catch (error) {
    console.error('ONEWIFI device registration failed', error?.message || error);
    return json(res, 500, { error: 'Could not register device. Please try again.' });
  }
}

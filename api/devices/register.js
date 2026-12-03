import { neon } from '@neondatabase/serverless';
import { createHash, randomBytes } from 'node:crypto';
import { isWireGuardPublicKey } from '../_lib/wireguard-key.js';

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};
const hash = value => createHash('sha256').update(value).digest('hex');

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
    const deviceCredential = randomBytes(32).toString('base64url');
    const rows = await sql`
      WITH consumed AS (
        UPDATE device_enrollment_tokens
        SET consumed_at = now()
        WHERE token_hash = ${hash(token)}
          AND consumed_at IS NULL
          AND expires_at > now()
        RETURNING owner_id, invitation_id
      ),
      inserted_device AS (
        INSERT INTO registered_devices
          (owner_id, invitation_id, device_name, device_type, public_key, status)
        SELECT owner_id, invitation_id, ${deviceName}, 'remote_client', ${publicKey}, 'pending'
        FROM consumed
        RETURNING id, owner_id, device_name, device_type, public_key, status, created_at
      ),
      inserted_credential AS (
        INSERT INTO device_credentials (owner_id, device_id, token_hash, expires_at)
        SELECT owner_id, id, ${hash(deviceCredential)}, now() + interval '90 days'
        FROM inserted_device
        RETURNING device_id
      )
      SELECT d.id, d.device_name, d.device_type, d.public_key, d.status, d.created_at
      FROM inserted_device d
      JOIN inserted_credential c ON c.device_id = d.id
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
      deviceCredential,
      credentialExpiresInDays: 90,
      vpnReady: false,
      message: 'Device identity registered securely. The home gateway has not provisioned a peer or activated a tunnel.'
    });
  } catch (error) {
    console.error('ONEWIFI device registration failed', error?.message || error);
    return json(res, 500, { error: 'Could not register device. Please try again.' });
  }
}

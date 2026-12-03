import { createHash, timingSafeEqual } from 'node:crypto';

const hash = value => createHash('sha256').update(value).digest('hex');

export async function authenticateDevice(sql, req) {
  const authorization = String(req.headers.authorization || '');
  const match = authorization.match(/^Bearer\s+([A-Za-z0-9_-]{40,128})$/i);
  if (!match) return null;

  const tokenHash = hash(match[1]);
  const rows = await sql`
    SELECT
      d.id,
      d.owner_id,
      d.device_name,
      d.device_type,
      d.status,
      d.is_home_gateway
    FROM device_credentials c
    JOIN registered_devices d
      ON d.id = c.device_id AND d.owner_id = c.owner_id
    WHERE c.token_hash = ${tokenHash}
      AND c.revoked_at IS NULL
      AND c.expires_at > now()
      AND d.status <> 'revoked'
    LIMIT 1
  `;
  if (!rows.length) return null;

  await sql`
    UPDATE device_credentials
    SET last_used_at = now()
    WHERE token_hash = ${tokenHash} AND revoked_at IS NULL
  `;
  return rows[0];
}

export function hashDeviceToken(token) {
  return hash(token);
}

import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { neon } from '@neondatabase/serverless';
import { authenticateDevice } from '../_lib/device-auth.js';

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

export default async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  if (!process.env.UDP_VERIFIER_URL || !process.env.VERIFIER_SHARED_SECRET) {
    return json(res, 503, { error: 'UDP verifier is not configured.' });
  }

  try {
    const sql = neon(process.env.DATABASE_URL);
    const device = await authenticateDevice(sql, req);
    if (!device) return json(res, 401, { error: 'Device authentication failed.' });
    if (device.status !== 'active' || !device.is_home_gateway) {
      return json(res, 403, { error: 'Only the approved home gateway can request a UDP challenge.' });
    }

    await sql`DELETE FROM gateway_udp_challenges WHERE expires_at <= now() AND consumed_at IS NULL`;
    const recent = await sql`SELECT 1 FROM gateway_udp_challenges WHERE gateway_device_id = ${device.id}::uuid AND created_at > now() - interval '15 seconds' LIMIT 1`;
    if (recent.length) return json(res, 429, { challengeIssued: false, status: 'challenge_rate_limited', vpnReady: false });
    const challengeId = randomUUID();
    const secret = randomBytes(32);
    const secretText = secret.toString('base64url');
    const expiresAt = new Date(Date.now() + 60_000).toISOString();
    const secretHash = createHash('sha256').update(secret).digest('hex');

    const inserted = await sql`
      INSERT INTO gateway_udp_challenges
        (challenge_id, owner_id, gateway_device_id, secret_hash, expires_at)
      SELECT ${challengeId}::uuid, d.owner_id, d.id, ${secretHash}, ${expiresAt}::timestamptz
      FROM registered_devices d
      WHERE d.id = ${device.id}::uuid
        AND d.owner_id = ${device.owner_id}
        AND d.status = 'active'
        AND d.is_home_gateway = true
      ON CONFLICT (gateway_device_id) WHERE consumed_at IS NULL DO NOTHING
      RETURNING challenge_id
    `;
    if (!inserted.length) return json(res, 409, { challengeIssued: false, status: 'challenge_already_pending', vpnReady: false });

    // A new probe means the previously observed mapping may have changed.
    // Invalidate it before the verifier begins; only its private callback can promote it again.
    await sql\`UPDATE gateway_status\n      SET endpoint_metadata = '{"transportReady":false}'::jsonb, updated_at = now()\n      WHERE owner_id = \${device.owner_id} AND device_id = \${device.id}::uuid\`;

    let verifierResponse;
    try {
      verifierResponse = await fetch(`${process.env.UDP_VERIFIER_URL.replace(/\/$/, '')}/v1/challenges/register`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${process.env.VERIFIER_SHARED_SECRET}`
        },
        body: JSON.stringify({
          challengeId,
          gatewayDeviceId: device.id,
          secret: secretText,
          expiresAt
        }),
        signal: AbortSignal.timeout(4000)
      });
      if (!verifierResponse.ok) throw new Error('Verifier registration rejected');
    } catch {
      await sql`DELETE FROM gateway_udp_challenges WHERE challenge_id = ${challengeId}::uuid AND consumed_at IS NULL`;
      return json(res, 503, { challengeIssued: false, status: 'verifier_unavailable', vpnReady: false });
    }

    return json(res, 200, {
      challengeIssued: true,
      challengeId,
      secret: secretText,
      expiresAt,
      verifierHost: new URL(process.env.UDP_VERIFIER_URL).hostname,
      verifierPort: Number(process.env.UDP_VERIFIER_PORT || 51821),
      protocolVersion: 1,
      vpnReady: false
    });
  } catch (error) {
    console.error('ONEWIFI UDP challenge issuance failed', error?.message || error);
    return json(res, 500, { error: 'Could not issue UDP reachability challenge.' });
  }
}

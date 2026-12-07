import { timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { neon } from '@neondatabase/serverless';

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

function validBearer(req) {
  const supplied = /^Bearer ([A-Za-z0-9_-]{32,256})$/.exec(String(req.headers.authorization || ''))?.[1] || '';
  const expected = process.env.VERIFIER_CALLBACK_TOKEN || '';
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  return a.length >= 32 && a.length === b.length && timingSafeEqual(a, b);
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL || !process.env.VERIFIER_CALLBACK_TOKEN) {
    return json(res, 503, { error: 'Verifier callback is not configured.' });
  }
  if (!validBearer(req)) return json(res, 401, { error: 'Unauthorized' });

  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const { protocolVersion, challengeId, gatewayDeviceId, observedIp, observedPort } = body;
    const ip = typeof observedIp === 'string' ? observedIp : '';
    const port = Number(observedPort);
    if (protocolVersion !== 1 ||
        typeof challengeId !== 'string' ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(challengeId) ||
        typeof gatewayDeviceId !== 'string' ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(gatewayDeviceId) ||
        !isIP(ip) || !Number.isInteger(port) || port < 1 || port > 65535) {
      return json(res, 400, { error: 'Invalid verifier result.' });
    }

    const sql = neon(process.env.DATABASE_URL);
    const rows = await sql`
      WITH eligible AS (
        SELECT c.challenge_id, c.owner_id, c.gateway_device_id
        FROM gateway_udp_challenges c
        JOIN registered_devices d
          ON d.id = c.gateway_device_id AND d.owner_id = c.owner_id
        JOIN gateway_status s
          ON s.device_id = d.id AND s.owner_id = d.owner_id
        WHERE c.challenge_id = ${challengeId}::uuid
          AND c.gateway_device_id = ${gatewayDeviceId}::uuid
          AND c.consumed_at IS NULL
          AND c.expires_at > now()
          AND d.status = 'active'
          AND d.is_home_gateway = true
          AND s.status = 'online'
          AND s.last_heartbeat_at > now() - interval '90 seconds'
        FOR UPDATE OF c
      ),
      consumed AS (
        UPDATE gateway_udp_challenges c
        SET consumed_at = now()
        FROM eligible e
        WHERE c.challenge_id = e.challenge_id
          AND c.consumed_at IS NULL
        RETURNING c.owner_id, c.gateway_device_id
      ),
      promoted AS (
        UPDATE gateway_status s
        SET endpoint_metadata = jsonb_build_object(
              'transportReady', true,
              'endpointHost', ${ip},
              'endpointPort', ${port},
              'verificationExpiresAt', now() + interval '5 minutes',
              'verifiedAt', now(),
              'verificationMethod', 'udp_challenge_v1'
            ),
            updated_at = now()
        FROM consumed c
        WHERE s.owner_id = c.owner_id
          AND s.device_id = c.gateway_device_id
          AND s.status = 'online'
          AND s.last_heartbeat_at > now() - interval '90 seconds'
        RETURNING s.device_id
      )
      SELECT device_id FROM promoted
    `;
    if (!rows.length) return json(res, 409, { verified: false, status: 'challenge_invalid_or_stale' });
    return json(res, 200, { verified: true });
  } catch (error) {
    console.error('ONEWIFI UDP verifier callback failed', error?.message || error);
    return json(res, 500, { error: 'Could not apply UDP verifier result.' });
  }
}

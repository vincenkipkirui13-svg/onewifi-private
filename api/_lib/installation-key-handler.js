import { authenticateDevice } from './device-auth.js';
import { parseInstallationPublicKey } from './installation-receipt.js';

const defaultNeonClient = async (url) => {
  const { neon } = await import('@neondatabase/serverless');
  return neon(url);
};

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

export function createInstallationKeyHandler({ neonClient = defaultNeonClient, authenticate = authenticateDevice } = {}) {
  return async function handler(req, res) {
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const publicKey = String(body.publicKey || '');
    if (!parseInstallationPublicKey(publicKey)) {
      return json(res, 400, { error: 'A valid P-256 installation signing public key is required.' });
    }

    const sql = await neonClient(process.env.DATABASE_URL);
    const device = await authenticate(sql, req);
    if (!device) return json(res, 401, { error: 'Device authentication failed.' });
    if (device.status !== 'active' || !device.is_home_gateway) {
      return json(res, 403, { error: 'Only the approved home gateway can register an installation signing key.' });
    }

    const rows = await sql`
      UPDATE registered_devices d
      SET installation_signing_public_key = COALESCE(d.installation_signing_public_key, ${publicKey}),
          installation_signing_key_registered_at = COALESCE(d.installation_signing_key_registered_at, now())
      WHERE d.id = ${device.id}::uuid
        AND d.owner_id = ${device.owner_id}
        AND d.status = 'active'
        AND d.is_home_gateway = true
        AND EXISTS (
          SELECT 1 FROM home_gateway_leases l
          WHERE l.owner_id = d.owner_id
            AND l.device_id = d.id
            AND l.status = 'active'
            AND l.lease_expires_at > now()
        )
        AND (d.installation_signing_public_key IS NULL OR d.installation_signing_public_key = ${publicKey})
      RETURNING d.installation_signing_key_registered_at
    `;
    if (!rows.length) {
      return json(res, 409, { registered: false, error: 'The gateway lease is no longer valid or a different signing key is already registered. Key rotation requires device re-enrollment.' });
    }
    return json(res, 200, {
      registered: true,
      algorithm: 'ES256',
      registeredAt: rows[0].installation_signing_key_registered_at,
      vpnReady: false
    });
  } catch (error) {
    console.error('ONEWIFI installation key registration failed', error?.message || error);
    return json(res, 500, { error: 'Could not register the installation signing key.' });
  }
  };
}

export default createInstallationKeyHandler();

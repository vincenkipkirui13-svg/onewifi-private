import { neon } from '@neondatabase/serverless';
import { authenticateDevice } from '../_lib/device-auth.js';

const MAX_GATEWAY_PEERS = 16;

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

export default async function handler(req, res) {
  if (!['GET', 'POST'].includes(req.method)) return json(res, 405, { error: 'Method not allowed' });
  if (!process.env.DATABASE_URL) return json(res, 503, { error: 'Database is not configured.' });

  try {
    const sql = neon(process.env.DATABASE_URL);
    const device = await authenticateDevice(sql, req);
    if (!device) return json(res, 401, { error: 'Device authentication failed.' });
    if (device.status !== 'active' || device.device_type !== 'remote_client' || device.is_home_gateway) {
      return json(res, 403, { error: 'Only an owner-approved remote device can request peer configuration.' });
    }

    if (req.method === 'POST') {
      const gateways = await sql`
        SELECT g.id
        FROM registered_devices g
        JOIN gateway_status s ON s.device_id = g.id AND s.owner_id = g.owner_id
        JOIN home_gateway_leases lease
          ON lease.owner_id = g.owner_id AND lease.device_id = g.id
         AND lease.status = 'active' AND lease.lease_expires_at > now()
        WHERE g.owner_id = ${device.owner_id}
          AND g.is_home_gateway = true
          AND g.status = 'active'
          AND s.status = 'online'
          AND s.last_heartbeat_at > now() - interval '90 seconds'
        LIMIT 1
      `;
      if (!gateways.length) {
        return json(res, 409, { provisioned: false, status: 'gateway_offline', message: 'The approved home gateway has not checked in recently.' });
      }

      const existing = await sql`
        SELECT id, gateway_device_id, assigned_address, status
        FROM wireguard_peer_assignments
        WHERE remote_device_id = ${device.id}::uuid AND status <> 'revoked'
        LIMIT 1
      `;
      if (existing.length) {
        if (existing[0].gateway_device_id !== gateways[0].id) {
          return json(res, 409, { provisioned: false, status: 'gateway_changed', message: 'This device has an existing peer assignment. Revoke it before assigning a different gateway.' });
        }
        return json(res, 200, {
          provisioned: existing[0].status === 'active',
          status: existing[0].status,
          assignmentId: existing[0].id,
          assignedAddress: existing[0].assigned_address,
          vpnReady: false
        });
      }

      const rows = await sql`
        WITH owner_lock AS MATERIALIZED (
          SELECT pg_advisory_xact_lock(
            hashtextextended('onewifi-home-gateway:' || ${device.owner_id}, 0)
          )
        ),
        gateway AS (
          SELECT g.id, g.owner_id
          FROM registered_devices g
          JOIN gateway_status s ON s.device_id = g.id AND s.owner_id = g.owner_id
          JOIN home_gateway_leases lease
            ON lease.owner_id = g.owner_id AND lease.device_id = g.id
           AND lease.status = 'active' AND lease.lease_expires_at > now()
          CROSS JOIN owner_lock
          WHERE g.id = ${gateways[0].id}::uuid
            AND g.status = 'active'
            AND g.is_home_gateway = true
            AND s.status = 'online'
            AND s.last_heartbeat_at > now() - interval '90 seconds'
          LIMIT 1
        ),
        available_address AS (
          SELECT ('10.77.0.' || candidate.host || '/32')::cidr AS address
          FROM generate_series(2, 254) AS candidate(host)
          CROSS JOIN gateway
          WHERE (
            SELECT count(*) FROM wireguard_peer_assignments existing
            WHERE existing.gateway_device_id = gateway.id
              AND existing.status <> 'revoked'
          ) < ${MAX_GATEWAY_PEERS}
            AND NOT EXISTS (
            SELECT 1 FROM wireguard_peer_assignments p
            WHERE p.gateway_device_id = gateway.id
              AND p.assigned_address = ('10.77.0.' || candidate.host || '/32')::cidr
              AND p.status <> 'revoked'
          )
          ORDER BY candidate.host
          LIMIT 1
        )
        INSERT INTO wireguard_peer_assignments
          (owner_id, gateway_device_id, remote_device_id, assigned_address, status)
        SELECT gateway.owner_id, gateway.id, ${device.id}::uuid, available_address.address, 'pending_gateway_installation'
        FROM gateway CROSS JOIN available_address
        ON CONFLICT (remote_device_id) WHERE status <> 'revoked' DO NOTHING
        RETURNING id, assigned_address, status
      `;
      if (!rows.length) return json(res, 409, { provisioned: false, status: 'capacity_or_race', message: 'A peer assignment could not be created. Refresh and try again.' });
      return json(res, 202, {
        provisioned: false,
        status: rows[0].status,
        assignmentId: rows[0].id,
        assignedAddress: rows[0].assigned_address,
        message: 'Peer request queued. The home gateway must install and acknowledge this peer before configuration is released.',
        vpnReady: false
      });
    }

    const rows = await sql`
      SELECT
        p.id,
        p.assigned_address,
        p.status,
        g.public_key AS gateway_public_key,
        s.endpoint_metadata,
        s.last_heartbeat_at
      FROM wireguard_peer_assignments p
      JOIN registered_devices g ON g.id = p.gateway_device_id AND g.owner_id = p.owner_id
      JOIN gateway_status s ON s.device_id = g.id AND s.owner_id = g.owner_id
      JOIN home_gateway_leases lease
        ON lease.owner_id = g.owner_id AND lease.device_id = g.id
       AND lease.status = 'active' AND lease.lease_expires_at > now()
      WHERE p.remote_device_id = ${device.id}::uuid
        AND p.owner_id = ${device.owner_id}
        AND p.status = 'active'
        AND g.status = 'active'
        AND g.is_home_gateway = true
        AND s.status = 'online'
        AND s.last_heartbeat_at > now() - interval '90 seconds'
      LIMIT 1
    `;
    if (!rows.length) return json(res, 409, { provisioned: false, status: 'awaiting_gateway_installation', vpnReady: false });
    const row = rows[0];
    const metadata = row.endpoint_metadata || {};
    const host = String(metadata.endpointHost || '');
    const port = Number(metadata.endpointPort);
    const verificationExpiry = Date.parse(metadata.verificationExpiresAt || '');
    if (metadata.transportReady !== true || metadata.verificationMethod !== 'udp_challenge_v1' ||
        !Number.isFinite(verificationExpiry) || verificationExpiry <= Date.now() ||
        !/^[A-Za-z0-9.-]{1,253}$/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) {
      return json(res, 409, { provisioned: false, status: 'gateway_endpoint_unavailable', vpnReady: false });
    }
    if (!row.gateway_public_key) return json(res, 409, { provisioned: false, status: 'gateway_key_unavailable', vpnReady: false });

    return json(res, 200, {
      provisioned: true,
      status: 'peer_installed',
      assignmentId: row.id,
      clientAddress: row.assigned_address,
      gateway: {
        publicKey: row.gateway_public_key,
        endpointHost: host,
        endpointPort: port
      },
      allowedIps: ['0.0.0.0/0', '::/0'],
      vpnReady: false,
      message: 'Peer parameters are available. The Android tunnel engine and end-to-end routing still require separate activation and testing.'
    });
  } catch (error) {
    console.error('ONEWIFI peer configuration failed', error?.message || error);
    return json(res, 500, { error: 'Could not process peer configuration.' });
  }
}

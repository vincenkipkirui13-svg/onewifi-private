-- ONEWIFI migration 004: allow revoked peer slots to be safely reused.
ALTER TABLE wireguard_peer_assignments
  DROP CONSTRAINT IF EXISTS wireguard_peer_assignments_remote_unique;
ALTER TABLE wireguard_peer_assignments
  DROP CONSTRAINT IF EXISTS wireguard_peer_assignments_gateway_address_unique;

CREATE UNIQUE INDEX IF NOT EXISTS wireguard_peer_assignments_remote_active_unique
  ON wireguard_peer_assignments (remote_device_id)
  WHERE status <> 'revoked';

CREATE UNIQUE INDEX IF NOT EXISTS wireguard_peer_assignments_gateway_address_active_unique
  ON wireguard_peer_assignments (gateway_device_id, assigned_address)
  WHERE status <> 'revoked';

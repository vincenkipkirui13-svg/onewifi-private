-- ONEWIFI migration 003: controlled WireGuard peer provisioning queue.
CREATE TABLE IF NOT EXISTS wireguard_peer_assignments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id text NOT NULL,
  gateway_device_id uuid NOT NULL REFERENCES registered_devices(id) ON DELETE CASCADE,
  remote_device_id uuid NOT NULL REFERENCES registered_devices(id) ON DELETE CASCADE,
  assigned_address cidr NOT NULL,
  status text NOT NULL DEFAULT 'pending_gateway_installation',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  installed_at timestamptz,
  CONSTRAINT wireguard_peer_assignments_status_check
    CHECK (status IN ('pending_gateway_installation', 'active', 'revoked')),
  CONSTRAINT wireguard_peer_assignments_remote_unique UNIQUE (remote_device_id),
  CONSTRAINT wireguard_peer_assignments_gateway_address_unique
    UNIQUE (gateway_device_id, assigned_address)
);

CREATE INDEX IF NOT EXISTS wireguard_peer_assignments_gateway_pending_idx
  ON wireguard_peer_assignments (gateway_device_id, status, created_at);

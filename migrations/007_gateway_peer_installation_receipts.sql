-- ONEWIFI migration 007: authenticated gateway peer-installation receipts.
-- The gateway signing key is separate from the WireGuard X25519 identity.
ALTER TABLE registered_devices
  ADD COLUMN IF NOT EXISTS installation_signing_public_key text,
  ADD COLUMN IF NOT EXISTS installation_signing_key_registered_at timestamptz;

CREATE TABLE IF NOT EXISTS gateway_peer_installation_challenges (
  challenge_id uuid PRIMARY KEY,
  owner_id text NOT NULL,
  assignment_id uuid NOT NULL REFERENCES wireguard_peer_assignments(id) ON DELETE CASCADE,
  gateway_device_id uuid NOT NULL REFERENCES registered_devices(id) ON DELETE CASCADE,
  remote_device_id uuid NOT NULL REFERENCES registered_devices(id) ON DELETE CASCADE,
  peer_public_key text NOT NULL,
  assigned_address cidr NOT NULL,
  nonce_hash text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  receipt_hash text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS gateway_peer_installation_challenges_assignment_idx
  ON gateway_peer_installation_challenges (assignment_id, created_at DESC);

CREATE INDEX IF NOT EXISTS gateway_peer_installation_challenges_expiry_idx
  ON gateway_peer_installation_challenges (expires_at)
  WHERE consumed_at IS NULL;

-- A gateway can have only one unconsumed installation challenge at a time.
CREATE UNIQUE INDEX IF NOT EXISTS gateway_peer_installation_one_open_per_assignment
  ON gateway_peer_installation_challenges (assignment_id)
  WHERE consumed_at IS NULL;

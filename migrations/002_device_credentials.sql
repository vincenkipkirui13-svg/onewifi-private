-- ONEWIFI migration 002: device-bound API credentials.
-- Apply to the ONEWIFI Neon database before enabling device heartbeat endpoints.
CREATE TABLE IF NOT EXISTS device_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id text NOT NULL,
  device_id uuid NOT NULL REFERENCES registered_devices(id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at timestamptz,
  expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS device_credentials_device_active_idx
  ON device_credentials (device_id)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS registered_devices_last_seen_idx
  ON registered_devices (owner_id, last_seen_at);

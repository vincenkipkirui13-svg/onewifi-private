-- ONEWIFI migration 005: one-time authenticated UDP reachability challenges.
CREATE TABLE IF NOT EXISTS gateway_udp_challenges (
  challenge_id uuid PRIMARY KEY,
  owner_id text NOT NULL,
  gateway_device_id uuid NOT NULL REFERENCES registered_devices(id) ON DELETE CASCADE,
  secret_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS gateway_udp_challenges_gateway_expiry_idx
  ON gateway_udp_challenges (gateway_device_id, expires_at DESC);

CREATE INDEX IF NOT EXISTS gateway_udp_challenges_unused_expiry_idx
  ON gateway_udp_challenges (expires_at)
  WHERE consumed_at IS NULL;

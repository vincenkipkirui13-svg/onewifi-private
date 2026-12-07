-- ONEWIFI migration 006: single, replaceable home-gateway lease.
-- Apply this migration to Neon before deploying the gateway lease API.

CREATE TABLE IF NOT EXISTS home_gateway_leases (
  owner_id text PRIMARY KEY,
  device_id uuid REFERENCES registered_devices(id) ON DELETE SET NULL,
  status text NOT NULL DEFAULT 'released',
  lease_expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT home_gateway_leases_status_check
    CHECK (status IN ('active', 'released', 'expired'))
);

CREATE INDEX IF NOT EXISTS home_gateway_leases_active_expiry_idx
  ON home_gateway_leases (lease_expires_at)
  WHERE status = 'active';

-- A database advisory lock serializes all claims for one family network.
-- The entire handover runs inside this function's transaction.
CREATE OR REPLACE FUNCTION onewifi_claim_home_gateway(
  p_owner_id text,
  p_device_id uuid
)
RETURNS TABLE (
  selected_device_id uuid,
  selected_device_name text,
  previous_device_id uuid,
  lease_expires_at timestamptz
)
LANGUAGE plpgsql
AS $$
DECLARE
  v_previous_device_id uuid;
  v_device_name text;
  v_expiry timestamptz;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('onewifi-home-gateway:' || p_owner_id, 0));

  SELECT d.device_name
    INTO v_device_name
  FROM registered_devices d
  WHERE d.id = p_device_id
    AND d.owner_id = p_owner_id
    AND d.status = 'active'
    AND EXISTS (
      SELECT 1
      FROM device_credentials c
      WHERE c.device_id = d.id
        AND c.owner_id = d.owner_id
        AND c.revoked_at IS NULL
        AND c.expires_at > now()
    )
  FOR UPDATE;

  IF v_device_name IS NULL THEN
    RAISE EXCEPTION 'device_not_approved_or_credential_invalid' USING ERRCODE = 'P0002';
  END IF;

  SELECT l.device_id
    INTO v_previous_device_id
  FROM home_gateway_leases l
  WHERE l.owner_id = p_owner_id
    AND l.status = 'active'
  FOR UPDATE;

  -- Retire the old gateway's assignments before granting the replacement.
  IF v_previous_device_id IS NOT NULL AND v_previous_device_id <> p_device_id THEN
    UPDATE wireguard_peer_assignments
       SET status = 'revoked', updated_at = now()
     WHERE owner_id = p_owner_id
       AND gateway_device_id = v_previous_device_id
       AND status <> 'revoked';

    UPDATE gateway_status
       SET status = 'offline', updated_at = now()
     WHERE owner_id = p_owner_id
       AND device_id = v_previous_device_id;
  END IF;

  UPDATE registered_devices
     SET is_home_gateway = false
   WHERE owner_id = p_owner_id
     AND is_home_gateway = true;

  UPDATE registered_devices
     SET is_home_gateway = true
   WHERE id = p_device_id
     AND owner_id = p_owner_id
     AND status = 'active';

  v_expiry := now() + interval '90 seconds';

  INSERT INTO home_gateway_leases
    (owner_id, device_id, status, lease_expires_at, created_at, updated_at)
  VALUES
    (p_owner_id, p_device_id, 'active', v_expiry, now(), now())
  ON CONFLICT (owner_id) DO UPDATE
    SET device_id = EXCLUDED.device_id,
        status = 'active',
        lease_expires_at = EXCLUDED.lease_expires_at,
        updated_at = now();

  RETURN QUERY SELECT p_device_id, v_device_name,
    CASE WHEN v_previous_device_id = p_device_id THEN NULL ELSE v_previous_device_id END,
    v_expiry;
END;
$$;

CREATE OR REPLACE FUNCTION onewifi_release_home_gateway(
  p_owner_id text,
  p_device_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
AS $$
DECLARE
  v_current_device_id uuid;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('onewifi-home-gateway:' || p_owner_id, 0));

  SELECT device_id INTO v_current_device_id
  FROM home_gateway_leases
  WHERE owner_id = p_owner_id AND status = 'active'
  FOR UPDATE;

  IF v_current_device_id IS DISTINCT FROM p_device_id THEN
    RETURN false;
  END IF;

  UPDATE registered_devices
     SET is_home_gateway = false
   WHERE id = p_device_id AND owner_id = p_owner_id;

  UPDATE wireguard_peer_assignments
     SET status = 'revoked', updated_at = now()
   WHERE owner_id = p_owner_id
     AND gateway_device_id = p_device_id
     AND status <> 'revoked';

  UPDATE gateway_status
     SET status = 'offline', updated_at = now()
   WHERE owner_id = p_owner_id AND device_id = p_device_id;

  UPDATE home_gateway_leases
     SET status = 'released', lease_expires_at = NULL, updated_at = now()
   WHERE owner_id = p_owner_id AND device_id = p_device_id;

  RETURN true;
END;
$$;


-- Revoke a device and retire its gateway role under the same per-owner lock
-- used by activation. This prevents a concurrent claim from reviving a device
-- while its credentials and gateway assignments are being revoked.
CREATE OR REPLACE FUNCTION onewifi_revoke_device(
  p_owner_id text,
  p_device_id uuid
)
RETURNS TABLE (
  revoked_device_id uuid,
  revoked_device_name text
)
LANGUAGE plpgsql
AS $$
DECLARE
  v_device_name text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('onewifi-home-gateway:' || p_owner_id, 0));

  SELECT d.device_name
    INTO v_device_name
  FROM registered_devices d
  WHERE d.id = p_device_id
    AND d.owner_id = p_owner_id
    AND d.status <> 'revoked'
  FOR UPDATE;

  IF v_device_name IS NULL THEN
    RETURN;
  END IF;

  UPDATE registered_devices
     SET status = 'revoked', is_home_gateway = false
   WHERE id = p_device_id AND owner_id = p_owner_id;

  UPDATE device_credentials
     SET revoked_at = COALESCE(revoked_at, now())
   WHERE device_id = p_device_id AND owner_id = p_owner_id;

  UPDATE home_gateway_leases
     SET status = 'released', lease_expires_at = NULL, updated_at = now()
   WHERE owner_id = p_owner_id
     AND device_id = p_device_id
     AND status = 'active';

  UPDATE gateway_status
     SET status = 'offline', updated_at = now()
   WHERE owner_id = p_owner_id AND device_id = p_device_id;

  UPDATE wireguard_peer_assignments
     SET status = 'revoked', updated_at = now()
   WHERE owner_id = p_owner_id
     AND (remote_device_id = p_device_id OR gateway_device_id = p_device_id)
     AND status <> 'revoked';

  RETURN QUERY SELECT p_device_id, v_device_name;
END;
$$;

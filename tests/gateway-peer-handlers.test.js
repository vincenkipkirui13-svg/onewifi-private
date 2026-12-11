import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createGatewayPeerChallengeHandler } from '../api/_lib/gateway-peer-challenge-handler.js';
import { createGatewayPeerReceiptHandler } from '../api/_lib/gateway-peer-receipt-handler.js';
import { createInstallationKeyHandler } from '../api/_lib/installation-key-handler.js';
import { createGatewayPeerQueueHandler } from '../api/_lib/gateway-peer-queue-handler.js';
import { installationReceiptPayload, sha256Hex } from '../api/_lib/installation-receipt.js';

const UUID = '3d2d70d7-0b86-4e5d-8c34-1a8c6bb49f40';
const ASSIGNMENT = 'aebc0c5a-16f2-4e1a-94b4-3a6d4eaf88cc';
const GATEWAY = 'f24d2b11-7d4b-4f30-8e29-7a6c9d4a6b21';
const REMOTE = '1c6a0a7d-63c9-4fb1-a19e-7e8c3a9d1f40';
const PEER_KEY = Buffer.alloc(32, 5).toString('base64');
const NONCE = Buffer.alloc(32, 9).toString('base64url');
const gateway = { id: GATEWAY, owner_id: 'family-owner', status: 'active', is_home_gateway: true };

function responseRecorder() {
  return {
    statusCode: 0,
    headers: {},
    body: null,
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
    end(value) { this.body = JSON.parse(value); }
  };
}

function fakeNeon(rowsByCall = []) {
  const calls = [];
  const client = () => async (strings, ...values) => {
    calls.push({ query: strings.join(' ? '), values });
    return rowsByCall[calls.length - 1] ?? [];
  };
  return { client, calls };
}

function withDatabaseUrl() {
  const previous = process.env.DATABASE_URL;
  process.env.DATABASE_URL = 'postgres://integration-test.invalid/onewifi';
  return () => {
    if (previous === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = previous;
  };
}

test('challenge handler rejects malformed assignment IDs before database access', async () => {
  const restore = withDatabaseUrl();
  try {
    let authenticated = false;
    const fake = fakeNeon();
    const handler = createGatewayPeerChallengeHandler({
      neonClient: fake.client,
      authenticate: async () => { authenticated = true; return gateway; }
    });
    const res = responseRecorder();
    await handler({ method: 'POST', body: { assignmentId: 'not-a-uuid' }, headers: {} }, res);
    assert.equal(res.statusCode, 400);
    assert.equal(authenticated, false);
    assert.equal(fake.calls.length, 0);
  } finally { restore(); }
});

test('challenge handler issues a short-lived nonce and stores only its hash', async () => {
  const restore = withDatabaseUrl();
  try {
    const fake = fakeNeon([[{
      challenge_id: UUID,
      assignment_id: ASSIGNMENT,
      gateway_device_id: GATEWAY,
      remote_device_id: REMOTE,
      peer_public_key: PEER_KEY,
      assigned_address: '10.77.0.2/32',
      expires_at: '2026-12-11T17:00:00.000Z'
    }]]);
    const handler = createGatewayPeerChallengeHandler({
      neonClient: fake.client,
      authenticate: async () => gateway,
      makeRandomUUID: () => UUID,
      makeRandomBytes: () => Buffer.alloc(32, 9)
    });
    const res = responseRecorder();
    await handler({ method: 'POST', body: { assignmentId: ASSIGNMENT }, headers: {} }, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.issued, true);
    assert.equal(res.body.nonce, NONCE);
    assert.equal(res.body.vpnReady, false);
    assert.ok(fake.calls[0].query.includes('ON CONFLICT (assignment_id)'));
    assert.ok(fake.calls[0].values.includes(sha256Hex(NONCE)));
    assert.ok(!fake.calls[0].values.includes(NONCE));
    assert.equal(res.headers['cache-control'], 'no-store');
  } finally { restore(); }
});

test('challenge handler refuses a device that is not the active home gateway', async () => {
  const restore = withDatabaseUrl();
  try {
    const fake = fakeNeon();
    const handler = createGatewayPeerChallengeHandler({
      neonClient: fake.client,
      authenticate: async () => ({ ...gateway, is_home_gateway: false })
    });
    const res = responseRecorder();
    await handler({ method: 'POST', body: { assignmentId: ASSIGNMENT }, headers: {} }, res);
    assert.equal(res.statusCode, 403);
    assert.equal(fake.calls.length, 0);
  } finally { restore(); }
});

test('challenge handler reports assignments that fail live lease or pending checks', async () => {
  const restore = withDatabaseUrl();
  try {
    const fake = fakeNeon([[]]);
    const handler = createGatewayPeerChallengeHandler({
      neonClient: fake.client,
      authenticate: async () => gateway,
      makeRandomUUID: () => UUID,
      makeRandomBytes: () => Buffer.alloc(32, 9)
    });
    const res = responseRecorder();
    await handler({ method: 'POST', body: { assignmentId: ASSIGNMENT }, headers: {} }, res);
    assert.equal(res.statusCode, 409);
    assert.equal(res.body.issued, false);
  } finally { restore(); }
});

test('installation-key handler registers a valid P-256 public key for an active gateway', async () => {
  const restore = withDatabaseUrl();
  try {
    const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const publicKey = pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
    const fake = fakeNeon([[{ installation_signing_key_registered_at: '2026-12-11T17:00:00.000Z' }]]);
    const handler = createInstallationKeyHandler({
      neonClient: fake.client,
      authenticate: async () => gateway
    });
    const res = responseRecorder();
    await handler({ method: 'POST', body: { publicKey }, headers: {} }, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.registered, true);
    assert.equal(res.body.algorithm, 'ES256');
    assert.equal(res.body.vpnReady, false);
    assert.ok(fake.calls[0].values.includes(publicKey));
    assert.ok(fake.calls[0].query.includes('installation_signing_public_key'));
  } finally { restore(); }
});

test('installation-key handler rejects malformed keys before authentication', async () => {
  const restore = withDatabaseUrl();
  try {
    let authenticated = false;
    const fake = fakeNeon();
    const handler = createInstallationKeyHandler({
      neonClient: fake.client,
      authenticate: async () => { authenticated = true; return gateway; }
    });
    const res = responseRecorder();
    await handler({ method: 'POST', body: { publicKey: 'not-a-key' }, headers: {} }, res);
    assert.equal(res.statusCode, 400);
    assert.equal(authenticated, false);
    assert.equal(fake.calls.length, 0);
  } finally { restore(); }
});

function receiptFixture(overrides = {}) {
  const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicKey = pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  const fields = {
    challengeId: UUID,
    nonce: NONCE,
    assignmentId: ASSIGNMENT,
    gatewayDeviceId: GATEWAY,
    remoteDeviceId: REMOTE,
    peerPublicKey: PEER_KEY,
    assignedAddress: '10.77.0.2/32'
  };
  const payload = installationReceiptPayload(fields);
  const signature = sign('sha256', Buffer.from(payload), pair.privateKey).toString('base64url');
  const challenge = {
    challenge_id: UUID,
    assignment_id: ASSIGNMENT,
    gateway_device_id: GATEWAY,
    remote_device_id: REMOTE,
    peer_public_key: PEER_KEY,
    assigned_address: '10.77.0.2/32',
    nonce_hash: sha256Hex(NONCE),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    consumed_at: null,
    receipt_hash: null,
    assignment_status: 'pending_gateway_installation',
    installation_signing_public_key: publicKey,
    ...overrides
  };
  return { fields, signature, challenge, publicKey };
}

test('receipt handler verifies a signature and atomically activates the exact assignment', async () => {
  const restore = withDatabaseUrl();
  try {
    const fixture = receiptFixture();
    const fake = fakeNeon([[fixture.challenge], [{ id: ASSIGNMENT }]]);
    const handler = createGatewayPeerReceiptHandler({
      neonClient: fake.client,
      authenticate: async () => gateway
    });
    const res = responseRecorder();
    await handler({
      method: 'POST',
      body: { challengeId: UUID, assignmentId: ASSIGNMENT, nonce: NONCE, signature: fixture.signature },
      headers: {}
    }, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.acknowledged, true);
    assert.equal(res.body.status, 'active');
    assert.equal(res.body.vpnReady, false);
    assert.equal(fake.calls.length, 2);
    assert.ok(fake.calls[1].query.includes('pg_advisory_xact_lock'));
    assert.ok(fake.calls[1].query.includes("pending_gateway_installation"));
  } finally { restore(); }
});

test('receipt handler rejects a wrong nonce before attempting activation', async () => {
  const restore = withDatabaseUrl();
  try {
    const fixture = receiptFixture();
    const fake = fakeNeon([[fixture.challenge]]);
    const handler = createGatewayPeerReceiptHandler({
      neonClient: fake.client,
      authenticate: async () => gateway
    });
    const res = responseRecorder();
    await handler({
      method: 'POST',
      body: { challengeId: UUID, assignmentId: ASSIGNMENT, nonce: Buffer.alloc(32, 8).toString('base64url'), signature: fixture.signature },
      headers: {}
    }, res);
    assert.equal(res.statusCode, 401);
    assert.equal(fake.calls.length, 1);
  } finally { restore(); }
});

test('receipt handler rejects invalid signatures without consuming a challenge', async () => {
  const restore = withDatabaseUrl();
  try {
    const fixture = receiptFixture();
    const fake = fakeNeon([[fixture.challenge]]);
    const handler = createGatewayPeerReceiptHandler({
      neonClient: fake.client,
      authenticate: async () => gateway
    });
    const res = responseRecorder();
    await handler({
      method: 'POST',
      body: { challengeId: UUID, assignmentId: ASSIGNMENT, nonce: NONCE, signature: Buffer.alloc(64, 1).toString('base64url') },
      headers: {}
    }, res);
    assert.equal(res.statusCode, 401);
    assert.equal(fake.calls.length, 1);
  } finally { restore(); }
});

test('receipt handler treats the exact consumed receipt as idempotent', async () => {
  const restore = withDatabaseUrl();
  try {
    const fixture = receiptFixture({
      consumed_at: new Date().toISOString(),
      receipt_hash: null,
      assignment_status: 'active'
    });
    fixture.challenge.receipt_hash = sha256Hex(fixture.signature);
    const fake = fakeNeon([[fixture.challenge]]);
    const handler = createGatewayPeerReceiptHandler({
      neonClient: fake.client,
      authenticate: async () => gateway
    });
    const res = responseRecorder();
    await handler({
      method: 'POST',
      body: { challengeId: UUID, assignmentId: ASSIGNMENT, nonce: NONCE, signature: fixture.signature },
      headers: {}
    }, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.acknowledged, true);
    assert.equal(res.body.alreadyActive, true);
    assert.equal(fake.calls.length, 1);
  } finally { restore(); }
});

test('receipt handler rejects an expired challenge and a stale assignment', async () => {
  const restore = withDatabaseUrl();
  try {
    const expired = receiptFixture({ expires_at: new Date(Date.now() - 60_000).toISOString() });
    const expiredFake = fakeNeon([[expired.challenge]]);
    const expiredHandler = createGatewayPeerReceiptHandler({
      neonClient: expiredFake.client,
      authenticate: async () => gateway
    });
    const expiredRes = responseRecorder();
    await expiredHandler({
      method: 'POST',
      body: { challengeId: UUID, assignmentId: ASSIGNMENT, nonce: NONCE, signature: expired.signature },
      headers: {}
    }, expiredRes);
    assert.equal(expiredRes.statusCode, 409);
    assert.equal(expiredFake.calls.length, 1);

    const stale = receiptFixture();
    const staleFake = fakeNeon([[stale.challenge], []]);
    const staleHandler = createGatewayPeerReceiptHandler({
      neonClient: staleFake.client,
      authenticate: async () => gateway
    });
    const staleRes = responseRecorder();
    await staleHandler({
      method: 'POST',
      body: { challengeId: UUID, assignmentId: ASSIGNMENT, nonce: NONCE, signature: stale.signature },
      headers: {}
    }, staleRes);
    assert.equal(staleRes.statusCode, 409);
    assert.equal(staleRes.body.acknowledged, false);
    assert.equal(staleFake.calls.length, 2);
  } finally { restore(); }
});


test('gateway peer queue restores active assignments as well as pending assignments', async () => {
  const restore = withDatabaseUrl();
  try {
    const activePeer = {
      assignment_id: ASSIGNMENT,
      assigned_address: '10.77.0.2/32',
      assignment_status: 'active',
      device_id: REMOTE,
      device_name: 'Family phone',
      public_key: PEER_KEY
    };
    const pendingPeer = {
      ...activePeer,
      assignment_id: UUID,
      assigned_address: '10.77.0.3/32',
      assignment_status: 'pending_gateway_installation'
    };
    const revokedPeer = {
      assignment_id: '5e2f95f0-0d4e-4c58-bb19-bf6eae2ecb0d',
      device_id: REMOTE,
      public_key: PEER_KEY
    };
    const fake = fakeNeon([[{ id: GATEWAY }], [pendingPeer, activePeer], [revokedPeer]]);
    const handler = createGatewayPeerQueueHandler({
      neonClient: fake.client,
      authenticate: async () => gateway
    });
    const res = responseRecorder();
    await handler({ method: 'GET', headers: {} }, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.peers.length, 2);
    assert.deepEqual(res.body.peers.map(peer => peer.assignment_status), [
      'pending_gateway_installation',
      'active'
    ]);
    assert.equal(res.body.revokedPeers.length, 1);
    assert.equal(res.body.vpnReady, false);
    assert.ok(fake.calls[0].query.includes('home_gateway_leases'));
    assert.ok(fake.calls[1].query.includes("p.status IN ('pending_gateway_installation', 'active')"));
  } finally { restore(); }
});

test('gateway peer queue refuses stale gateway presence before returning assignments', async () => {
  const restore = withDatabaseUrl();
  try {
    const fake = fakeNeon([[]]);
    const handler = createGatewayPeerQueueHandler({
      neonClient: fake.client,
      authenticate: async () => gateway
    });
    const res = responseRecorder();
    await handler({ method: 'GET', headers: {} }, res);
    assert.equal(res.statusCode, 409);
    assert.equal(fake.calls.length, 1);
  } finally { restore(); }
});

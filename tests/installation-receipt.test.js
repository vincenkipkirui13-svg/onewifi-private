import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import {
  installationReceiptPayload,
  parseInstallationPublicKey,
  verifyInstallationReceipt,
  sha256Hex
} from '../api/_lib/installation-receipt.js';

const fixture = () => {
  const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicKey = pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  const fields = {
    challengeId: '3d2d70d7-0b86-4e5d-8c34-1a8c6bb49f40',
    nonce: Buffer.alloc(32, 9).toString('base64url'),
    assignmentId: 'aebc0c5a-16f2-4e1a-94b4-3a6d4eaf88cc',
    gatewayDeviceId: 'f24d2b11-7d4b-4f30-8e29-7a6c9d4a6b21',
    remoteDeviceId: '1c6a0a7d-63c9-4fb1-a19e-7e8c3a9d1f40',
    peerPublicKey: Buffer.alloc(32, 5).toString('base64'),
    assignedAddress: '10.77.0.2/32'
  };
  const payload = installationReceiptPayload(fields);
  const signature = sign('sha256', Buffer.from(payload), pair.privateKey).toString('base64url');
  return { pair, publicKey, fields, payload, signature };
};

test('accepts a valid P-256 installation receipt signature', () => {
  const value = fixture();
  assert.ok(parseInstallationPublicKey(value.publicKey));
  assert.equal(verifyInstallationReceipt(value.publicKey, value.payload, value.signature), true);
});

test('rejects altered receipt fields and malformed signing keys', () => {
  const value = fixture();
  assert.equal(verifyInstallationReceipt(value.publicKey, value.payload + '\nchanged', value.signature), false);
  assert.equal(parseInstallationPublicKey('not-a-key'), null);
  assert.equal(verifyInstallationReceipt('not-a-key', value.payload, value.signature), false);
});

test('canonical payload rejects newline injection and preserves field order', () => {
  const value = fixture();
  assert.ok(value.payload.startsWith('ONEWIFI_PEER_INSTALL_RECEIPT_V1\n'));
  assert.ok(value.payload.endsWith('10.77.0.2/32\ninstalled'));
  assert.throws(() => installationReceiptPayload({ ...value.fields, remoteDeviceId: 'bad\nfield' }), TypeError);
});

test('nonce and signature hashes are deterministic', () => {
  const value = fixture();
  assert.equal(sha256Hex(value.fields.nonce), sha256Hex(value.fields.nonce));
});

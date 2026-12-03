import test from 'node:test';
import assert from 'node:assert/strict';
import { isWireGuardPublicKey } from '../api/_lib/wireguard-key.js';

test('accepts a canonical 32-byte WireGuard public key', () => {
  const key = Buffer.from(Array.from({ length: 32 }, (_, index) => index + 1)).toString('base64');
  assert.equal(isWireGuardPublicKey(key), true);
});

test('rejects malformed, non-canonical, and wrong-length keys', () => {
  assert.equal(isWireGuardPublicKey('not-a-key'), false);
  assert.equal(isWireGuardPublicKey(Buffer.alloc(31, 1).toString('base64')), false);
  assert.equal(isWireGuardPublicKey(Buffer.alloc(33, 1).toString('base64')), false);
  assert.equal(isWireGuardPublicKey('A'.repeat(43) + '='), false);
});

test('rejects the all-zero WireGuard key', () => {
  assert.equal(isWireGuardPublicKey(Buffer.alloc(32).toString('base64')), false);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { buildFrame, parseFrame, responseMac, safeEqual } from '../services/udp-verifier/server.js';

const id = '123e4567-e89b-42d3-a456-426614174000';

test('parses only exact versioned registration frame lengths', () => {
  const frame = buildFrame(1, id);
  assert.equal(frame.length, 22);
  assert.equal(parseFrame(frame).id, id.replaceAll('-', ''));
  assert.equal(parseFrame(Buffer.concat([frame, Buffer.from([0])])), null);
  assert.equal(parseFrame(Buffer.from('BAD!').length ? Buffer.from('BAD!') : frame), null);
});

test('challenge and response frames preserve the 32-byte nonce and MAC', () => {
  const nonce = randomBytes(32);
  const challenge = buildFrame(2, id, nonce);
  const response = buildFrame(3, id, Buffer.concat([nonce, randomBytes(32)]));
  assert.equal(parseFrame(challenge).type, 2);
  const parsed = parseFrame(response);
  assert.equal(parsed.nonce.toString('hex'), nonce.toString('hex'));
  assert.equal(parsed.mac.length, 32);
});

test('rejects unknown message types, versions, malformed IDs and payload lengths', () => {
  assert.throws(() => buildFrame(1, 'not-a-uuid'));
  const unknownType = buildFrame(9, id);
  assert.equal(parseFrame(unknownType), null);
  const wrongVersion = buildFrame(1, id);
  wrongVersion[4] = 2;
  assert.equal(parseFrame(wrongVersion), null);
  assert.equal(parseFrame(Buffer.alloc(22)), null);
});

test('response MAC is bound to challenge ID and nonce', () => {
  const secret = randomBytes(32);
  const idBytes = Buffer.from(id.replaceAll('-', ''), 'hex');
  const nonce = randomBytes(32);
  const mac = responseMac(secret, idBytes, nonce);
  assert.equal(mac.length, 32);
  assert.equal(safeEqual(mac, responseMac(secret, idBytes, nonce)), true);
  assert.equal(safeEqual(mac, responseMac(secret, idBytes, randomBytes(32))), false);
  assert.equal(safeEqual(mac, responseMac(randomBytes(32), idBytes, nonce)), false);
  assert.equal(safeEqual(mac, Buffer.alloc(31)), false);
});

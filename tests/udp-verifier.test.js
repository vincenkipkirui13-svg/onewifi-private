import test from 'node:test';
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { randomBytes, randomUUID } from 'node:crypto';
import { buildFrame, parseFrame, responseMac, safeEqual, createVerifier } from '../services/udp-verifier/server.js';

const id = '123e4567-e89b-42d3-a456-426614174000';

function withTimeout(promise, milliseconds, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), milliseconds);
    })
  ]).finally(() => clearTimeout(timer));
}

test('parses only exact versioned registration frame lengths', () => {
  const frame = buildFrame(1, id);
  assert.equal(frame.length, 22);
  assert.equal(parseFrame(frame).id, id.replaceAll('-', ''));
  assert.equal(parseFrame(Buffer.concat([frame, Buffer.from([0])])), null);
  assert.equal(parseFrame(Buffer.from('BAD!')), null);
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

test('verifies a challenge response from the same observed UDP source and calls backend', async t => {
  let callbackBody;
  let callbackCount = 0;
  const verifierToken = 'v'.repeat(40);
  const callbackToken = 'c'.repeat(40);
  const verifier = createVerifier({
    udpPort: 0,
    httpPort: 0,
    host: '127.0.0.1',
    verifierToken,
    callbackUrl: 'https://backend.example/api/internal/udp-verifier-result',
    callbackToken,
    fetchImpl: async (_url, options) => {
      callbackBody = JSON.parse(options.body);
      callbackCount += 1;
      return { ok: true, status: 200 };
    }
  });
  const ports = await verifier.listen();
  const client = createSocket('udp4');
  t.after(async () => {
    client.close();
    await verifier.close();
  });

  const challengeId = randomUUID();
  const secret = randomBytes(32);
  const secretText = secret.toString('base64url');
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  const registration = await fetch(`http://127.0.0.1:${ports.httpPort}/v1/challenges/register`, {
    method: 'POST',
    headers: { authorization: `Bearer ${verifierToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ challengeId, gatewayDeviceId: randomUUID(), secret: secretText, expiresAt })
  });
  assert.equal(registration.status, 201);

  client.bind(0, '127.0.0.1');
  await once(client, 'listening');
  const source = client.address();
  const challengePromise = withTimeout(once(client, 'message'), 2000, 'Verifier did not return a UDP challenge');
  client.send(buildFrame(1, challengeId), ports.udpPort, '127.0.0.1');
  const [challengePacket, challengeInfo] = await challengePromise;
  assert.equal(challengeInfo.port, ports.udpPort);
  const challenge = parseFrame(challengePacket);
  assert.equal(challenge.type, 2);
  assert.equal(challenge.nonce.length, 32, 'challenge parser must expose its nonce');

  const mac = responseMac(secret, Buffer.from(challengeId.replaceAll('-', ''), 'hex'), challenge.nonce);
  const callbackPromise = new Promise((resolve, reject) => {
    const deadline = setTimeout(() => reject(new Error('Verifier callback timed out')), 1500);
    const poll = () => {
      if (callbackBody) {
        clearTimeout(deadline);
        resolve();
      } else setTimeout(poll, 10);
    };
    poll();
  });
  client.send(buildFrame(3, challengeId, Buffer.concat([challenge.nonce, mac])), ports.udpPort, '127.0.0.1');
  await callbackPromise;
  assert.equal(callbackBody.observedIp, '127.0.0.1');
  assert.equal(callbackBody.observedPort, source.port);
  assert.equal(callbackBody.challengeId, challengeId);
  client.send(buildFrame(3, challengeId, Buffer.concat([challenge.nonce, mac])), ports.udpPort, '127.0.0.1');
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.equal(callbackCount, 1, 'a successful challenge must not be replayable');
});

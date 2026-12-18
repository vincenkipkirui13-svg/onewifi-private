import test from 'node:test';
import assert from 'node:assert/strict';
import { selectGatewayPeerHandler } from '../api/_lib/gateway-peer-router.js';

const handlers = {
  queue: () => 'queue',
  signingKey: () => 'key',
  challenge: () => 'challenge',
  receipt: () => 'receipt'
};

test('gateway peer GET preserves the existing queue handler', () => {
  assert.equal(selectGatewayPeerHandler('GET', undefined, handlers), handlers.queue);
});

test('gateway peer POST routes each signed-installation operation explicitly', () => {
  assert.equal(selectGatewayPeerHandler('POST', 'register_installation_key', handlers), handlers.signingKey);
  assert.equal(selectGatewayPeerHandler('POST', 'issue_installation_challenge', handlers), handlers.challenge);
  assert.equal(selectGatewayPeerHandler('POST', 'submit_installation_receipt', handlers), handlers.receipt);
});

test('unknown POST retains the legacy disabled acknowledgement response', () => {
  assert.equal(selectGatewayPeerHandler('POST', 'unknown', handlers), handlers.queue);
});

test('unsupported HTTP methods are rejected before handler execution', () => {
  assert.equal(selectGatewayPeerHandler('PUT', 'submit_installation_receipt', handlers), null);
});

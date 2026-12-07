import test from 'node:test';
import assert from 'node:assert/strict';
import { authenticateDevice } from '../api/_lib/device-auth.js';

test('rejects missing or malformed device bearer credentials without querying the database', async () => {
  let called = false;
  const sql = async () => { called = true; return []; };
  assert.equal(await authenticateDevice(sql, { headers: {} }), null);
  assert.equal(await authenticateDevice(sql, { headers: { authorization: 'Bearer short' } }), null);
  assert.equal(called, false);
});

test('authenticates a device token by hash and updates last-used time', async () => {
  const token = Buffer.alloc(32, 7).toString('base64url');
  const calls = [];
  const sql = async (strings, ...values) => {
    calls.push({ query: strings.join('?'), values });
    if (calls.length === 1) {
      return [{
        id: 'device-id',
        owner_id: 'primary-owner',
        device_name: 'Family phone',
        device_type: 'remote_client',
        status: 'active',
        is_home_gateway: true
      }];
    }
    return [];
  };
  const device = await authenticateDevice(sql, {
    headers: { authorization: 'Bearer ' + token }
  });
  assert.equal(device.id, 'device-id');
  assert.equal(device.is_home_gateway, true);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].values[0], (await import('node:crypto')).createHash('sha256').update(token).digest('hex'));
});

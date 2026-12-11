import queueHandler from '../_lib/gateway-peer-queue-handler.js';
import signingKeyHandler from '../_lib/installation-key-handler.js';
import challengeHandler from '../_lib/gateway-peer-challenge-handler.js';
import receiptHandler from '../_lib/gateway-peer-receipt-handler.js';
import { selectGatewayPeerHandler } from '../_lib/gateway-peer-router.js';

const json = (res, status, body) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
};

/**
 * Single Vercel function for gateway peer synchronization and signed
 * installation receipts. The GET queue contract remains unchanged.
 * POST operations are explicitly dispatched after the existing device
 * authentication in each dedicated handler.
 */
export default async function handler(req, res) {
  const body = typeof req.body === 'string' ? (() => {
    try { return JSON.parse(req.body); } catch { return {}; }
  })() : (req.body || {});
  const selected = selectGatewayPeerHandler(req.method, body.operation, {
    queue: queueHandler,
    signingKey: signingKeyHandler,
    challenge: challengeHandler,
    receipt: receiptHandler
  });
  if (!selected) return json(res, 405, { error: 'Method not allowed' });
  return selected(req, res);
}

import queueHandler from '../_lib/gateway-peer-queue-handler.js';
import signingKeyHandler from '../_lib/installation-key-handler.js';
import challengeHandler from '../_lib/gateway-peer-challenge-handler.js';
import receiptHandler from '../_lib/gateway-peer-receipt-handler.js';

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
  if (req.method === 'GET') return queueHandler(req, res);
  if (req.method !== 'POST') return json(res, 405, { error: 'Method not allowed' });

  const body = typeof req.body === 'string' ? (() => {
    try { return JSON.parse(req.body); } catch { return {}; }
  })() : (req.body || {});
  switch (body.operation) {
    case 'register_installation_key':
      return signingKeyHandler(req, res);
    case 'issue_installation_challenge':
      return challengeHandler(req, res);
    case 'submit_installation_receipt':
      return receiptHandler(req, res);
    default:
      // Preserve the old disabled acknowledgement response for clients
      // that still POST without a recognized operation.
      return queueHandler(req, res);
  }
}

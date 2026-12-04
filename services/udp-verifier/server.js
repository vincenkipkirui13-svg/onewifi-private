import { createServer } from 'node:http';
import { createSocket } from 'node:dgram';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';

const MAGIC = Buffer.from('OWF1');
const VERSION = 1;
const TYPES = Object.freeze({ REGISTER: 1, CHALLENGE: 2, RESPONSE: 3 });
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DOMAIN = Buffer.from('ONEWIFI/UDP/1/RESPONSE\0');
const MAX_CHALLENGES = 5000;
const MAX_DATAGRAM = 256;
const CHALLENGE_TTL_MS = 90_000;
const CALLBACK_TIMEOUT_MS = 4000;

export function uuidBytes(value) {
  if (!UUID_RE.test(value)) throw new Error('Invalid challenge ID');
  return Buffer.from(value.replaceAll('-', ''), 'hex');
}

export function buildFrame(type, id, payload = Buffer.alloc(0)) {
  const idBytes = Buffer.isBuffer(id) ? id : uuidBytes(id);
  if (idBytes.length !== 16) throw new Error('Challenge ID must be 16 bytes');
  return Buffer.concat([MAGIC, Buffer.from([VERSION, type]), idBytes, payload]);
}

export function parseFrame(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 22 || buffer.length > MAX_DATAGRAM) return null;
  if (!buffer.subarray(0, 4).equals(MAGIC) || buffer[4] !== VERSION) return null;
  const type = buffer[5];
  const expected = type === TYPES.REGISTER ? 22 : type === TYPES.CHALLENGE ? 54 : type === TYPES.RESPONSE ? 86 : -1;
  if (buffer.length !== expected) return null;
  return {
    type,
    id: buffer.subarray(6, 22).toString('hex'),
    nonce: type === TYPES.CHALLENGE || type === TYPES.RESPONSE ? buffer.subarray(22, 54) : null,
    mac: type === TYPES.RESPONSE ? buffer.subarray(54, 86) : null
  };
}

export function responseMac(secret, idBytes, nonce) {
  return createHmac('sha256', secret).update(DOMAIN).update(idBytes).update(nonce).digest();
}

export function safeEqual(left, right) {
  return Buffer.isBuffer(left) && Buffer.isBuffer(right) &&
    left.length === right.length && timingSafeEqual(left, right);
}

function normalizeAddress(address) {
  return address.startsWith('::ffff:') ? address.slice(7) : address;
}

function bearerMatches(req, expected) {
  const header = String(req.headers.authorization || '');
  const supplied = /^Bearer ([A-Za-z0-9_-]{32,256})$/.exec(header)?.[1] || '';
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected || '');
  return a.length > 0 && a.length === b.length && timingSafeEqual(a, b);
}

function sendJson(res, status, value) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(value));
}

export function createVerifier({
  udpPort = Number(process.env.UDP_PORT || 51821),
  httpPort = Number(process.env.PORT || 8080),
  host = process.env.HOST || '0.0.0.0',
  verifierToken = process.env.VERIFIER_SHARED_SECRET,
  callbackUrl = process.env.VERIFIER_CALLBACK_URL,
  callbackToken = process.env.VERIFIER_CALLBACK_TOKEN,
  now = () => Date.now(),
  fetchImpl = fetch
} = {}) {
  if (!verifierToken || verifierToken.length < 32) throw new Error('VERIFIER_SHARED_SECRET must be at least 32 characters');
  if (!callbackUrl || !/^https:\/\//.test(callbackUrl)) throw new Error('VERIFIER_CALLBACK_URL must be an HTTPS URL');
  if (!callbackToken || callbackToken.length < 32) throw new Error('VERIFIER_CALLBACK_TOKEN must be at least 32 characters');

  const challenges = new Map();
  const sourceRates = new Map();
  const udp = createSocket('udp4');
  let http;
  let closed = false;

  function prune() {
    const time = now();
    for (const [id, item] of challenges) if (item.expiresAt <= time || item.used) challenges.delete(id);
    for (const [ip, item] of sourceRates) if (item.resetAt <= time) sourceRates.delete(ip);
  }

  function allowSource(ip) {
    const time = now();
    let rate = sourceRates.get(ip);
    if (!rate || rate.resetAt <= time) {
      if (!rate && sourceRates.size >= 10_000) prune();
      if (!rate && sourceRates.size >= 10_000) return false;
      rate = { count: 0, resetAt: time + 60_000 };
      sourceRates.set(ip, rate);
    }
    rate.count += 1;
    return rate.count <= 60;
  }

  async function report(item, rinfo) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), CALLBACK_TIMEOUT_MS);
    try {
      const response = await fetchImpl(callbackUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${callbackToken}`
        },
        body: JSON.stringify({
          protocolVersion: VERSION,
          challengeId: item.id,
          gatewayDeviceId: item.gatewayDeviceId,
          observedIp: normalizeAddress(rinfo.address),
          observedPort: rinfo.port
        }),
        signal: controller.signal
      });
      if (!response.ok) throw new Error(`Verifier callback returned HTTP ${response.status}`);
    } finally {
      clearTimeout(timeout);
    }
  }

  udp.on('message', async (message, rinfo) => {
    if (closed || message.length > MAX_DATAGRAM) return;
    const ip = normalizeAddress(rinfo.address);
    if (!isIP(ip) || !allowSource(ip)) return;
    const frame = parseFrame(message);
    if (!frame) return;
    const item = challenges.get(frame.id);
    if (!item || item.expiresAt <= now() || item.used) return;

    if (frame.type === TYPES.REGISTER) {
      if (item.probing) return;
      item.probing = true;
      item.source = { address: ip, port: rinfo.port };
      item.nonce = randomBytes(32);
      const challenge = buildFrame(TYPES.CHALLENGE, item.idBytes, item.nonce);
      udp.send(challenge, rinfo.port, ip, error => {
        if (error) challenges.delete(item.id.replaceAll('-', ''));
      });
      return;
    }

    if (frame.type !== TYPES.RESPONSE || !item.probing || !item.source || !item.nonce) return;
    if (item.source.address !== ip || item.source.port !== rinfo.port) return;
    if (!safeEqual(frame.nonce, item.nonce)) return;
    const expected = responseMac(item.secret, item.idBytes, item.nonce);
    if (!safeEqual(frame.mac, expected)) return;
    if (item.inFlight) return;
    item.inFlight = true;
    try {
      await report(item, rinfo);
      item.used = true;
      challenges.delete(item.id.replaceAll('-', ''));
    } catch {
      // Fail closed. A fresh challenge is required after callback failure.
      challenges.delete(item.id.replaceAll('-', ''));
    }
  });

  http = createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      return sendJson(res, 200, { status: 'ok', pendingChallenges: challenges.size });
    }
    if (req.method !== 'POST' || req.url !== '/v1/challenges/register') {
      return sendJson(res, 404, { error: 'Not found' });
    }
    if (!bearerMatches(req, verifierToken)) return sendJson(res, 401, { error: 'Unauthorized' });
    let body = '';
    for await (const chunk of req) {
      body += chunk;
      if (body.length > 4096) return sendJson(res, 413, { error: 'Request too large' });
    }
    let data;
    try { data = JSON.parse(body); } catch { return sendJson(res, 400, { error: 'Invalid JSON' }); }
    const { challengeId, gatewayDeviceId, secret, expiresAt } = data || {};
    if (typeof challengeId !== 'string' || !UUID_RE.test(challengeId) ||
        typeof gatewayDeviceId !== 'string' || gatewayDeviceId.length > 128 ||
        typeof secret !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(secret)) {
      return sendJson(res, 400, { error: 'Invalid challenge registration' });
    }
    const expiry = Date.parse(expiresAt);
    if (!Number.isFinite(expiry) || expiry <= now() || expiry > now() + CHALLENGE_TTL_MS) {
      return sendJson(res, 400, { error: 'Invalid challenge expiry' });
    }
    prune();
    if (challenges.size >= MAX_CHALLENGES) return sendJson(res, 503, { error: 'Verifier at capacity' });
    const id = challengeId.toLowerCase();
    const challengeKey = id.replaceAll('-', '');
    if (challenges.has(challengeKey)) return sendJson(res, 409, { error: 'Challenge already registered' });
    const secretBytes = Buffer.from(secret, 'base64url');
    if (secretBytes.length !== 32) return sendJson(res, 400, { error: 'Invalid challenge secret' });
    challenges.set(challengeKey, {
      id,
      idBytes: uuidBytes(id),
      gatewayDeviceId,
      secret: secretBytes,
      expiresAt: expiry,
      probing: false,
      inFlight: false,
      used: false,
      source: null,
      nonce: null
    });
    return sendJson(res, 201, { registered: true });
  });
  http.headersTimeout = 5000;
  http.requestTimeout = 5000;
  http.keepAliveTimeout = 1000;

  return {
    listen() {
      return new Promise((resolve, reject) => {
        http.once('error', reject);
        udp.once('error', reject);
        http.listen(httpPort, host, () => {
          udp.bind(udpPort, host, () => resolve({ httpPort: http.address().port, udpPort: udp.address().port }));
        });
      });
    },
    close() {
      closed = true;
      challenges.clear();
      return Promise.all([
        new Promise(resolve => { if (udp.closed) resolve(); else udp.close(resolve); }),
        new Promise(resolve => { if (!http?.listening) resolve(); else http.close(resolve); })
      ]);
    },
    get pendingChallenges() { return challenges.size; }
  };
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  const verifier = createVerifier();
  verifier.listen().then(({ httpPort, udpPort }) => {
    process.stdout.write(`ONEWIFI UDP verifier listening (HTTP ${httpPort}, UDP ${udpPort})\\n`);
  }).catch(error => {
    process.stderr.write(`ONEWIFI UDP verifier failed: ${error.message}\\n`);
    process.exitCode = 1;
  });
}

import { createHash, createPublicKey, verify } from 'node:crypto';

export const sha256Hex = value =>
  createHash('sha256').update(value, 'utf8').digest('hex');

export function decodeBase64Url(value, minBytes, maxBytes) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const decoded = Buffer.from(value, 'base64url');
    if (decoded.length < minBytes || decoded.length > maxBytes ||
        decoded.toString('base64url') !== value) return null;
    return decoded;
  } catch {
    return null;
  }
}

export function parseInstallationPublicKey(encoded) {
  const der = decodeBase64Url(encoded, 80, 256);
  if (!der) return null;
  try {
    const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ec' ||
        key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return null;
    return key;
  } catch {
    return null;
  }
}

export function installationReceiptPayload({
  challengeId, nonce, assignmentId, gatewayDeviceId,
  remoteDeviceId, peerPublicKey, assignedAddress
}) {
  const values = [
    challengeId, nonce, assignmentId, gatewayDeviceId,
    remoteDeviceId, peerPublicKey, assignedAddress
  ];
  if (values.some(value => typeof value !== 'string' || !value || /[\r\n]/.test(value))) {
    throw new TypeError('Receipt fields must be non-empty single-line strings.');
  }
  return [
    'ONEWIFI_PEER_INSTALL_RECEIPT_V1',
    challengeId,
    nonce,
    assignmentId,
    gatewayDeviceId,
    remoteDeviceId,
    peerPublicKey,
    assignedAddress,
    'installed'
  ].join('\n');
}

export function verifyInstallationReceipt(publicKeyText, payload, signatureText) {
  const key = parseInstallationPublicKey(publicKeyText);
  const signature = decodeBase64Url(signatureText, 8, 80);
  if (!key || !signature) return false;
  try {
    return verify('sha256', Buffer.from(payload, 'utf8'), key, signature);
  } catch {
    return false;
  }
}

export function isWireGuardPublicKey(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) return false;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length === 32 &&
    decoded.toString('base64') === value &&
    decoded.some(byte => byte !== 0);
}

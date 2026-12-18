export function selectGatewayPeerHandler(method, operation, handlers) {
  if (method === 'GET') return handlers.queue;
  if (method !== 'POST') return null;
  switch (operation) {
    case 'register_installation_key': return handlers.signingKey;
    case 'issue_installation_challenge': return handlers.challenge;
    case 'submit_installation_receipt': return handlers.receipt;
    default: return handlers.queue;
  }
}

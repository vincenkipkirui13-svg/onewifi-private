 # Bounded Android egress-flow ownership

This module is a lifecycle and resource-ownership boundary for the future native-to-Android egress broker. It does not yet connect the packet stack to the socket factory and does not forward user traffic.

## Invariants

- Every socket resource is owned by exactly one authenticated peer ID and flow ID pair.
- Default capacity is 16 total sockets and 4 per peer; constructor limits cannot exceed the hard total cap of 64.
- Duplicate keys, invalid identifiers, stale network generations, and capacity overflow are rejected without replacing or evicting existing resources.
- Revoking a peer closes all and only that peer's resources.
- Changing the selected Wi-Fi network generation closes every old socket before accepting new sockets.
- Network loss and service shutdown must call closeNetwork or close; cleanup continues even if an individual close operation throws.
- The registry owns resources after successful registration. Callers may borrow a reference but must not close it independently.

## Integration still required

A native flow broker must allocate a unique flow ID after authenticated packet validation, request a socket bound to the current home-Wi-Fi generation, register it under the authenticated peer, relay bounded data, reinject validated replies, and remove it on FIN/RST, idle timeout, peer revocation, Wi-Fi change, lease loss, or service shutdown. DNS and endpoint reachability remain separate milestones.

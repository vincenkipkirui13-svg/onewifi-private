//! Fixed-capacity TCP socket admission prototype for ONEWIFI's isolated netstack spike.
//! This module is not wired into the Android gateway and forwards no user traffic.

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp;

/// Hard prototype limits. These are intentionally small until a measured memory
/// budget and Android-device stress test justify changing them.
pub const MAX_TCP_SOCKETS_GLOBAL: usize = 4;
pub const MAX_TCP_SOCKETS_PER_PEER: usize = 2;
pub const TCP_RX_BUFFER_BYTES: usize = 1024;
pub const TCP_TX_BUFFER_BYTES: usize = 1024;
pub const MAX_TCP_BUFFER_BYTES: usize =
    MAX_TCP_SOCKETS_GLOBAL * (TCP_RX_BUFFER_BYTES + TCP_TX_BUFFER_BYTES);
pub const MAX_PEER_ID_BYTES: usize = 128;

pub type SocketOwners = Vec<(SocketHandle, String)>;

/// Admit a TCP socket only after checking peer, global, owner-map and memory
/// limits. The caller must provide a SocketSet backed by fixed SocketStorage.
pub fn try_add_socket<'a>(
    sockets: &mut SocketSet<'a>,
    owners: &mut SocketOwners,
    peer_id: &str,
) -> Option<SocketHandle> {
    if peer_id.is_empty()
        || peer_id.len() > MAX_PEER_ID_BYTES
        || owners.len() >= MAX_TCP_SOCKETS_GLOBAL
        || sockets.iter().count() >= MAX_TCP_SOCKETS_GLOBAL
    {
        return None;
    }

    let peer_count = owners.iter().filter(|(_, owner)| owner == peer_id).count();
    if peer_count >= MAX_TCP_SOCKETS_PER_PEER {
        return None;
    }

    let rx = tcp::SocketBuffer::new(vec![0; TCP_RX_BUFFER_BYTES]);
    let tx = tcp::SocketBuffer::new(vec![0; TCP_TX_BUFFER_BYTES]);
    let handle = sockets.add(tcp::Socket::new(rx, tx));
    owners.push((handle, peer_id.to_owned()));
    Some(handle)
}

/// Remove one socket and its ownership record. Safe to call after a socket
/// has already been removed; stale ownership entries are still cleaned.
pub fn remove_socket<'a>(
    sockets: &mut SocketSet<'a>,
    owners: &mut SocketOwners,
    handle: SocketHandle,
) {
    if owners.iter().any(|(owned, _)| *owned == handle) {
        let _ = sockets.remove(handle);
    }
    owners.retain(|(owned, _)| *owned != handle);
}

/// Revoke every TCP socket owned by a disconnected/revoked peer.
pub fn revoke_peer<'a>(
    sockets: &mut SocketSet<'a>,
    owners: &mut SocketOwners,
    peer_id: &str,
) -> usize {
    let handles: Vec<SocketHandle> = owners
        .iter()
        .filter_map(|(handle, owner)| (owner == peer_id).then_some(*handle))
        .collect();
    for handle in &handles {
        let _ = sockets.remove(*handle);
    }
    owners.retain(|(_, owner)| owner != peer_id);
    handles.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::iface::SocketStorage;

    fn fixed_set() -> (Vec<SocketStorage<'static>>, SocketOwners) {
        // The storage is borrowed by SocketSet in each test, so callers create
        // it locally rather than using this helper. This function documents the
        // exact fixed-size backing allocation used by the prototype.
        (Vec::with_capacity(MAX_TCP_SOCKETS_GLOBAL), Vec::new())
    }

    #[test]
    fn rejects_invalid_peer_ids_without_allocating_sockets() {
        let mut storage: [SocketStorage<'_>; MAX_TCP_SOCKETS_GLOBAL] =
            std::array::from_fn(|_| SocketStorage::EMPTY);
        let mut sockets = SocketSet::new(&mut storage[..]);
        let mut owners = Vec::with_capacity(MAX_TCP_SOCKETS_GLOBAL);

        assert!(try_add_socket(&mut sockets, &mut owners, "").is_none());
        assert!(try_add_socket(&mut sockets, &mut owners, &"x".repeat(MAX_PEER_ID_BYTES + 1)).is_none());
        assert_eq!(sockets.iter().count(), 0);
        assert!(owners.is_empty());
    }

    #[test]
    fn flood_and_repeated_peer_churn_stay_within_global_and_peer_limits() {
        let mut storage: [SocketStorage<'_>; MAX_TCP_SOCKETS_GLOBAL] =
            std::array::from_fn(|_| SocketStorage::EMPTY);
        let mut sockets = SocketSet::new(&mut storage[..]);
        let mut owners = Vec::with_capacity(MAX_TCP_SOCKETS_GLOBAL);

        // A noisy peer cannot exceed its per-peer quota, even under repeated attempts.
        for _ in 0..10_000 {
            let _ = try_add_socket(&mut sockets, &mut owners, "peer-a");
            assert!(owners.len() <= MAX_TCP_SOCKETS_GLOBAL);
            assert!(sockets.iter().count() <= MAX_TCP_SOCKETS_GLOBAL);
            assert!(owners.iter().filter(|(_, id)| id == "peer-a").count()
                <= MAX_TCP_SOCKETS_PER_PEER);
        }

        // Fill remaining capacity with other peers; global capacity remains hard.
        for n in 0..100 {
            let peer = format!("peer-{n}");
            let _ = try_add_socket(&mut sockets, &mut owners, &peer);
            assert!(owners.len() <= MAX_TCP_SOCKETS_GLOBAL);
            assert!(sockets.iter().count() <= MAX_TCP_SOCKETS_GLOBAL);
        }
        assert_eq!(owners.len(), MAX_TCP_SOCKETS_GLOBAL);
        assert_eq!(sockets.iter().count(), MAX_TCP_SOCKETS_GLOBAL);
        assert_eq!(MAX_TCP_BUFFER_BYTES, 8192);

        // Revoke peer A: all of its sockets and ownership entries must disappear.
        let removed = revoke_peer(&mut sockets, &mut owners, "peer-a");
        assert!(removed <= MAX_TCP_SOCKETS_PER_PEER);
        assert!(owners.iter().all(|(_, id)| id != "peer-a"));
        assert_eq!(sockets.iter().count(), owners.len());

        // Repeated disconnect/reconnect cycles must reuse fixed slots, not grow them.
        for n in 0..500 {
            let peer = format!("churn-{n}");
            let first = try_add_socket(&mut sockets, &mut owners, &peer);
            if let Some(handle) = first {
                assert_eq!(revoke_peer(&mut sockets, &mut owners, &peer), 1);
                assert!(!owners.iter().any(|(_, id)| id == &peer));
                assert_eq!(sockets.iter().count(), owners.len());
                remove_socket(&mut sockets, &mut owners, handle);
                assert_eq!(sockets.iter().count(), owners.len());
            }
            assert!(owners.len() <= MAX_TCP_SOCKETS_GLOBAL);
            assert!(sockets.iter().count() <= MAX_TCP_SOCKETS_GLOBAL);
        }
    }

    #[test]
    fn revoking_one_peer_does_not_remove_another_peers_sockets() {
        let mut storage: [SocketStorage<'_>; MAX_TCP_SOCKETS_GLOBAL] =
            std::array::from_fn(|_| SocketStorage::EMPTY);
        let mut sockets = SocketSet::new(&mut storage[..]);
        let mut owners = Vec::with_capacity(MAX_TCP_SOCKETS_GLOBAL);

        try_add_socket(&mut sockets, &mut owners, "peer-a").unwrap();
        try_add_socket(&mut sockets, &mut owners, "peer-a").unwrap();
        try_add_socket(&mut sockets, &mut owners, "peer-b").unwrap();

        assert_eq!(revoke_peer(&mut sockets, &mut owners, "peer-a"), 2);
        assert_eq!(sockets.iter().count(), 1);
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0].1, "peer-b");
        assert!(try_add_socket(&mut sockets, &mut owners, "peer-b").is_some());
        assert_eq!(owners.iter().filter(|(_, id)| id == "peer-b").count(), 2);
    }
}

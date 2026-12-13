//! Per-peer task cancellation registry used by the gateway listener.
use std::collections::HashMap;
use tokio::task::AbortHandle;

#[derive(Default)]
pub struct PeerTaskHandles {
    tasks: HashMap<String, Vec<AbortHandle>>,
}

impl PeerTaskHandles {
    pub fn track(&mut self, peer: String, handle: AbortHandle) {
        self.tasks.entry(peer).or_default().push(handle);
    }

    /// Abort every active task owned by this peer without affecting other peers.
    pub fn revoke(&mut self, peer: &str) {
        if let Some(tasks) = self.tasks.remove(peer) {
            for task in tasks { task.abort(); }
        }
    }

    /// Remove completed handles; return true when this peer has no tracked tasks.
    pub fn prune_finished(&mut self, peer: &str) -> bool {
        let Some(tasks) = self.tasks.get_mut(peer) else { return false; };
        tasks.retain(|task| !task.is_finished());
        if tasks.is_empty() {
            self.tasks.remove(peer);
            true
        } else {
            false
        }
    }

    /// Prune every peer after JoinSet reports completion without a task result.
    /// JoinError (including panic/cancellation) does not carry the peer key, so
    /// cleanup must not depend on receiving the task's normal return value.
    pub fn prune_all_finished(&mut self) {
        self.tasks.retain(|_, tasks| {
            tasks.retain(|task| !task.is_finished());
            !tasks.is_empty()
        });
    }

    /// Snapshot the live task counts after pruning completed handles.
    pub fn active_counts(&self) -> HashMap<String, usize> {
        self.tasks.iter()
            .map(|(peer, tasks)| (peer.clone(), tasks.iter().filter(|task| !task.is_finished()).count()))
            .filter(|(_, count)| *count > 0)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;
    use tokio::task::JoinSet;
    use std::time::Duration;

    #[tokio::test]
    async fn revoking_peer_aborts_only_its_active_tasks() {
        let mut tasks = PeerTaskHandles::default();
        let mut join_set = JoinSet::new();
        let (revoked_release, revoked_wait) = oneshot::channel::<()>();
        let (other_release, other_wait) = oneshot::channel::<()>();

        let revoked = join_set.spawn(async move { let _ = revoked_wait.await; "revoked" });
        let other = join_set.spawn(async move { let _ = other_wait.await; "other" });
        tasks.track("revoked-peer".into(), revoked);
        tasks.track("other-peer".into(), other);

        tasks.revoke("revoked-peer");
        assert!(!tasks.prune_finished("revoked-peer"));
        assert!(!tasks.prune_finished("other-peer"));
        assert_eq!(join_set.len(), 2);

        other_release.send(()).unwrap();
        let mut saw_other = false;
        let mut saw_revoked_abort = false;
        for _ in 0..2 {
            match join_set.join_next().await.unwrap() {
                Ok(value) => { assert_eq!(value, "other"); saw_other = true; }
                Err(error) if error.is_cancelled() => saw_revoked_abort = true,
                Err(error) => panic!("unexpected task failure: {error}"),
            }
        }
        let _ = revoked_release;
        assert!(saw_other);
        assert!(saw_revoked_abort);
        assert!(tasks.prune_finished("other-peer"));
    }

    #[tokio::test]
    async fn completed_panicked_tasks_are_pruned_without_a_peer_result() {
        let mut tasks = PeerTaskHandles::default();
        let mut join_set = JoinSet::new();
        let handle = join_set.spawn(async move {
            panic!("simulated peer task panic");
            #[allow(unreachable_code)]
            "unreachable"
        });
        tasks.track("panicked-peer".into(), handle);
        assert_eq!(tasks.active_counts().get("panicked-peer"), Some(&1));

        let result = join_set.join_next().await.expect("panic completion");
        assert!(result.unwrap_err().is_panic());
        tasks.prune_all_finished();

        assert!(!tasks.active_counts().contains_key("panicked-peer"));
        assert!(!tasks.prune_finished("panicked-peer"), "the panicked peer entry was already removed");
    }

    #[tokio::test]
    async fn revoking_peer_closes_its_established_udp_socket() {
        use tokio::net::UdpSocket;

        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.connect(receiver.local_addr().unwrap()).await.unwrap();
        let released_address = sender.local_addr().unwrap();

        let task_socket = sender;
        let task = tokio::spawn(async move {
            // The egress task owns the connected UDP socket for the lifetime
            // of the flow. Revocation must drop it, not merely stop new work.
            let _socket = task_socket;
            std::future::pending::<()>().await;
        });
        let mut tasks = PeerTaskHandles::default();
        tasks.track("revoked-udp-peer".into(), task.abort_handle());

        tasks.revoke("revoked-udp-peer");
        assert!(task.await.unwrap_err().is_cancelled());

        // The peer's exact local UDP port is released when its egress task is aborted.
        let replacement = UdpSocket::bind(released_address).await
            .expect("revocation must release the established UDP socket");
        assert_eq!(replacement.local_addr().unwrap(), released_address);
    }

    #[tokio::test]
    async fn revoking_peer_closes_its_established_tcp_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();

        let task = tokio::spawn(async move {
            // The egress task owns the established upstream socket for the
            // lifetime of the bridged flow. Aborting it must drop this socket.
            let _upstream = server;
            std::future::pending::<()>().await;
        });
        let mut tasks = PeerTaskHandles::default();
        tasks.track("revoked-family-peer".into(), task.abort_handle());

        tasks.revoke("revoked-family-peer");
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), async {
            let mut client = client;
            client.read(&mut byte).await
        }).await.expect("revocation should close the upstream TCP socket");
        assert_eq!(read.unwrap(), 0, "revoked peer's established TCP connection must reach EOF");
    }


    #[tokio::test]
    async fn home_network_generation_change_aborts_all_established_egress_tasks() {
        use tokio::net::UdpSocket;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (tcp_upstream, _) = listener.accept().await.unwrap();

        let udp_receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_upstream.connect(udp_receiver.local_addr().unwrap()).await.unwrap();
        let released_udp_address = udp_upstream.local_addr().unwrap();

        let mut egress_tasks = JoinSet::new();
        egress_tasks.spawn(async move {
            let _socket = tcp_upstream;
            std::future::pending::<()>().await;
        });
        egress_tasks.spawn(async move {
            let _socket = udp_upstream;
            std::future::pending::<()>().await;
        });

        // This mirrors the listener's fail-closed network-generation branch:
        // all established egress tasks are aborted, regardless of peer.
        egress_tasks.abort_all();
        while let Some(result) = egress_tasks.join_next().await {
            assert!(result.unwrap_err().is_cancelled());
        }

        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), async {
            let mut client = tcp_client;
            client.read(&mut byte).await
        }).await.expect("network change must close established TCP egress");
        assert_eq!(read.unwrap(), 0);

        let replacement = UdpSocket::bind(released_udp_address).await
            .expect("network change must release established UDP egress socket");
        assert_eq!(replacement.local_addr().unwrap(), released_udp_address);
    }
}

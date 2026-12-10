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
}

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
    use tokio::sync::oneshot;
    use tokio::task::JoinSet;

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
        // Revocation removes the peer entry immediately; the JoinSet observes
        // the aborted task asynchronously below.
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
}

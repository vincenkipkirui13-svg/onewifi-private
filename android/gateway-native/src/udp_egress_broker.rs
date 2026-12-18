//! Bounded JNI hand-off for Wi-Fi-bound TCP/UDP egress sockets.
//!
//! The native packet loop requests a connected TCP or UDP socket from Android.
//! Kotlin polls requests, creates the socket on the selected physical Wi-Fi,
//! and submits its duplicated descriptor. This module owns every accepted FD
//! and rejects stale generations, duplicate completions, and unbounded work.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

pub const MAX_PENDING_UDP_EGRESS: usize = 16;
pub const MAX_PENDING_PER_PEER: usize = 4;
pub const UDP_EGRESS_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressProtocol { Udp, Tcp }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpEgressRequest {
    pub protocol: EgressProtocol,
    pub request_id: u64,
    pub peer_public_key: String,
    pub flow_id: u64,
    pub destination: SocketAddr,
    pub network_generation: u64,
    pub deadline_unix_ms: u64,
}

struct Pending {
    peer_public_key: String,
    network_generation: u64,
    deadline: Instant,
    completion: oneshot::Sender<OwnedFd>,
}

/// A small, bounded broker shared by the native packet loop and JNI callers.
pub struct UdpEgressBroker {
    request_tx: mpsc::SyncSender<UdpEgressRequest>,
    request_rx: Mutex<mpsc::Receiver<UdpEgressRequest>>,
    pending: Mutex<HashMap<u64, Pending>>,
    next_id: AtomicU64,
    network_generation: AtomicU64,
}

impl UdpEgressBroker {
    pub fn new(network_generation: u64) -> Self {
        let (request_tx, request_rx) = mpsc::sync_channel(MAX_PENDING_UDP_EGRESS);
        Self {
            request_tx,
            request_rx: Mutex::new(request_rx),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            network_generation: AtomicU64::new(network_generation),
        }
    }

    fn next_request_id(&self) -> io::Result<u64> {
        // Never wrap the request counter: reusing an earlier identifier could
        // let a delayed JNI completion target an unrelated future request.
        self.next_id.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |current| current.checked_add(1).filter(|next| *next != 0),
        ).map_err(|_| io::Error::new(
            io::ErrorKind::Other,
            "UDP request identifier exhausted.",
        ))
    }

    pub fn current_network_generation(&self) -> u64 {
        self.network_generation.load(Ordering::Acquire)
    }

    pub fn set_network_generation(&self, generation: u64) {
        // Serialize the generation transition with socket acceptance. If the
        // atomic were updated before taking this lock, submit_socket_fd could
        // pass its final check just before the transition and still adopt an
        // FD from the network that is being retired.
        if let Ok(mut pending) = self.pending.lock() {
            self.network_generation.store(generation, Ordering::Release);
            pending.retain(|_, entry| entry.network_generation == generation);
        } else {
            // A poisoned pending map must never leave the old network marked current.
            self.network_generation.store(generation, Ordering::Release);
        }
    }

    pub async fn request_socket(
        &self, peer_public_key: String, flow_id: u64, destination: SocketAddr,
        network_generation: u64,
    ) -> io::Result<OwnedFd> {
        self.request_socket_for(EgressProtocol::Udp, peer_public_key, flow_id, destination, network_generation).await
    }

    pub async fn request_tcp_socket(
        &self, peer_public_key: String, flow_id: u64, destination: SocketAddr,
        network_generation: u64,
    ) -> io::Result<OwnedFd> {
        self.request_socket_for(EgressProtocol::Tcp, peer_public_key, flow_id, destination, network_generation).await
    }

    async fn request_socket_for(
        &self, protocol: EgressProtocol, peer_public_key: String, flow_id: u64,
        destination: SocketAddr, network_generation: u64,
    ) -> io::Result<OwnedFd> {
        if peer_public_key.is_empty() || peer_public_key.len() > 128 || flow_id == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid egress flow owner."));
        }
        if network_generation != self.network_generation.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::NetworkDown, "Home Wi-Fi generation changed."));
        }

        let request_id = self.next_request_id()?;
        let (completion, receiver) = oneshot::channel();
        let deadline = Instant::now() + UDP_EGRESS_DEADLINE;
        {
            let mut pending = self.pending.lock()
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "UDP broker unavailable."))?;
            // Re-check while holding the pending lock so a concurrent network
            // switch cannot insert an already-stale request after invalidation.
            if network_generation != self.network_generation.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::NetworkDown, "Home Wi-Fi generation changed."));
            }
            pending.retain(|_, entry| entry.deadline > Instant::now());
            let peer_count = pending.values()
                .filter(|entry| entry.peer_public_key == peer_public_key).count();
            if pending.len() >= MAX_PENDING_UDP_EGRESS || peer_count >= MAX_PENDING_PER_PEER {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "Egress capacity reached."));
            }
            pending.insert(request_id, Pending {
                peer_public_key: peer_public_key.clone(),
                network_generation,
                deadline,
                completion,
            });
        }

        let deadline_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default().as_millis().saturating_add(UDP_EGRESS_DEADLINE.as_millis()) as u64;
        let request = UdpEgressRequest {
            protocol,
            request_id,
            peer_public_key,
            flow_id,
            destination,
            network_generation,
            deadline_unix_ms,
        };
        if self.request_tx.try_send(request).is_err() {
            if let Ok(mut pending) = self.pending.lock() { pending.remove(&request_id); }
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "Android egress worker is unavailable."));
        }

        match tokio::time::timeout(UDP_EGRESS_DEADLINE, receiver).await {
            Ok(Ok(fd)) => Ok(fd),
            Ok(Err(_)) => Err(io::Error::new(io::ErrorKind::Interrupted, "UDP socket request was cancelled.")),
            Err(_) => {
                if let Ok(mut pending) = self.pending.lock() { pending.remove(&request_id); }
                Err(io::Error::new(io::ErrorKind::TimedOut, "Android egress socket request timed out."))
            }
        }
    }

    /// Non-blocking JNI poll. Returns None when there is no pending request.
    pub fn poll_request(&self) -> Option<UdpEgressRequest> {
        let receiver = self.request_rx.lock().ok()?;
        loop {
            let request = receiver.try_recv().ok()?;
            let pending = self.pending.lock().ok()?;
            let is_current = pending.get(&request.request_id).is_some_and(|entry| {
                entry.network_generation == self.network_generation.load(Ordering::Acquire)
                    && entry.deadline > Instant::now()
            });
            drop(pending);
            if is_current { return Some(request); }
        }
    }

    /// Adopt a Kotlin-created descriptor only when its request and generation
    /// are still pending. On success ownership transfers to the waiting future.
    pub fn submit_socket_fd(
        &self,
        request_id: u64,
        network_generation: u64,
        fd: RawFd,
    ) -> io::Result<()> {
        if fd < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid UDP socket descriptor."));
        }
        let current = self.network_generation.load(Ordering::Acquire);
        if current != network_generation {
            return Err(io::Error::new(io::ErrorKind::NetworkDown, "Stale home Wi-Fi generation."));
        }
        let mut pending = self.pending.lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "UDP broker unavailable."))?;
        let entry = pending.get(&request_id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "UDP request is no longer pending."))?;
        // Re-check the generation while holding the same lock used by
        // set_network_generation. The earlier atomic check alone leaves a
        // race where a network switch can occur before this pending lookup.
        if self.network_generation.load(Ordering::Acquire) != network_generation
            || entry.network_generation != network_generation
            || entry.deadline <= Instant::now() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "UDP request expired or belongs to an old network."));
        }
        // From this point, even a failed oneshot send drops and closes the FD.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let entry = pending.remove(&request_id).expect("entry was checked while locked");
        // The descriptor is consumed once the request is accepted, even if
        // the async waiter was cancelled between validation and delivery.
        // Report ownership transfer to JNI so Kotlin never closes it twice.
        let _ = entry.completion.send(owned);
        Ok(())
    }

    pub fn revoke_peer(&self, peer_public_key: &str) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.retain(|_, entry| entry.peer_public_key != peer_public_key);
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().map(|pending| pending.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{FromRawFd, IntoRawFd};

    #[test]
    fn request_identifier_exhaustion_never_wraps_or_reuses_an_id() {
        let broker = UdpEgressBroker::new(1);
        broker.next_id.store(u64::MAX, Ordering::Relaxed);
        let result = broker.next_request_id();
        assert!(result.is_err(), "exhausted request IDs must fail rather than wrap");
        assert_eq!(broker.next_id.load(Ordering::Relaxed), u64::MAX);
    }

    #[tokio::test]
    async fn accepts_one_socket_for_the_matching_request_and_generation() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(7));
        let waiting = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket("peer-A".into(), 12, "1.1.1.1:53".parse().unwrap(), 7).await
            })
        };
        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("request should be available");
        assert_eq!(request.peer_public_key, "peer-A");
        assert_eq!(request.destination, "1.1.1.1:53".parse::<SocketAddr>().unwrap());

        let (reader, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let duplicate = reader.try_clone().unwrap();
        broker.submit_socket_fd(request.request_id, 7, duplicate.into_raw_fd()).unwrap();
        // The accepted OwnedFd is dropped with the task result below.
        let result = waiting.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn duplicate_socket_submission_is_rejected_without_taking_the_second_fd() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(21));
        let waiting = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket(
                    "peer-duplicate".into(),
                    211,
                    "1.1.1.1:443".parse().unwrap(),
                    21,
                ).await
            })
        };
        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("request should be queued");

        let (first, _first_writer) = std::os::unix::net::UnixStream::pair().unwrap();
        broker.submit_socket_fd(
            request.request_id,
            21,
            first.into_raw_fd(),
        ).expect("first submission should transfer ownership");

        let (second, _second_writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let second_fd = second.into_raw_fd();
        let duplicate = broker.submit_socket_fd(request.request_id, 21, second_fd);
        assert_eq!(duplicate.unwrap_err().kind(), io::ErrorKind::NotFound);
        // A rejected duplicate remains caller-owned and must be closed by caller.
        drop(unsafe { OwnedFd::from_raw_fd(second_fd) });

        assert!(waiting.await.unwrap().is_ok());
        assert_eq!(broker.pending_count(), 0);
    }

    #[tokio::test]
    async fn expired_request_rejects_late_socket_submission() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(22));
        let waiting = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket(
                    "peer-expired".into(),
                    221,
                    "9.9.9.9:53".parse().unwrap(),
                    22,
                ).await
            })
        };
        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("request should be queued");
        {
            let mut pending = broker.pending.lock().unwrap();
            pending.get_mut(&request.request_id).unwrap().deadline =
                Instant::now() - Duration::from_millis(1);
        }

        let (late, _late_writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let late_fd = late.into_raw_fd();
        let result = broker.submit_socket_fd(request.request_id, 22, late_fd);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        // Expired submissions do not transfer ownership to the native broker.
        drop(unsafe { OwnedFd::from_raw_fd(late_fd) });

        broker.set_network_generation(23);
        assert!(waiting.await.unwrap().is_err());
        assert_eq!(broker.pending_count(), 0);
    }

    #[tokio::test]
    async fn stale_generation_and_revoked_peer_cannot_receive_a_socket() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(2));
        let waiting = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket("peer-B".into(), 13, "8.8.8.8:53".parse().unwrap(), 2).await
            })
        };
        tokio::task::yield_now().await;
        let request = broker.poll_request().unwrap();
        broker.set_network_generation(3);
        let (reader, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let duplicate = reader.try_clone().unwrap();
        let raw = duplicate.into_raw_fd();
        assert!(broker.submit_socket_fd(request.request_id, 2, raw).is_err());
        // Rejected submission leaves descriptor ownership with the caller.
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
        broker.revoke_peer("peer-B");
        assert!(waiting.await.unwrap().is_err());
        assert_eq!(broker.pending_count(), 0);
    }

    #[tokio::test]
    async fn enforces_global_and_per_peer_limits_without_evicting_existing_requests() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(1));
        let mut tasks = Vec::new();
        for flow in 1..=MAX_PENDING_PER_PEER {
            let broker = broker.clone();
            tasks.push(tokio::spawn(async move {
                broker.request_socket("peer-C".into(), flow as u64, "9.9.9.9:53".parse().unwrap(), 1).await
            }));
        }
        tokio::task::yield_now().await;
        assert_eq!(broker.pending_count(), MAX_PENDING_PER_PEER);
        assert!(broker.request_socket("peer-C".into(), 99, "9.9.9.9:53".parse().unwrap(), 1).await.is_err());
        broker.revoke_peer("peer-C");
        for task in tasks { assert!(task.await.unwrap().is_err()); }
        assert_eq!(broker.pending_count(), 0);
    }
    #[tokio::test]
    async fn network_generation_change_cancels_pending_tcp_handoffs() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(4));
        let waiting = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_tcp_socket(
                    "peer-generation".into(),
                    44,
                    "203.0.113.20:443".parse().unwrap(),
                    4,
                ).await
            })
        };
        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("TCP request should be queued");
        assert_eq!(request.network_generation, 4);
        broker.set_network_generation(5);
        assert_eq!(broker.current_network_generation(), 5);
        assert!(waiting.await.unwrap().is_err());
        assert_eq!(broker.pending_count(), 0);
    }

    #[tokio::test]
    async fn tcp_requests_are_tagged_and_use_the_same_bounded_handoff() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(11));
        let waiting = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_tcp_socket(
                    "peer-T".into(), 91, "203.0.113.10:443".parse().unwrap(), 11
                ).await
            })
        };
        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("TCP request should be available");
        assert_eq!(request.protocol, EgressProtocol::Tcp);
        assert_eq!(request.peer_public_key, "peer-T");
        assert_eq!(request.destination, "203.0.113.10:443".parse::<SocketAddr>().unwrap());

        let (reader, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let duplicate = reader.try_clone().unwrap();
        broker.submit_socket_fd(request.request_id, 11, duplicate.into_raw_fd()).unwrap();
        assert!(waiting.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn revoking_one_peer_cancels_pending_tcp_but_preserves_other_peer() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(9));

        let revoked_waiter = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_tcp_socket(
                    "revoked-peer".into(),
                    101,
                    "203.0.113.31:443".parse().unwrap(),
                    9,
                ).await
            })
        };
        let unaffected_waiter = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_tcp_socket(
                    "unaffected-peer".into(),
                    202,
                    "203.0.113.32:443".parse().unwrap(),
                    9,
                ).await
            })
        };

        tokio::task::yield_now().await;
        let mut seen_revoked = false;
        let mut unaffected_request = None;
        for _ in 0..2 {
            let request = broker.poll_request().expect("both TCP requests should be queued");
            match request.peer_public_key.as_str() {
                "revoked-peer" => {
                    assert_eq!(request.protocol, EgressProtocol::Tcp);
                    seen_revoked = true;
                }
                "unaffected-peer" => {
                    assert_eq!(request.protocol, EgressProtocol::Tcp);
                    unaffected_request = Some(request);
                }
                other => panic!("unexpected peer request: {other}"),
            }
        }
        assert!(seen_revoked);
        let unaffected_request = unaffected_request.expect("unaffected peer request should exist");

        broker.revoke_peer("revoked-peer");

        assert!(revoked_waiter.await.unwrap().is_err());
        assert_eq!(broker.pending_count(), 1);

        let (reader, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let duplicate = reader.try_clone().unwrap();
        broker.submit_socket_fd(
            unaffected_request.request_id,
            9,
            duplicate.into_raw_fd(),
        ).expect("revoking another peer must not cancel this request");

        assert!(unaffected_waiter.await.unwrap().is_ok());
        assert_eq!(broker.pending_count(), 0);
    }

    #[tokio::test]
    async fn revoking_peer_rejects_late_tcp_socket_submission() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(12));
        let waiting = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_tcp_socket(
                    "revoked-tcp-peer".into(),
                    303,
                    "203.0.113.33:443".parse().unwrap(),
                    12,
                ).await
            })
        };

        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("TCP request should be available");
        broker.revoke_peer("revoked-tcp-peer");
        assert!(waiting.await.unwrap().is_err());

        let (reader, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let duplicate = reader.try_clone().unwrap();
        let raw = duplicate.into_raw_fd();
        assert!(broker.submit_socket_fd(request.request_id, 12, raw).is_err());
        // A rejected descriptor remains owned by the JNI caller.
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
        assert_eq!(broker.pending_count(), 0);
    }

    #[tokio::test]
    async fn poll_discards_queued_requests_invalidated_by_network_switch() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(31));
        let stale_waiter = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket(
                    "peer-stale".into(),
                    310,
                    "1.1.1.1:53".parse().unwrap(),
                    31,
                ).await
            })
        };
        tokio::task::yield_now().await;

        // The request is already in the JNI queue, but its generation is
        // retired before Android polls it. It must never be handed out.
        broker.set_network_generation(32);
        assert!(broker.poll_request().is_none());
        assert!(stale_waiter.await.unwrap().is_err());

        let current_waiter = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket(
                    "peer-current".into(),
                    320,
                    "8.8.8.8:53".parse().unwrap(),
                    32,
                ).await
            })
        };
        tokio::task::yield_now().await;
        let current = broker.poll_request().expect("current generation request should remain available");
        assert_eq!(current.network_generation, 32);
        assert_eq!(current.peer_public_key, "peer-current");
        broker.revoke_peer("peer-current");
        assert!(current_waiter.await.unwrap().is_err());
        assert_eq!(broker.pending_count(), 0);
    }

    #[tokio::test]
    async fn poll_never_delivers_expired_or_revoked_queued_requests() {
        let broker = std::sync::Arc::new(UdpEgressBroker::new(41));
        let expired_waiter = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket(
                    "peer-expired-queued".into(),
                    411,
                    "1.1.1.1:53".parse().unwrap(),
                    41,
                ).await
            })
        };
        let revoked_waiter = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket(
                    "peer-revoked-queued".into(),
                    412,
                    "8.8.8.8:53".parse().unwrap(),
                    41,
                ).await
            })
        };
        tokio::task::yield_now().await;

        let expired_id = broker.pending.lock().unwrap().iter()
            .find(|(_, entry)| entry.peer_public_key == "peer-expired-queued")
            .map(|(id, _)| *id).expect("expired request should be pending");
        broker.pending.lock().unwrap().get_mut(&expired_id).unwrap().deadline =
            Instant::now() - Duration::from_millis(1);
        broker.revoke_peer("peer-revoked-queued");

        // Both requests remain in the bounded channel but are no longer valid.
        assert!(broker.poll_request().is_none());
        assert!(expired_waiter.await.unwrap().is_err());
        assert!(revoked_waiter.await.unwrap().is_err());
        assert_eq!(broker.pending_count(), 0);

        let valid_waiter = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_socket(
                    "peer-valid-queued".into(),
                    413,
                    "9.9.9.9:53".parse().unwrap(),
                    41,
                ).await
            })
        };
        tokio::task::yield_now().await;
        let valid = broker.poll_request().expect("valid request must survive stale queue entries");
        assert_eq!(valid.peer_public_key, "peer-valid-queued");
        broker.revoke_peer("peer-valid-queued");
        assert!(valid_waiter.await.unwrap().is_err());
    }


    #[tokio::test]
    async fn tcp_broker_handoff_carries_a_real_bidirectional_tcp_exchange() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_address = server.local_addr().unwrap();
        let server_task = std::thread::spawn(move || {
            let (mut connection, _) = server.accept().unwrap();
            let mut request = [0u8; 18];
            connection.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"onewifi-tcp-request");
            connection.write_all(b"onewifi-tcp-response").unwrap();
        });

        let broker = std::sync::Arc::new(UdpEgressBroker::new(51));
        let waiting = {
            let broker = broker.clone();
            tokio::spawn(async move {
                broker.request_tcp_socket(
                    "authenticated-tcp-peer".into(),
                    5101,
                    server_address,
                    51,
                ).await
            })
        };

        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("native TCP flow should request a socket");
        assert_eq!(request.protocol, EgressProtocol::Tcp);
        assert_eq!(request.peer_public_key, "authenticated-tcp-peer");
        assert_eq!(request.destination, server_address);

        // Simulate Android creating a TCP socket on the selected network and
        // transferring its duplicated descriptor through the JNI broker.
        let android_socket = TcpStream::connect(server_address).unwrap();
        android_socket.set_nonblocking(true).unwrap();
        broker.submit_socket_fd(
            request.request_id,
            51,
            android_socket.into_raw_fd(),
        ).expect("current TCP socket descriptor should transfer to the native waiter");

        let descriptor = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await.expect("native TCP socket request timed out")
            .unwrap().expect("broker should return the accepted descriptor");
        let std_stream = unsafe { TcpStream::from_raw_fd(descriptor.into_raw_fd()) };
        std_stream.set_nonblocking(true).unwrap();
        let mut upstream = tokio::net::TcpStream::from_std(std_stream).unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            upstream.write_all(b"onewifi-tcp-request").await.unwrap();
            let mut response = [0u8; 20];
            upstream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"onewifi-tcp-response");
        }).await.expect("bidirectional TCP exchange should complete");

        server_task.join().unwrap();
        assert_eq!(broker.pending_count(), 0);
    }

}

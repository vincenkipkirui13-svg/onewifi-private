//! Shared UDP socket and bounded userspace packet path for the ONEWIFI home gateway.
//!
//! The listener authenticates WireGuard datagrams, injects validated IPv4
//! packets into the bounded stack, and brokers TCP/UDP egress through Android
//! sockets bound to the selected physical home Wi-Fi. Unsupported IPv6,
//! ICMP, fragmented UDP, and unapproved flows remain fail-closed. End-to-end
//! tunnel and internet forwarding are not yet independently verified.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream as StdTcpStream};
use std::os::fd::{FromRawFd, IntoRawFd};
use std::time::Duration;
use std::sync::{atomic::{AtomicU8, Ordering}, Arc};

use tokio::net::{TcpStream as TokioTcpStream, UdpSocket};
use tokio::time::timeout;
use crate::udp_egress_broker::{UdpEgressBroker, MAX_PENDING_PER_PEER, MAX_PENDING_UDP_EGRESS};
use tokio::sync::oneshot;
use futures::{SinkExt, StreamExt};
use tokio::time::{interval, MissedTickBehavior};
use tokio::task::JoinSet;

use crate::multi_peer::{GatewayPacketResult, MultiPeerSessionRegistry};
use crate::udp_probe::{has_probe_magic, parse_frame, registration_frame, response_frame, ProbeFrame};
use zeroize::Zeroize;

const MAX_DATAGRAM_SIZE: usize = 65_535;

const MAX_UDP_PAYLOAD: usize = 1232;
const MAX_PENDING_TCP_EGRESS: usize = 16;
const MAX_PENDING_UDP_PER_PEER: usize = MAX_PENDING_PER_PEER;

/// Abort a spawned task when its owning listener exits, including error paths.
/// Tokio JoinHandle normally detaches its task when dropped.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Ensure the public listener state never remains Listening after any exit path.
struct ListenerStatusGuard(Arc<AtomicU8>);

impl Drop for ListenerStatusGuard {
    fn drop(&mut self) {
        self.0.store(3, Ordering::Release);
    }
}
static NEXT_TCP_FLOW_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static NEXT_UDP_FLOW_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

/// Allocate a process-unique nonzero flow ID without ever wrapping or reusing
/// an earlier identifier. Exhaustion fails closed for new flows.
fn next_flow_id(counter: &std::sync::atomic::AtomicU64) -> Option<u64> {
    counter.fetch_update(
        Ordering::Relaxed,
        Ordering::Relaxed,
        |current| current.checked_add(1).filter(|next| *next != 0),
    ).ok().filter(|allocated| *allocated != 0)
}

#[cfg(test)]
mod flow_identifier_tests {
    use super::next_flow_id;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn flow_identifiers_are_nonzero_and_never_wrap_or_reuse() {
        let counter = AtomicU64::new(1);
        assert_eq!(next_flow_id(&counter), Some(1));
        assert_eq!(next_flow_id(&counter), Some(2));

        counter.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(next_flow_id(&counter), None);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }
}


pub(crate) async fn perform_udp_egress(
    broker: Arc<UdpEgressBroker>,
    peer_public_key: String,
    flow_id: u64,
    remote: Ipv4Addr,
    remote_port: u16,
    local: Ipv4Addr,
    local_port: u16,
    payload: Vec<u8>,
) -> Option<Vec<u8>> {
    let destination = SocketAddr::V4(SocketAddrV4::new(remote, remote_port));
    let generation = broker.current_network_generation();
    let fd = broker.request_socket(peer_public_key, flow_id, destination, generation).await.ok()?;
    let std_socket = unsafe { std::net::UdpSocket::from_raw_fd(fd.into_raw_fd()) };
    std_socket.set_nonblocking(true).ok()?;
    let egress = UdpSocket::from_std(std_socket).ok()?;
    // Read the complete UDP datagram before enforcing our supported payload
    // limit. A buffer sized only to MAX_UDP_PAYLOAD would silently truncate a
    // larger response and make the truncated bytes look like a valid datagram.
    let mut response_payload = vec![0u8; 65_507];
    let exchange = async {
        egress.send(&payload).await?;
        let length = egress.recv(&mut response_payload).await?;
        Ok::<usize, io::Error>(length)
    };
    let response_len = timeout(Duration::from_secs(5), exchange).await.ok()?.ok()?;
    let bounded_response = bound_udp_response(
        &payload,
        &response_payload[..response_len],
        remote_port,
    )?;
    build_udp_reply(
        remote, local, remote_port, local_port, &bounded_response,
    )
}

/// Keep UDP replies within the supported IPv4 MTU budget. Oversized DNS
/// responses can be safely signalled as truncated so clients retry over TCP;
/// arbitrary UDP protocols are never silently truncated.
/// Parse one DNS name and return (next encoded offset, expanded wire length).
/// Compression pointers must point backward, are recursively validated, and
/// are bounded to prevent loops or names longer than the DNS 255-byte limit.
fn dns_name_end(message: &[u8], start: usize, depth: usize) -> Option<(usize, usize)> {
    if depth > 16 {
        return None;
    }
    let mut offset = start;
    let mut expanded_length = 0usize;
    let mut labels = 0usize;
    loop {
        let length = *message.get(offset)?;
        if length == 0 {
            expanded_length = expanded_length.checked_add(1)?;
            offset = offset.checked_add(1)?;
            break;
        }
        if length & 0xc0 == 0xc0 {
            let pointer_low = *message.get(offset.checked_add(1)?)?;
            let pointer = (usize::from(length & 0x3f) << 8) | usize::from(pointer_low);
            if pointer >= offset || pointer < 12 {
                return None;
            }
            let (_, pointed_length) = dns_name_end(message, pointer, depth + 1)?;
            expanded_length = expanded_length.checked_add(pointed_length)?;
            offset = offset.checked_add(2)?;
            break;
        }
        if length & 0xc0 != 0 || length > 63 {
            return None;
        }
        let label_length = usize::from(length);
        offset = offset.checked_add(1 + label_length)?;
        if offset > message.len() {
            return None;
        }
        expanded_length = expanded_length.checked_add(1 + label_length)?;
        if expanded_length > 255 {
            return None;
        }
        labels += 1;
        if labels > 127 {
            return None;
        }
    }
    if expanded_length > 255 {
        return None;
    }
    Some((offset, expanded_length))
}

/// Return the end of the complete DNS question section, validating every
/// encoded name and its QTYPE/QCLASS. Malformed or incomplete questions are rejected.
fn dns_question_end(message: &[u8]) -> Option<usize> {
    if message.len() < 12 {
        return None;
    }
    let question_count = u16::from_be_bytes([message[4], message[5]]);
    let mut offset = 12usize;
    for _ in 0..question_count {
        let (name_end, _) = dns_name_end(message, offset, 0)?;
        // Each question ends with a two-byte QTYPE and two-byte QCLASS.
        offset = name_end.checked_add(4)?;
        if offset > message.len() {
            return None;
        }
    }
    Some(offset)
}

/// Keep UDP replies within the supported IPv4 MTU budget. Oversized DNS
/// responses are reduced to a valid header and complete question section, so
/// the TC signal never leaves a partial resource record in the datagram.
fn bound_udp_response(request: &[u8], response: &[u8], remote_port: u16) -> Option<Vec<u8>> {
    if response.len() <= MAX_UDP_PAYLOAD {
        return Some(response.to_vec());
    }
    // Only DNS over UDP/53 has a defined truncation signal and TCP fallback.
    if remote_port != 53 || request.len() < 12 || response.len() < 12 {
        return None;
    }
    // Match transaction ID and opcode, require query -> response, and retain
    // only a response to the exact question section sent by this peer.
    if request[..2] != response[..2]
        || request[2] & 0x80 != 0
        || response[2] & 0x80 == 0
        || (request[2] & 0x78) != (response[2] & 0x78)
        || request[4..6] != response[4..6]
    {
        return None;
    }
    let request_question_end = dns_question_end(request)?;
    let response_question_end = dns_question_end(response)?;
    if request[12..request_question_end] != response[12..response_question_end]
        || response_question_end > MAX_UDP_PAYLOAD
    {
        return None;
    }
    let mut truncated = response[..response_question_end].to_vec();
    // DNS flags byte 2, bit 1 is TC (truncated response). Drop all answer,
    // authority and additional records rather than cutting through an RR.
    truncated[2] |= 0x02;
    truncated[6..12].fill(0);
    Some(truncated)
}


pub(crate) async fn perform_tcp_egress(
    broker: Arc<UdpEgressBroker>,
    peer_public_key: String,
    flow_id: u64,
    destination: SocketAddr,
    client: netstack_smoltcp::TcpStream,
) -> io::Result<()> {
    let generation = broker.current_network_generation();
    let fd = broker.request_tcp_socket(peer_public_key, flow_id, destination, generation).await?;
    let upstream = unsafe { StdTcpStream::from_raw_fd(fd.into_raw_fd()) };
    upstream.set_nonblocking(true)?;
    let upstream = TokioTcpStream::from_std(upstream)?;
    crate::tcp_egress::bridge_tcp_streams(
        client,
        upstream,
        crate::tcp_egress::TcpEgressLimits::default(),
    ).await.map(|_| ()).map_err(|_error| {
        io::Error::new(io::ErrorKind::Other, "TCP egress bridge failed.")
    })
}

fn ipv4_header_checksum_valid(header: &[u8]) -> bool {
    if header.len() != 20 { return false; }
    let mut sum = 0u32;
    for word in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn udp_checksum_valid(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> bool {
    if udp.len() < 8 { return false; }
    // IPv4 permits a zero UDP checksum. Any non-zero checksum must validate
    // against the IPv4 pseudo-header and the complete UDP datagram.
    if udp[6] == 0 && udp[7] == 0 { return true; }
    let mut sum = 0u32;
    let mut add_words = |bytes: &[u8]| {
        for word in bytes.chunks(2) {
            let value = if word.len() == 2 {
                u16::from_be_bytes([word[0], word[1]])
            } else {
                u16::from_be_bytes([word[0], 0])
            };
            sum += u32::from(value);
        }
    };
    add_words(&source.octets());
    add_words(&destination.octets());
    add_words(&[0, 17]);
    add_words(&(udp.len() as u16).to_be_bytes());
    add_words(udp);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

fn parse_unfragmented_udp(
    packet: &[u8],
) -> Option<(Ipv4Addr, Ipv4Addr, u16, u16, &[u8])> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    // Only canonical 20-byte IPv4 headers are supported. Options, including
    // source-route options, are not interpreted by this socket egress path.
    if header_len != 20 || header_len + 8 > packet.len() || total_len != packet.len() {
        return None;
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    // Reject the reserved flag, MF, and non-zero fragment offsets; DF is valid.
    if fragment & 0xbfff != 0 || !ipv4_header_checksum_valid(&packet[..header_len]) {
        return None;
    }
    let udp = &packet[header_len..total_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len != udp.len() || udp_len < 8 {
        return None;
    }
    let local = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let remote = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if !udp_checksum_valid(local, remote, udp) {
        return None;
    }
    let local_port = u16::from_be_bytes([udp[0], udp[1]]);
    let remote_port = u16::from_be_bytes([udp[2], udp[3]]);
    if local_port == 0 || remote_port == 0 {
        return None;
    }
    Some((local, remote, local_port, remote_port, &udp[8..]))
}

fn build_udp_reply(
    remote: Ipv4Addr,
    local: Ipv4Addr,
    remote_port: u16,
    local_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return None;
    }
    let builder = etherparse::PacketBuilder::ipv4(
        remote.octets(), local.octets(), 64,
    ).udp(remote_port, local_port);
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, payload).ok()?;
    Some(packet)
}


pub struct PeerAddCommand {
    pub public_key: String,
    pub assigned_address: String,
    pub reply: std::sync::mpsc::Sender<Result<(), String>>,
}

pub struct UdpProbeConfig {
    pub challenge_id: [u8; 16],
    pub secret: [u8; 32],
    pub verifier_endpoint: SocketAddr,
}

impl Drop for UdpProbeConfig {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Bind a socket for host-side tests, then run the shared listener implementation.
pub async fn run_udp_listener(
    bind_address: SocketAddr,
    registry: MultiPeerSessionRegistry,
    shutdown: oneshot::Receiver<()>,
    probe: Option<UdpProbeConfig>,
    status: Arc<AtomicU8>,
) -> io::Result<()> {
    let socket = UdpSocket::bind(bind_address).await?;
    run_udp_listener_on_socket(socket, registry, shutdown, probe, status).await
}

/// Run the shared listener on a socket already bound by the Android network layer.
pub async fn run_udp_listener_on_socket(
    socket: UdpSocket,
    registry: MultiPeerSessionRegistry,
    shutdown: oneshot::Receiver<()>,
    probe: Option<UdpProbeConfig>,
    status: Arc<AtomicU8>,
) -> io::Result<()> {
    let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let (_add_tx, add_rx) = tokio::sync::mpsc::channel(16);
    run_udp_listener_inner(socket, registry, shutdown, probe, status, None, rx, add_rx).await
}

/// Android-only physical-Wi-Fi egress path. The broker is shared with JNI.
pub async fn run_udp_listener_on_socket_with_egress(
    socket: UdpSocket,
    registry: MultiPeerSessionRegistry,
    shutdown: oneshot::Receiver<()>,
    probe: Option<UdpProbeConfig>,
    status: Arc<AtomicU8>,
    broker: Arc<UdpEgressBroker>,
    peer_revocations: tokio::sync::mpsc::UnboundedReceiver<String>,
    peer_additions: tokio::sync::mpsc::Receiver<PeerAddCommand>,
) -> io::Result<()> {
    run_udp_listener_inner(socket, registry, shutdown, probe, status, Some(broker), peer_revocations, peer_additions).await
}

async fn run_udp_listener_inner(
    socket: UdpSocket,
    mut registry: MultiPeerSessionRegistry,
    mut shutdown: oneshot::Receiver<()>,
    mut probe: Option<UdpProbeConfig>,
    status: Arc<AtomicU8>,
    egress_broker: Option<Arc<UdpEgressBroker>>,
    mut peer_revocations: tokio::sync::mpsc::UnboundedReceiver<String>,
    mut peer_additions: tokio::sync::mpsc::Receiver<PeerAddCommand>,
) -> io::Result<()> {
    // Authenticated WireGuard ingress is admitted by the peer-bound flow
    // policy. UDP payloads are sent through bounded Wi-Fi-bound socket tasks;
    // TCP streams are accepted only for an admitted peer five-tuple and bridged
    // through the same Android socket broker. Unsupported protocols, IPv6,
    // fragments, stale network generations, and unowned return packets fail
    // closed. End-to-end device tunnel and internet reachability still require
    // real-network verification before vpnReady can be enabled.
    let (stack, runner, _udp, tcp_listener) = netstack_smoltcp::StackBuilder::default()
        .stack_buffer_size(64)
        .udp_buffer_size(8)
        .tcp_buffer_size(8)
        .tcp_recv_buffer_size(16 * 1024)
        .tcp_send_buffer_size(16 * 1024)
        .enable_udp(true)
        .enable_tcp(true)
        .enable_icmp(false)
        .mtu(1280)
        .build()?;
    let runner = runner.ok_or_else(|| io::Error::new(
        io::ErrorKind::Other,
        "The gateway packet stack did not provide its TCP runner.",
    ))?;
    let mut tcp_listener = tcp_listener.ok_or_else(|| io::Error::new(
        io::ErrorKind::Other,
        "The gateway packet stack did not provide its TCP listener.",
    ))?;
    let _runner_task = AbortOnDrop(tokio::spawn(runner));
    let (mut stack_sink, mut stack_stream) = stack.split();

    status.store(2, Ordering::Release);
    // Covers normal shutdown, explicit network loss, and every early error
    // return from socket I/O or packet-stack processing.
    let _status_guard = ListenerStatusGuard(Arc::clone(&status));
    if let Some(config) = probe.as_ref() {
        let registration = registration_frame(config.challenge_id);
        socket.send_to(&registration, config.verifier_endpoint).await?;
    }
    let mut receive_buffer = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut udp_egress_tasks: JoinSet<(String, Option<Vec<u8>>)> = JoinSet::new();
    let mut tcp_egress_tasks: JoinSet<(String, io::Result<()>)> = JoinSet::new();
    let mut udp_peer_tasks = crate::peer_task_handles::PeerTaskHandles::default();
    let mut tcp_peer_tasks = crate::peer_task_handles::PeerTaskHandles::default();
    let mut tcp_peer_task_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    // A network-generation transition invalidates every established socket,
    // not only requests still waiting in the JNI broker. The Android monitor
    // also requests shutdown; this listener-side guard is an independent
    // fail-closed backstop for active TCP/UDP bridges.
    let initial_network_generation = egress_broker.as_ref().map(|broker| broker.current_network_generation());
    let mut timer = interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                udp_egress_tasks.abort_all();
                tcp_egress_tasks.abort_all();
                status.store(3, Ordering::Release);
                return Ok(());
            }
            addition = peer_additions.recv(), if !peer_additions.is_closed() => {
                if let Some(command) = addition {
                    // A timed-out JNI caller may retry after the listener already
                    // applied the command. Treat only an exact key/address match as success.
                    let result = if registry.peer_owns_address(
                        &command.public_key,
                        &command.assigned_address,
                    ) {
                        Ok(())
                    } else {
                        registry.add_peer(&command.public_key, &command.assigned_address)
                    };
                    let _ = command.reply.send(result);
                }
            }
            revoked = peer_revocations.recv(), if !peer_revocations.is_closed() => {
                if let Some(peer_public_key) = revoked {
                    if let Some(broker) = egress_broker.as_ref() {
                        broker.revoke_peer(&peer_public_key);
                    }
                    registry.remove_peer(&peer_public_key);
                    udp_peer_tasks.revoke(&peer_public_key);
                    tcp_peer_tasks.revoke(&peer_public_key);
                    tcp_peer_task_counts.remove(&peer_public_key);
                    tracing::info!("A family peer was revoked; its active egress tasks were terminated.");
                }
            }
            completed = udp_egress_tasks.join_next(), if !udp_egress_tasks.is_empty() => {
                // A JoinError (for example, a task panic) has no peer key.
                // Prune all completed handles so failed tasks cannot accumulate
                // and eventually exhaust the per-peer task budget.
                udp_peer_tasks.prune_all_finished();
                if let Some(Ok((peer_public_key, response))) = completed {
                    if let Some(response_packet) = response {
                        if registry.contains_peer(&peer_public_key) {
                            if let Ok((endpoint, encrypted)) =
                                registry.encapsulate_return_packet(&response_packet)
                            {
                                socket.send_to(&encrypted, endpoint).await?;
                            }
                        }
                    }
                }
            }
            completed = tcp_egress_tasks.join_next(), if !tcp_egress_tasks.is_empty() => {
                // Rebuild per-peer counts from live handles. This also handles
                // JoinError, where the task's normal peer-tagged result is absent.
                tcp_peer_tasks.prune_all_finished();
                tcp_peer_task_counts = tcp_peer_tasks.active_counts();
                if let Some(Ok((_peer_public_key, result))) = completed {
                    if let Err(error) = result {
                        tracing::debug!("A bounded authenticated TCP egress flow ended: {error}");
                    }
                }
            }
            accepted = tcp_listener.next() => {
                let Some((client, source, destination)) = accepted else {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "The gateway TCP listener closed."));
                };
                if tcp_egress_tasks.len() < MAX_PENDING_TCP_EGRESS {
                        if let (SocketAddr::V4(source), SocketAddr::V4(destination)) = (source, destination) {
                            let source_ip = *source.ip();
                            let destination_ip = *destination.ip();
                            if let Some(peer_public_key) = registry.peer_for_assigned_ip(source_ip).map(str::to_owned) {
                                let flow_is_owned = registry.owns_tcp_flow(
                                    &peer_public_key,
                                    source_ip,
                                    destination_ip,
                                    source.port(),
                                    destination.port(),
                                );
                                let peer_task_count = tcp_peer_task_counts.get(&peer_public_key).copied().unwrap_or(0);
                                if flow_is_owned && peer_task_count < MAX_PENDING_PER_PEER {
                                    if let Some(broker) = egress_broker.as_ref() {
                                        if let Some(flow_id) = next_flow_id(&NEXT_TCP_FLOW_ID) {
                                            let task_peer = peer_public_key.clone();
                                            let map_peer = peer_public_key.clone();
                                            let broker = Arc::clone(broker);
                                            tcp_peer_task_counts.insert(peer_public_key.clone(), peer_task_count + 1);
                                            let abort_handle = tcp_egress_tasks.spawn(async move {
                                                let result = perform_tcp_egress(
                                                    broker,
                                                    peer_public_key,
                                                    flow_id,
                                                    SocketAddr::V4(destination),
                                                    client,
                                                ).await;
                                                (task_peer, result)
                                            });
                                            tcp_peer_tasks.track(map_peer, abort_handle);
                                        } else {
                                            tracing::warn!("TCP egress flow identifiers are exhausted; rejecting new flow.");
                                        }
                                    }
                                }
                            }
                        }
                    }
            }
            outbound = stack_stream.next() => {
                match outbound {
                    Some(Ok(packet)) => {
                        // Only an exact reverse flow can be encrypted back to
                        // its authenticated owner. Unsolicited stack output is dropped.
                        if let Ok((endpoint, encrypted)) =
                            registry.encapsulate_return_packet(&packet)
                        {
                            socket.send_to(&encrypted, endpoint).await?;
                        }
                    }
                    Some(Err(error)) => return Err(error),
                    None => return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "The gateway packet stack output stream closed.",
                    )),
                }
            }
            received = socket.recv_from(&mut receive_buffer) => {
                let (length, source) = received?;
                let datagram = &receive_buffer[..length];

                // ONEWIFI verifier frames share this exact socket with WireGuard.
                // Any datagram bearing our magic is intercepted, even if malformed,
                // and can never be passed into BoringTun.
                if has_probe_magic(datagram) {
                    if let (Some(config), Some(ProbeFrame::Challenge { challenge_id, nonce })) =
                        (probe.as_ref(), parse_frame(datagram))
                    {
                        if source == config.verifier_endpoint && challenge_id == config.challenge_id {
                            let response = response_frame(challenge_id, nonce, &config.secret);
                            socket.send_to(&response, source).await?;
                            // The verifier consumes the challenge once. Do not retain
                            // the secret after sending the single authenticated reply.
                            probe = None;
                        }
                    }
                    continue;
                }

                match registry.process_datagram(source, datagram) {
                    GatewayPacketResult::SendToNetwork { endpoint, packets, .. } => {
                        for packet in packets {
                            socket.send_to(&packet, endpoint).await?;
                        }
                    }
                    GatewayPacketResult::DecapsulatedIpv4 { peer_public_key, packet, .. } => {
                        // Authenticated UDP flows use bounded asynchronous tasks so
                        // one slow DNS/server response cannot stall other family peers.
                        if packet.get(9) == Some(&17) {
                            if let Some(broker) = egress_broker.as_ref() {
                                if udp_egress_tasks.len() < MAX_PENDING_UDP_EGRESS {
                                    if let Some((local, remote, local_port, remote_port, payload)) =
                                        parse_unfragmented_udp(&packet)
                                    {
                                        let peer_task_count = udp_peer_tasks.active_counts()
                                            .get(&peer_public_key).copied().unwrap_or(0);
                                        if payload.len() <= MAX_UDP_PAYLOAD
                                            && peer_task_count < MAX_PENDING_UDP_PER_PEER
                                        {
                                            let payload = payload.to_vec();
                                            let broker = Arc::clone(broker);
                                            if let Some(flow_id) = next_flow_id(&NEXT_UDP_FLOW_ID) {
                                                let task_peer = peer_public_key.clone();
                                                let map_peer = peer_public_key.clone();
                                                let abort_handle = udp_egress_tasks.spawn(async move {
                                                    let result = perform_udp_egress(
                                                        broker, peer_public_key, flow_id, remote, remote_port,
                                                        local, local_port, payload,
                                                    ).await;
                                                    (task_peer, result)
                                                });
                                                udp_peer_tasks.track(map_peer, abort_handle);
                                            } else {
                                                tracing::warn!("UDP egress flow identifiers are exhausted; rejecting new flow.");
                                            }
                                        }
                                    }
                                }
                                continue;
                            }
                        }
                        stack_sink.send(packet).await?;
                    }
                    // IPv6 stays fail-closed until a complete IPv6 flow policy
                    // and return path are implemented.
                    GatewayPacketResult::DecapsulatedIpv6 { .. }
                    | GatewayPacketResult::Accepted
                    | GatewayPacketResult::Dropped => {}
                }
            }
            _ = timer.tick() => {
                if let (Some(broker), Some(initial_generation)) =
                    (egress_broker.as_ref(), initial_network_generation)
                {
                    if broker.current_network_generation() != initial_generation {
                        // Stop all established bridges before allowing any more
                        // packets to be emitted through a retired home network.
                        udp_egress_tasks.abort_all();
                        tcp_egress_tasks.abort_all();
                        status.store(3, Ordering::Release);
                        return Ok(());
                    }
                }
                for (endpoint, packet) in registry.poll_timers() {
                    socket.send_to(&packet, endpoint).await?;
                }
            }
        }
    }
}



#[cfg(test)]
mod udp_egress_exchange_tests {
    use super::*;
    use std::os::fd::IntoRawFd;

    #[tokio::test]
    async fn broker_socket_performs_udp_exchange_and_builds_return_packet() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_address = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut buffer = [0u8; 128];
            let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
            server.send_to(&buffer[..length], peer).await.unwrap();
        });

        let broker = Arc::new(UdpEgressBroker::new(1));
        let egress_task = tokio::spawn(perform_udp_egress(
            Arc::clone(&broker),
            "authenticated-peer".to_string(),
            77,
            Ipv4Addr::LOCALHOST,
            server_address.port(),
            Ipv4Addr::new(10, 77, 0, 2),
            53000,
            b"onewifi-udp-test".to_vec(),
        ));
        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("native task must request an Android socket");
        assert_eq!(request.peer_public_key, "authenticated-peer");
        assert_eq!(request.destination, server_address);

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(server_address).unwrap();
        socket.set_nonblocking(true).unwrap();
        broker.submit_socket_fd(request.request_id, 1, socket.into_raw_fd()).unwrap();

        let response = timeout(Duration::from_secs(3), egress_task)
            .await.unwrap().unwrap().expect("UDP exchange should return a packet");
        let (local, remote, local_port, remote_port, payload) =
            parse_unfragmented_udp(&response).expect("valid reverse UDP packet");
        assert_eq!(local, Ipv4Addr::LOCALHOST);
        assert_eq!(remote, Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(local_port, server_address.port());
        assert_eq!(remote_port, 53000);
        assert_eq!(payload, b"onewifi-udp-test");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_non_dns_reply_is_dropped_through_native_udp_egress() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_address = server.local_addr().unwrap();
        let request_payload = b"ordinary-udp-request".to_vec();
        let oversized_response = vec![0xa5; MAX_UDP_PAYLOAD + 1];

        let server_task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            let (length, peer) = server.recv_from(&mut buffer).await.unwrap();
            server.send_to(&oversized_response, peer).await.unwrap();
            length
        });

        let broker = Arc::new(UdpEgressBroker::new(1));
        let egress_task = tokio::spawn(perform_udp_egress(
            Arc::clone(&broker),
            "authenticated-peer".to_string(),
            78,
            Ipv4Addr::LOCALHOST,
            server_address.port(),
            Ipv4Addr::new(10, 77, 0, 2),
            53001,
            request_payload.clone(),
        ));
        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("native task must request an Android socket");
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(server_address).unwrap();
        socket.set_nonblocking(true).unwrap();
        broker.submit_socket_fd(request.request_id, 1, socket.into_raw_fd()).unwrap();

        let result = timeout(Duration::from_secs(3), egress_task)
            .await.unwrap().unwrap();
        assert!(result.is_none(), "oversized non-DNS UDP must be dropped, never silently truncated");
        assert_eq!(server_task.await.unwrap(), request_payload.len());
    }
}

#[cfg(test)]
mod udp_egress_packet_tests {
    use super::*;

    fn make_udp_packet(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        source_port: u16,
        destination_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let builder = etherparse::PacketBuilder::ipv4(
            source.octets(), destination.octets(), 64,
        ).udp(source_port, destination_port);
        let mut packet = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut packet, payload).unwrap();
        packet
    }

    #[test]
    fn parses_authenticated_udp_tuple_and_payload() {
        let local = Ipv4Addr::new(10, 77, 0, 2);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let packet = make_udp_packet(local, remote, 53000, 53, b"dns-query");
        let parsed = parse_unfragmented_udp(&packet).unwrap();
        assert_eq!(parsed.0, local);
        assert_eq!(parsed.1, remote);
        assert_eq!(parsed.2, 53000);
        assert_eq!(parsed.3, 53);
        assert_eq!(parsed.4, b"dns-query");
    }

    #[test]
    fn rejects_ipv4_options_reserved_flags_and_invalid_header_checksum() {
        let local = Ipv4Addr::new(10, 77, 0, 2);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let valid = make_udp_packet(local, remote, 53000, 53, b"query");
        let mut reserved_flag = valid.clone();
        reserved_flag[6..8].copy_from_slice(&0x8000u16.to_be_bytes());
        assert!(parse_unfragmented_udp(&reserved_flag).is_none());
        let mut bad_checksum = valid.clone();
        bad_checksum[8] ^= 1;
        assert!(parse_unfragmented_udp(&bad_checksum).is_none());
        let mut options = valid;
        options[0] = 0x46;
        assert!(parse_unfragmented_udp(&options).is_none());
    }

    #[test]
    fn rejects_corrupt_udp_checksum_but_accepts_ipv4_zero_checksum() {
        let local = Ipv4Addr::new(10, 77, 0, 2);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let valid = make_udp_packet(local, remote, 53000, 53, b"dns-query");
        assert!(parse_unfragmented_udp(&valid).is_some());

        let mut corrupted = valid.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(parse_unfragmented_udp(&corrupted).is_none());

        let mut checksum_disabled = valid;
        checksum_disabled[26] = 0;
        checksum_disabled[27] = 0;
        assert!(parse_unfragmented_udp(&checksum_disabled).is_some());
    }

    #[test]
    fn accepts_ipv4_dont_fragment_flag() {
        let local = Ipv4Addr::new(10, 77, 0, 2);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let mut packet = make_udp_packet(local, remote, 53001, 53, b"query");
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        packet[10] = 0;
        packet[11] = 0;
        let mut sum = 0u32;
        for word in packet[..20].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        assert!(parse_unfragmented_udp(&packet).is_some());
    }

    #[test]
    fn rejects_truncated_fragmented_and_inconsistent_udp_packets() {
        let local = Ipv4Addr::new(10, 77, 0, 2);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let valid = make_udp_packet(local, remote, 53000, 53, b"query");
        assert!(parse_unfragmented_udp(&valid[..valid.len() - 1]).is_none());

        let mut fragmented = valid.clone();
        fragmented[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        fragmented[10] = 0;
        fragmented[11] = 0;
        let mut fragment_sum = 0u32;
        for word in fragmented[..20].chunks_exact(2) {
            fragment_sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while (fragment_sum >> 16) != 0 {
            fragment_sum = (fragment_sum & 0xffff) + (fragment_sum >> 16);
        }
        fragmented[10..12].copy_from_slice(&(!(fragment_sum as u16)).to_be_bytes());
        assert!(parse_unfragmented_udp(&fragmented).is_none());

        let mut wrong_udp_length = valid;
        wrong_udp_length[24..26].copy_from_slice(&7u16.to_be_bytes());
        assert!(parse_unfragmented_udp(&wrong_udp_length).is_none());
    }

    #[test]
    fn dns_question_parser_rejects_names_longer_than_protocol_limit() {
        let mut message = vec![0u8; 12];
        message[4..6].copy_from_slice(&1u16.to_be_bytes());
        // Four 63-byte labels exceed the DNS 255-byte expanded-name limit.
        for _ in 0..4 {
            message.push(63);
            message.extend(std::iter::repeat_n(b'a', 63));
        }
        message.push(0);
        message.extend_from_slice(&[0, 1, 0, 1]);
        assert!(dns_question_end(&message).is_none());
    }

    #[test]
    fn dns_question_parser_rejects_compression_pointer_loops() {
        let mut message = vec![0u8; 12];
        message[4..6].copy_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(dns_question_end(&message).is_none());
    }

    #[test]
    fn oversized_dns_response_keeps_complete_question_and_drops_partial_records() {
        let question = [7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1];
        let mut query = vec![0u8; 12];
        query[0..2].copy_from_slice(&[0x12, 0x34]);
        query[2] = 0x01; // standard query, QR=0
        query[4..6].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&question);

        let mut response = vec![0u8; MAX_UDP_PAYLOAD + 100];
        response[0..2].copy_from_slice(&[0x12, 0x34]);
        response[2] = 0x81; // standard response, QR=1
        response[3] = 0x80;
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
        response[6..8].copy_from_slice(&5u16.to_be_bytes());
        response[8..10].copy_from_slice(&2u16.to_be_bytes());
        response[10..12].copy_from_slice(&3u16.to_be_bytes());
        response[12..12 + question.len()].copy_from_slice(&question);

        let bounded = bound_udp_response(&query, &response, 53).unwrap();
        assert_eq!(bounded.len(), 12 + question.len());
        assert_ne!(bounded[2] & 0x02, 0, "DNS TC flag must request TCP retry");
        assert_eq!(&bounded[..2], &[0x12, 0x34]);
        assert_eq!(&bounded[12..], &question);
        assert_eq!(&bounded[4..6], &1u16.to_be_bytes());
        assert_eq!(&bounded[6..12], &[0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn oversized_dns_response_rejects_a_different_question() {
        let mut query = vec![0u8; 12];
        query[0..2].copy_from_slice(&[0x12, 0x34]);
        query[2] = 0x01;
        query[4..6].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);

        let mut response = vec![0u8; MAX_UDP_PAYLOAD + 1];
        response[0..2].copy_from_slice(&[0x12, 0x34]);
        response[2] = 0x81;
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[1, b'b', 0, 0, 1, 0, 1]);
        assert!(bound_udp_response(&query, &response, 53).is_none());
    }

    #[test]
    fn oversized_non_dns_or_unmatched_dns_responses_are_dropped() {
        let mut query = vec![0u8; 12];
        query[0..2].copy_from_slice(&[0x12, 0x34]);
        let mut response = vec![0u8; MAX_UDP_PAYLOAD + 1];
        response[0..2].copy_from_slice(&[0x12, 0x34]);
        response[2] = 0x80;

        assert!(bound_udp_response(&query, &response, 123).is_none());
        assert!(bound_udp_response(&query, &response, 53).is_some());

        response[1] ^= 1;
        assert!(bound_udp_response(&query, &response, 53).is_none());
        response[1] ^= 1;
        response[2] = 0;
        assert!(bound_udp_response(&query, &response, 53).is_none());

        response[2] = 0x89; // response with a different DNS opcode
        query[2] = 0x01; // standard QUERY opcode
        assert!(bound_udp_response(&query, &response, 53).is_none());
    }

    #[test]
    fn builds_reverse_udp_packet_with_correct_addresses_and_ports() {
        let local = Ipv4Addr::new(10, 77, 0, 2);
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let reply = build_udp_reply(remote, local, 53, 53000, b"dns-answer").unwrap();
        let headers = etherparse::PacketHeaders::from_ip_slice(&reply).unwrap();
        match headers.net.unwrap() {
            etherparse::NetHeaders::Ipv4(header, _) => {
                assert_eq!(header.source, remote.octets());
                assert_eq!(header.destination, local.octets());
            }
            _ => panic!("expected IPv4 reply"),
        }
        match headers.transport.unwrap() {
            etherparse::TransportHeader::Udp(header) => {
                assert_eq!(header.source_port, 53);
                assert_eq!(header.destination_port, 53000);
            }
            _ => panic!("expected UDP reply"),
        }
    }

    #[test]
    fn refuses_udp_payloads_over_safe_mtu_budget() {
        let payload = vec![0u8; MAX_UDP_PAYLOAD + 1];
        assert!(build_udp_reply(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(10, 77, 0, 2),
            53, 53000, &payload,
        ).is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::time::timeout;

    fn keypair(seed: u8) -> (String, String) {
        let private = StaticSecret::from([seed; 32]);
        let public = PublicKey::from(&private);
        (STANDARD.encode(private.to_bytes()), STANDARD.encode(public.as_bytes()))
    }

    async fn submit_peer_add(
        sender: &tokio::sync::mpsc::Sender<PeerAddCommand>,
        public_key: String,
        assigned_address: String,
    ) -> Result<(), String> {
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        sender.send(PeerAddCommand {
            public_key,
            assigned_address,
            reply: reply_tx,
        }).await.map_err(|_| "listener command channel closed".to_string())?;
        tokio::task::spawn_blocking(move || reply_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .map_err(|_| "peer command response task failed".to_string())?
            .map_err(|_| "peer command response timed out".to_string())?
    }

    #[tokio::test]
    async fn live_peer_add_command_acknowledges_only_registry_results_and_retries_exact_pairs() {
        let (gateway_private, _) = keypair(101);
        let (_, peer_a) = keypair(102);
        let (_, peer_b) = keypair(103);
        let registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (revoke_tx, revoke_rx) = tokio::sync::mpsc::unbounded_channel();
        let (add_tx, add_rx) = tokio::sync::mpsc::channel(16);
        let status = Arc::new(AtomicU8::new(0));
        let listener = tokio::spawn(run_udp_listener_inner(
            socket,
            registry,
            shutdown_rx,
            None,
            Arc::clone(&status),
            None,
            revoke_rx,
            add_rx,
        ));

        timeout(Duration::from_secs(2), async {
            while status.load(Ordering::Acquire) != 2 {
                tokio::task::yield_now().await;
            }
        }).await.expect("listener must become ready before accepting peer commands");

        assert!(submit_peer_add(&add_tx, peer_a.clone(), "10.77.0.2".into()).await.is_ok());
        // JNI may time out after the listener has applied the operation.
        // An exact retry must therefore be idempotent.
        assert!(submit_peer_add(&add_tx, peer_a.clone(), "10.77.0.2".into()).await.is_ok());
        assert!(submit_peer_add(&add_tx, peer_a.clone(), "10.77.0.3".into()).await.is_err());
        assert!(submit_peer_add(&add_tx, peer_b.clone(), "10.77.0.2".into()).await.is_err());
        assert!(submit_peer_add(&add_tx, "not-a-wireguard-key".into(), "10.77.0.4".into()).await.is_err());
        assert!(submit_peer_add(&add_tx, peer_b, "10.77.0.255".into()).await.is_err());

        drop(revoke_tx);
        shutdown_tx.send(()).unwrap();
        assert!(timeout(Duration::from_secs(3), listener).await.unwrap().unwrap().is_ok());
    }

    #[tokio::test]
    async fn shared_listener_completes_wireguard_handshake_and_stops_cleanly() {
        let (gateway_private, gateway_public) = keypair(81);
        let (remote_private, remote_public) = keypair(82);
        let (remote2_private, remote2_public) = keypair(83);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
        registry.add_peer(&remote_public, "10.77.0.2").unwrap();
        registry.add_peer(&remote2_public, "10.77.0.3").unwrap();

        // Reserve a local port, then hand it to the listener for this test.
        let reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let listener_status = Arc::new(AtomicU8::new(0));
        let listener = tokio::spawn(run_udp_listener(address, {
            let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
            registry.add_peer(&remote_public, "10.77.0.2").unwrap();
            registry.add_peer(&remote2_public, "10.77.0.3").unwrap();
            registry
        }, shutdown_rx, None, Arc::clone(&listener_status)));

        let remote_private_bytes: [u8; 32] = STANDARD.decode(remote_private).unwrap().try_into().unwrap();
        let gateway_public_bytes: [u8; 32] = STANDARD.decode(gateway_public).unwrap().try_into().unwrap();
        let mut remote = Tunn::new(
            StaticSecret::from(remote_private_bytes),
            PublicKey::from(gateway_public_bytes),
            None,
            None,
            9,
            None,
        ).unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut initiation_buffer = [0u8; 256];
        let initiation = match remote.format_handshake_initiation(&mut initiation_buffer, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected handshake initiation, got {other:?}"),
        };
        client.send_to(&initiation, address).await.unwrap();

        let mut response = [0u8; 512];
        let (length, source) = timeout(Duration::from_secs(3), client.recv_from(&mut response))
            .await.expect("listener did not return the handshake response").unwrap();
        assert_eq!(source, address);
        assert_eq!(listener_status.load(Ordering::Acquire), 2, "listener must report readiness only after socket bind");
        let mut remote_output = [0u8; 512];
        let _ = remote.decapsulate(Some(source.ip()), &response[..length], &mut remote_output);

        // A second peer completes its own handshake through the same UDP socket.
        let remote2_private_bytes: [u8; 32] = STANDARD.decode(remote2_private).unwrap().try_into().unwrap();
        let mut remote2 = Tunn::new(
            StaticSecret::from(remote2_private_bytes),
            PublicKey::from(gateway_public_bytes),
            None,
            None,
            10,
            None,
        ).unwrap();
        let client2 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut initiation2_buffer = [0u8; 256];
        let initiation2 = match remote2.format_handshake_initiation(&mut initiation2_buffer, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected second handshake initiation, got {other:?}"),
        };
        client2.send_to(&initiation2, address).await.unwrap();
        let mut response2 = [0u8; 512];
        let (length2, source2) = timeout(Duration::from_secs(3), client2.recv_from(&mut response2))
            .await.expect("shared listener did not return second handshake response").unwrap();
        assert_eq!(source2, address);
        let mut remote2_output = [0u8; 512];
        let _ = remote2.decapsulate(Some(source2.ip()), &response2[..length2], &mut remote2_output);

        // Send an authenticated inner IPv4 packet. The listener accepts it but
        // intentionally does not forward it or emit a response in this stage.
        let mut inner = vec![0u8; 20];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&20u16.to_be_bytes());
        inner[8] = 64;
        inner[9] = 1;
        inner[12..16].copy_from_slice(&[10, 77, 0, 2]);
        inner[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let mut encrypted_buffer = [0u8; 256];
        let encrypted = match remote.encapsulate(&inner, &mut encrypted_buffer) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected encrypted peer packet, got {other:?}"),
        };
        client.send_to(&encrypted, address).await.unwrap();
        let mut ignored = [0u8; 64];
        assert!(timeout(Duration::from_millis(150), client.recv_from(&mut ignored)).await.is_err());

        shutdown_tx.send(()).unwrap();
        assert!(timeout(Duration::from_secs(3), listener).await.unwrap().unwrap().is_ok());
        assert_eq!(listener_status.load(Ordering::Acquire), 3, "listener must report stopped after clean shutdown");
    }

    fn tcp_syn_packet(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        source_port: u16,
        destination_port: u16,
        sequence: u32,
    ) -> Vec<u8> {
        let builder = etherparse::PacketBuilder::ipv4(
            source.octets(), destination.octets(), 64,
        ).tcp(source_port, destination_port, sequence, 4096).syn();
        let mut packet = Vec::with_capacity(builder.size(0));
        builder.write(&mut packet, &[]).expect("build TCP SYN packet");
        packet
    }

    #[tokio::test]
    async fn authenticated_tcp_syn_gets_a_wireguard_protected_stack_syn_ack() {
        let (gateway_private, gateway_public) = keypair(91);
        let (remote_private, remote_public) = keypair(92);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
        registry.add_peer(&remote_public, "10.77.0.2").unwrap();

        let reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let listener = tokio::spawn(run_udp_listener(
            address,
            registry,
            shutdown_rx,
            None,
            Arc::new(AtomicU8::new(0)),
        ));

        let mut remote = Tunn::new(
            remote_secret,
            gateway_public,
            None,
            None,
            19,
            None,
        ).unwrap();

        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut initiation_buffer = [0u8; 256];
        let initiation = match remote.format_handshake_initiation(&mut initiation_buffer, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected handshake initiation, got {other:?}"),
        };
        client.send_to(&initiation, address).await.unwrap();

        let mut encrypted_buffer = [0u8; 512];
        let (handshake_len, handshake_source) = timeout(
            Duration::from_secs(3), client.recv_from(&mut encrypted_buffer),
        ).await.expect("gateway handshake response timed out").unwrap();
        assert_eq!(handshake_source, address);
        let mut plaintext_buffer = [0u8; 65_535];
        let _ = remote.decapsulate(
            Some(handshake_source.ip()),
            &encrypted_buffer[..handshake_len],
            &mut plaintext_buffer,
        );

        let syn = tcp_syn_packet(
            Ipv4Addr::new(10, 77, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            41000,
            443,
            1000,
        );
        let encrypted_syn = match remote.encapsulate(&syn, &mut encrypted_buffer) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected encrypted TCP SYN, got {other:?}"),
        };
        client.send_to(&encrypted_syn, address).await.unwrap();

        let (reply_len, reply_source) = timeout(
            Duration::from_secs(3), client.recv_from(&mut encrypted_buffer),
        ).await.expect("userspace stack did not return a TCP SYN-ACK").unwrap();
        assert_eq!(reply_source, address);
        let result = remote.decapsulate(
            Some(reply_source.ip()),
            &encrypted_buffer[..reply_len],
            &mut plaintext_buffer,
        );
        let reply = match result {
            TunnResult::WriteToTunnelV4(packet, _) => packet,
            other => panic!("Expected decrypted TCP SYN-ACK, got {other:?}"),
        };
        let parsed = etherparse::PacketHeaders::from_ip_slice(reply)
            .expect("parse decrypted TCP SYN-ACK");
        match parsed.transport.expect("TCP response header") {
            etherparse::TransportHeader::Tcp(header) => {
                assert_eq!(header.source_port, 443);
                assert_eq!(header.destination_port, 41000);
                assert!(header.syn && header.ack, "response must be SYN-ACK");
            }
            _ => panic!("expected TCP SYN-ACK"),
        }

        shutdown_tx.send(()).unwrap();
        assert!(timeout(Duration::from_secs(3), listener).await.unwrap().unwrap().is_ok());
    }

    #[tokio::test]
    async fn verifier_probe_uses_the_same_listener_socket_and_answers_once() {
        use crate::udp_probe::{registration_frame, response_frame};
        use tokio::net::UdpSocket;

        let verifier = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let verifier_address = verifier.local_addr().unwrap();
        let listener_reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let listener_address = listener_reservation.local_addr().unwrap();
        drop(listener_reservation);

        let challenge_id = [0x41; 16];
        let secret = [0x52; 32];
        let nonce = [0x63; 32];
        let gateway_private = "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=";
        let registry = MultiPeerSessionRegistry::new(gateway_private).unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let listener = tokio::spawn(run_udp_listener(
            listener_address,
            registry,
            shutdown_rx,
            Some(UdpProbeConfig {
                challenge_id,
                secret,
                verifier_endpoint: verifier_address,
            }),
            Arc::new(AtomicU8::new(1)),
        ));

        let mut packet = [0u8; 256];
        let (register_len, listener_source) = timeout(
            Duration::from_secs(3),
            verifier.recv_from(&mut packet),
        ).await.unwrap().unwrap();
        assert_eq!(&packet[..register_len], &registration_frame(challenge_id));

        let mut challenge = Vec::from(registration_frame(challenge_id));
        challenge[5] = 2;
        challenge.extend_from_slice(&nonce);
        verifier.send_to(&challenge, listener_source).await.unwrap();

        let (response_len, response_source) = timeout(
            Duration::from_secs(3),
            verifier.recv_from(&mut packet),
        ).await.unwrap().unwrap();
        assert_eq!(response_source, listener_source, "probe response must use the same UDP socket");
        assert_eq!(
            &packet[..response_len],
            &response_frame(challenge_id, nonce, &secret),
        );

        // A duplicate challenge is ignored after the one-time secret is dropped.
        verifier.send_to(&challenge, listener_source).await.unwrap();
        assert!(timeout(Duration::from_millis(150), verifier.recv_from(&mut packet)).await.is_err());

        shutdown_tx.send(()).unwrap();
        assert!(timeout(Duration::from_secs(3), listener).await.unwrap().unwrap().is_ok());
    }

    #[tokio::test]
    async fn malformed_probe_magic_is_consumed_not_forwarded_to_wireguard() {
        let gateway_private = "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=";
        let registry = MultiPeerSessionRegistry::new(gateway_private).unwrap();
        let reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let listener = tokio::spawn(run_udp_listener(address, registry, shutdown_rx, None, Arc::new(AtomicU8::new(1))));
        client.send_to(b"OWF1malformed", address).await.unwrap();
        let mut output = [0u8; 64];
        assert!(timeout(Duration::from_millis(150), client.recv_from(&mut output)).await.is_err());
        shutdown_tx.send(()).unwrap();
        assert!(timeout(Duration::from_secs(3), listener).await.unwrap().unwrap().is_ok());
    }

    #[test]
    fn listener_status_returns_to_stopped_when_owner_exits() {
        let status = Arc::new(AtomicU8::new(2));
        {
            let _guard = ListenerStatusGuard(Arc::clone(&status));
            assert_eq!(status.load(Ordering::Acquire), 2);
        }
        assert_eq!(status.load(Ordering::Acquire), 3);
    }


    #[tokio::test]
    async fn listener_runner_is_aborted_when_its_owner_exits() {
        struct DropSignal(Option<oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _signal = DropSignal(Some(dropped_tx));
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        let guard = AbortOnDrop(task);
        started_rx.await.expect("runner task must start before its owner exits");
        drop(guard);

        timeout(Duration::from_secs(1), dropped_rx)
            .await
            .expect("listener-owned runner must be cancelled when the listener exits")
            .expect("runner drop signal must be delivered");
    }

    #[tokio::test]
    async fn listener_rejects_port_conflicts() {
        let gateway_private = "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=";
        let registry = MultiPeerSessionRegistry::new(gateway_private).unwrap();
        let occupied = UdpSocket::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await.unwrap();
        let address = occupied.local_addr().unwrap();
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let result = run_udp_listener(address, registry, shutdown_rx, None, Arc::new(AtomicU8::new(1))).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }
}

#[cfg(test)]
mod tcp_broker_bridge_integration_tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use std::net::IpAddr;
    use std::os::fd::{FromRawFd, IntoRawFd};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn broker_handoff_and_tcp_bridge_complete_one_real_bidirectional_flow() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream_listener.local_addr().unwrap();
        let upstream_server = tokio::spawn(async move {
            let (mut server, _) = upstream_listener.accept().await.unwrap();
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"onewifi-integrated-request");
            server.write_all(b"onewifi-integrated-response").await.unwrap();
            server.shutdown().await.unwrap();
        });

        let gateway_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_address = gateway_listener.local_addr().unwrap();
        let mut peer = TcpStream::connect(gateway_address).await.unwrap();
        let (gateway_client, _) = gateway_listener.accept().await.unwrap();

        let broker = Arc::new(UdpEgressBroker::new(61));
        let waiting = {
            let broker = Arc::clone(&broker);
            tokio::spawn(async move {
                broker.request_tcp_socket(
                    "authenticated-integration-peer".into(),
                    6101,
                    upstream_address,
                    61,
                ).await
            })
        };

        tokio::task::yield_now().await;
        let request = broker.poll_request().expect("TCP bridge should request its upstream socket");
        assert_eq!(request.protocol, crate::udp_egress_broker::EgressProtocol::Tcp);
        assert_eq!(request.peer_public_key, "authenticated-integration-peer");
        assert_eq!(request.destination, upstream_address);

        // Simulate Android's Wi-Fi-bound socket creation and one-time FD transfer.
        let android_socket = StdTcpStream::connect(upstream_address).unwrap();
        android_socket.set_nonblocking(true).unwrap();
        broker.submit_socket_fd(request.request_id, 61, android_socket.into_raw_fd())
            .expect("broker should accept the matching socket descriptor");

        let descriptor = timeout(Duration::from_secs(2), waiting)
            .await.expect("broker waiter timed out")
            .unwrap().expect("broker should deliver the connected socket");
        let upstream_std = unsafe { StdTcpStream::from_raw_fd(descriptor.into_raw_fd()) };
        upstream_std.set_nonblocking(true).unwrap();
        let upstream = TokioTcpStream::from_std(upstream_std).unwrap();

        let bridge = tokio::spawn(crate::tcp_egress::bridge_tcp_streams(
            gateway_client,
            upstream,
            crate::tcp_egress::TcpEgressLimits::default(),
        ));

        peer.write_all(b"onewifi-integrated-request").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"onewifi-integrated-response");

        let report = bridge.await.unwrap().expect("integrated TCP bridge should complete");
        assert_eq!(report.client_to_upstream_bytes, 26);
        assert_eq!(report.upstream_to_client_bytes, 27);
        upstream_server.await.unwrap();
        assert_eq!(broker.pending_count(), 0);
    }

    fn tcp_ack_packet(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        source_port: u16,
        destination_port: u16,
        sequence: u32,
        acknowledgment: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let builder = etherparse::PacketBuilder::ipv4(
            source.octets(), destination.octets(), 64,
        ).tcp(source_port, destination_port, sequence, 4096).ack(acknowledgment);
        let mut packet = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut packet, payload).expect("build TCP ACK packet");
        packet
    }

    fn encrypt_peer_packet(
        remote: &mut Tunn,
        packet: &[u8],
        buffer: &mut [u8],
    ) -> Vec<u8> {
        match remote.encapsulate(packet, buffer) {
            TunnResult::WriteToNetwork(encrypted) => encrypted.to_vec(),
            other => panic!("Expected encrypted peer packet, got {other:?}"),
        }
    }

    async fn receive_decrypted_ipv4(
        remote: &mut Tunn,
        client: &UdpSocket,
        listener_address: SocketAddr,
        encrypted_buffer: &mut [u8],
        plaintext_buffer: &mut [u8],
    ) -> Vec<u8> {
        let (length, source) = timeout(
            Duration::from_secs(5),
            client.recv_from(encrypted_buffer),
        ).await.expect("timed out waiting for encrypted WireGuard response").unwrap();
        assert_eq!(source, listener_address);
        match remote.decapsulate(
            Some(source.ip()),
            &encrypted_buffer[..length],
            plaintext_buffer,
        ) {
            TunnResult::WriteToTunnelV4(packet, _) => packet.to_vec(),
            other => panic!("Expected decrypted IPv4 packet, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn authenticated_wireguard_tcp_reaches_upstream_and_revocation_closes_active_flow() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::IntoRawFd;

        let gateway_private_bytes = [111u8; 32];
        let remote_private_bytes = [112u8; 32];
        let gateway_secret = StaticSecret::from(gateway_private_bytes);
        let remote_secret = StaticSecret::from(remote_private_bytes);
        let gateway_public = PublicKey::from(&gateway_secret);
        let remote_public = STANDARD.encode(PublicKey::from(&remote_secret).as_bytes());
        let gateway_private = STANDARD.encode(gateway_private_bytes);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
        registry.add_peer(&remote_public, "10.77.0.2").unwrap();

        // The test server is deliberately loopback-only. The authenticated
        // packet uses a public destination (1.1.1.1); the test harness maps
        // the broker request to this local socket without weakening production
        // destination policy or opening any external network connection.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_address = upstream_listener.local_addr().unwrap();
        let (upstream_closed_tx, upstream_closed_rx) = std::sync::mpsc::channel();
        let upstream_task = std::thread::spawn(move || {
            let (mut stream, _) = upstream_listener.accept().unwrap();
            let mut request = [0u8; 25];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"onewifi-full-path-request");
            stream.write_all(b"onewifi-full-path-response").unwrap();
            let mut after_revoke = [0u8; 1];
            // The native bridge must close its upstream socket when this peer
            // is revoked while the TCP connection is still active.
            let closed = stream.read(&mut after_revoke).unwrap();
            let _ = upstream_closed_tx.send(closed);
            assert_eq!(closed, 0, "revocation must close the active upstream socket");
        });

        let gateway_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let gateway_address = gateway_socket.local_addr().unwrap();
        let broker = Arc::new(UdpEgressBroker::new(1));
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (revoke_tx, revoke_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_add_tx, add_rx) = tokio::sync::mpsc::channel(16);
        let listener_status = Arc::new(AtomicU8::new(0));
        let listener = tokio::spawn(run_udp_listener_on_socket_with_egress(
            gateway_socket,
            registry,
            shutdown_rx,
            None,
            Arc::clone(&listener_status),
            Arc::clone(&broker),
            revoke_rx,
            add_rx,
        ));

        let remote_private_bytes: [u8; 32] =
            STANDARD.decode(remote_private).unwrap().try_into().unwrap();
        let gateway_public_bytes: [u8; 32] =
            STANDARD.decode(gateway_public).unwrap().try_into().unwrap();
        let mut remote = Tunn::new(
            StaticSecret::from(remote_private_bytes),
            PublicKey::from(gateway_public_bytes),
            None,
            None,
            29,
            None,
        ).unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut encrypted_buffer = [0u8; 65_535];
        let mut plaintext_buffer = [0u8; 65_535];

        let mut initiation_buffer = [0u8; 256];
        let initiation = match remote.format_handshake_initiation(&mut initiation_buffer, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected handshake initiation, got {other:?}"),
        };
        client.send_to(&initiation, gateway_address).await.unwrap();
        let (handshake_len, handshake_source) = timeout(
            Duration::from_secs(3),
            client.recv_from(&mut encrypted_buffer),
        ).await.expect("WireGuard handshake response timed out").unwrap();
        assert_eq!(handshake_source, gateway_address);
        let _ = remote.decapsulate(
            Some(handshake_source.ip()),
            &encrypted_buffer[..handshake_len],
            &mut plaintext_buffer,
        );

        // Complete the TCP three-way handshake inside the authenticated
        // WireGuard tunnel. The gateway SYN-ACK comes from the real smoltcp stack.
        let client_ip = Ipv4Addr::new(10, 77, 0, 2);
        let upstream_ip = Ipv4Addr::new(1, 1, 1, 1);
        let client_port = 41_123;
        let upstream_port = upstream_address.port();
        let syn_builder = etherparse::PacketBuilder::ipv4(
            client_ip.octets(), upstream_ip.octets(), 64,
        ).tcp(client_port, upstream_port, 1000, 4096).syn();
        let mut syn = Vec::with_capacity(syn_builder.size(0));
        syn_builder.write(&mut syn, &[]).unwrap();
        let encrypted_syn = encrypt_peer_packet(&mut remote, &syn, &mut encrypted_buffer);
        client.send_to(&encrypted_syn, gateway_address).await.unwrap();

        let syn_ack = receive_decrypted_ipv4(
            &mut remote, &client, gateway_address, &mut encrypted_buffer, &mut plaintext_buffer,
        ).await;
        let syn_ack_headers = etherparse::PacketHeaders::from_ip_slice(&syn_ack)
            .expect("parse stack SYN-ACK");
        let syn_ack_tcp = match syn_ack_headers.transport.expect("SYN-ACK TCP header") {
            etherparse::TransportHeader::Tcp(header) => header,
            _ => panic!("expected TCP SYN-ACK"),
        };
        assert!(syn_ack_tcp.syn && syn_ack_tcp.ack);
        assert_eq!(syn_ack_tcp.source_port, upstream_port);
        assert_eq!(syn_ack_tcp.destination_port, client_port);

        // ACK plus first application bytes completes the handshake and starts
        // the actual accepted smoltcp stream handled by perform_tcp_egress.
        let request = b"onewifi-full-path-request";
        let ack = tcp_ack_packet(
            client_ip,
            upstream_ip,
            client_port,
            upstream_port,
            1001,
            syn_ack_tcp.sequence_number.wrapping_add(1),
            request,
        );
        let encrypted_ack = encrypt_peer_packet(&mut remote, &ack, &mut encrypted_buffer);
        client.send_to(&encrypted_ack, gateway_address).await.unwrap();

        // Wait for the listener's actual native broker request, then emulate
        // Android's Wi-Fi-bound socket factory by connecting the local fixture
        // and transferring its descriptor through the same broker API.
        let broker_request = timeout(Duration::from_secs(4), async {
            loop {
                if let Some(request) = broker.poll_request() {
                    break request;
                }
                tokio::task::yield_now().await;
            }
        }).await.expect("authenticated TCP flow never reached the egress broker");
        assert_eq!(broker_request.protocol, crate::udp_egress_broker::EgressProtocol::Tcp);
        assert_eq!(broker_request.peer_public_key, remote_public);
        assert_eq!(broker_request.destination, SocketAddr::new(
            IpAddr::V4(upstream_ip), upstream_port,
        ));
        let upstream_socket = TcpStream::connect(upstream_address).unwrap();
        upstream_socket.set_nonblocking(true).unwrap();
        broker.submit_socket_fd(
            broker_request.request_id,
            1,
            upstream_socket.into_raw_fd(),
        ).expect("broker should accept the current upstream socket");

        // The response must traverse upstream -> TCP bridge -> packet stack ->
        // peer-bound return-flow policy -> WireGuard encryption -> this peer.
        let mut received_response = Vec::new();
        timeout(Duration::from_secs(5), async {
            while !received_response.windows(b"onewifi-full-path-response".len())
                .any(|window| window == b"onewifi-full-path-response")
            {
                let packet = receive_decrypted_ipv4(
                    &mut remote, &client, gateway_address,
                    &mut encrypted_buffer, &mut plaintext_buffer,
                ).await;
                let parsed = etherparse::PacketHeaders::from_ip_slice(&packet)
                    .expect("parse decrypted upstream TCP response");
                if let Some(etherparse::TransportHeader::Tcp(header)) = parsed.transport {
                    assert_eq!(header.source_port, upstream_port);
                    assert_eq!(header.destination_port, client_port);
                    let ip_header_len = usize::from(packet[0] & 0x0f) * 4;
                    let tcp_header_len = usize::from(packet[ip_header_len + 12] >> 4) * 4;
                    received_response.extend_from_slice(
                        &packet[ip_header_len + tcp_header_len..],
                    );
                }
            }
        }).await.expect("upstream response did not return through the encrypted peer tunnel");
        assert!(received_response.windows(b"onewifi-full-path-response".len())
            .any(|window| window == b"onewifi-full-path-response"));

        // Revoke the peer while its bridged TCP connection is still open.
        // The bridge must be aborted, its upstream socket closed, and packets
        // from the removed WireGuard peer must no longer produce responses.
        revoke_tx.send(remote_public.clone()).unwrap();
        let closed_count = tokio::task::spawn_blocking(move || {
            upstream_closed_rx.recv_timeout(Duration::from_secs(3))
        }).await.unwrap().expect("revocation did not close the active upstream socket");
        assert_eq!(closed_count, 0);
        let revoked_packet = tcp_ack_packet(
            client_ip, upstream_ip, client_port, upstream_port,
            1001 + request.len() as u32,
            syn_ack_tcp.sequence_number.wrapping_add(1) + b"onewifi-full-path-response".len() as u32,
            b"after-revocation",
        );
        let encrypted_revoked_packet = encrypt_peer_packet(
            &mut remote, &revoked_packet, &mut encrypted_buffer,
        );
        client.send_to(&encrypted_revoked_packet, gateway_address).await.unwrap();
        let mut unexpected = [0u8; 65_535];
        assert!(timeout(Duration::from_millis(250), client.recv_from(&mut unexpected))
            .await.is_err(), "revoked peer must not receive return traffic");

        shutdown_tx.send(()).unwrap();
        assert!(timeout(Duration::from_secs(3), listener).await.unwrap().unwrap().is_ok());
        upstream_task.join().unwrap();
    }

}

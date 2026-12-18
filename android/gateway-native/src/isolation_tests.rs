//! Regression tests for cross-peer tunnel-address isolation.
use crate::multi_peer::{GatewayPacketResult, MultiPeerSessionRegistry};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::SocketAddr;

fn keypair(seed: u8) -> (String, String) {
    let private = StaticSecret::from([seed; 32]);
    let public = PublicKey::from(&private);
    (STANDARD.encode(private.to_bytes()), STANDARD.encode(public.as_bytes()))
}

fn establish_peer(
    registry: &mut MultiPeerSessionRegistry,
    remote_private: &str,
    gateway_public: &str,
    source: SocketAddr,
) -> Tunn {
    let private_bytes: [u8; 32] = STANDARD.decode(remote_private).unwrap().try_into().unwrap();
    let public_bytes: [u8; 32] = STANDARD.decode(gateway_public).unwrap().try_into().unwrap();
    let mut remote = Tunn::new(
        StaticSecret::from(private_bytes),
        PublicKey::from(public_bytes),
        None,
        None,
        17,
        None,
    ).unwrap();

    let mut initiation_buffer = [0u8; 256];
    let initiation = match remote.format_handshake_initiation(&mut initiation_buffer, false) {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        other => panic!("Expected handshake initiation, got {other:?}"),
    };
    let response = registry.process_datagram(source, &initiation);
    let GatewayPacketResult::SendToNetwork { packets, endpoint, .. } = response else {
        panic!("Expected gateway handshake response.");
    };
    assert_eq!(endpoint, source);
    let mut output = [0u8; 512];
    for packet in packets {
        let _ = remote.decapsulate(Some(source.ip()), &packet, &mut output);
    }
    remote
}

fn set_ipv4_header_checksum(packet: &mut [u8]) {
    assert!(packet.len() >= 20);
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
}

fn send_raw_inner(
    remote: &mut Tunn,
    registry: &mut MultiPeerSessionRegistry,
    source: SocketAddr,
    inner: &[u8],
) -> GatewayPacketResult {
    let mut encrypted_buffer = [0u8; 65_535];
    let encrypted = match remote.encapsulate(inner, &mut encrypted_buffer) {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        other => panic!("Expected encrypted peer packet, got {other:?}"),
    };
    registry.process_datagram(source, &encrypted)
}

fn send_inner(
    remote: &mut Tunn,
    registry: &mut MultiPeerSessionRegistry,
    source: SocketAddr,
    claimed_source: [u8; 4],
) -> GatewayPacketResult {
    let mut inner = vec![0u8; 28];
    inner[0] = 0x45;
    inner[2..4].copy_from_slice(&28u16.to_be_bytes());
    inner[8] = 64;
    inner[9] = 17; // UDP is an explicitly supported egress protocol.
    inner[12..16].copy_from_slice(&claimed_source);
    inner[16..20].copy_from_slice(&[1, 1, 1, 1]);
    inner[20..22].copy_from_slice(&40000u16.to_be_bytes());
    inner[22..24].copy_from_slice(&53u16.to_be_bytes());
    inner[24..26].copy_from_slice(&8u16.to_be_bytes());
    set_ipv4_header_checksum(&mut inner);
    send_raw_inner(remote, registry, source, &inner)
}

#[test]
fn one_peer_cannot_claim_another_peers_tunnel_address_or_endpoint() {
    let (gateway_private, gateway_public) = keypair(91);
    let (a_private, a_public) = keypair(92);
    let (b_private, b_public) = keypair(93);
    let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
    registry.add_peer(&a_public, "10.77.0.2").unwrap();
    registry.add_peer(&b_public, "10.77.0.3").unwrap();

    let a_endpoint = SocketAddr::from(([192, 0, 2, 21], 41001));
    let b_endpoint = SocketAddr::from(([192, 0, 2, 22], 41002));
    let mut peer_a = establish_peer(&mut registry, &a_private, &gateway_public, a_endpoint);
    let mut peer_b = establish_peer(&mut registry, &b_private, &gateway_public, b_endpoint);

    // Peer A is cryptographically valid, but its inner source must belong to A.
    assert_eq!(
        send_inner(&mut peer_a, &mut registry, a_endpoint, [10, 77, 0, 3]),
        GatewayPacketResult::Dropped
    );
    assert_eq!(registry.peer_endpoint(&a_public), None);
    assert_eq!(registry.peer_endpoint(&b_public), None);

    // Each peer can still use only its own assigned address and endpoint.
    assert!(matches!(
        send_inner(&mut peer_b, &mut registry, b_endpoint, [10, 77, 0, 3]),
        GatewayPacketResult::DecapsulatedIpv4 { .. }
    ));
    assert_eq!(registry.peer_endpoint(&b_public), Some(b_endpoint));
    assert_eq!(registry.peer_endpoint(&a_public), None);

    assert!(matches!(
        send_inner(&mut peer_a, &mut registry, a_endpoint, [10, 77, 0, 2]),
        GatewayPacketResult::DecapsulatedIpv4 { .. }
    ));
    assert_eq!(registry.peer_endpoint(&a_public), Some(a_endpoint));
    assert_eq!(registry.peer_endpoint(&b_public), Some(b_endpoint));
}

#[test]
fn malformed_decrypted_ipv4_packet_is_dropped_without_pinning_endpoint() {
    let (gateway_private, gateway_public) = keypair(101);
    let (remote_private, remote_public) = keypair(102);
    let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
    registry.add_peer(&remote_public, "10.77.0.2").unwrap();

    let source = SocketAddr::from(([192, 0, 2, 31], 42001));
    let mut remote = establish_peer(&mut registry, &remote_private, &gateway_public, source);

    let mut malformed = vec![0u8; 20];
    malformed[0] = 0x45;
    // The packet is 20 bytes long but falsely declares a 19-byte IPv4 total length.
    malformed[2..4].copy_from_slice(&19u16.to_be_bytes());
    malformed[8] = 64;
    malformed[9] = 1;
    malformed[12..16].copy_from_slice(&[10, 77, 0, 2]);
    malformed[16..20].copy_from_slice(&[1, 1, 1, 1]);

    assert_eq!(
        send_raw_inner(&mut remote, &mut registry, source, &malformed),
        GatewayPacketResult::Dropped
    );
    assert_eq!(registry.peer_endpoint(&remote_public), None);
}


#[test]
fn unsupported_ipv6_packet_is_dropped_without_pinning_endpoint() {
    let (gateway_private, gateway_public) = keypair(111);
    let (remote_private, remote_public) = keypair(112);
    let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
    registry.add_peer(&remote_public, "10.77.0.2").unwrap();

    let source = SocketAddr::from(([192, 0, 2, 41], 43001));
    let mut remote = establish_peer(&mut registry, &remote_private, &gateway_public, source);

    // A minimal IPv6 packet. This prototype provisions IPv4 peer addresses only.
    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 0x60;
    ipv6[6] = 59; // No Next Header.
    ipv6[7] = 64;
    ipv6[8] = 0xfd;
    ipv6[23] = 2;
    ipv6[24] = 0xfd;
    ipv6[39] = 1;

    assert_eq!(
        send_raw_inner(&mut remote, &mut registry, source, &ipv6),
        GatewayPacketResult::Dropped
    );
    assert_eq!(registry.peer_endpoint(&remote_public), None);
}


#[test]
fn removed_peer_cannot_reuse_stale_receiver_index_or_endpoint() {
    let (gateway_private, gateway_public) = keypair(121);
    let (peer_private, peer_public) = keypair(122);
    let (_, other_public) = keypair(123);
    let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
    registry.add_peer(&peer_public, "10.77.0.2").unwrap();
    registry.add_peer(&other_public, "10.77.0.3").unwrap();

    let endpoint = SocketAddr::from(([192, 0, 2, 51], 44001));
    let mut remote = establish_peer(&mut registry, &peer_private, &gateway_public, endpoint);
    assert!(matches!(
        send_inner(&mut remote, &mut registry, endpoint, [10, 77, 0, 2]),
        GatewayPacketResult::DecapsulatedIpv4 { .. }
    ));
    assert_eq!(registry.peer_endpoint(&peer_public), Some(endpoint));

    // Keep a valid encrypted datagram from the old session for replay testing.
    let mut inner = vec![0u8; 28];
    inner[0] = 0x45;
    inner[2..4].copy_from_slice(&28u16.to_be_bytes());
    inner[8] = 64;
    inner[9] = 17;
    inner[12..16].copy_from_slice(&[10, 77, 0, 2]);
    inner[16..20].copy_from_slice(&[1, 1, 1, 1]);
    inner[20..22].copy_from_slice(&40000u16.to_be_bytes());
    inner[22..24].copy_from_slice(&53u16.to_be_bytes());
    inner[24..26].copy_from_slice(&8u16.to_be_bytes());
    let mut encrypted_buffer = [0u8; 256];
    let stale_datagram = match remote.encapsulate(&inner, &mut encrypted_buffer) {
        TunnResult::WriteToNetwork(packet) => packet.to_vec(),
        other => panic!("Expected encrypted stale packet, got {other:?}"),
    };

    // Revocation removes the endpoint and receiver-index mapping for that peer.
    assert!(registry.remove_peer(&peer_public));
    assert_eq!(registry.peer_endpoint(&peer_public), None);
    assert_eq!(registry.peer_for_receiver_index(1 << 8), None);
    assert!(registry.contains_peer(&other_public));
    assert_eq!(registry.peer_for_receiver_index(2 << 8), Some(other_public.as_str()));

    // Re-enrolling the same public key and address must receive a fresh index.
    registry.add_peer(&peer_public, "10.77.0.2").unwrap();
    assert_eq!(registry.peer_for_receiver_index(1 << 8), None);
    assert_eq!(registry.peer_for_receiver_index(3 << 8), Some(peer_public.as_str()));
    assert_eq!(registry.peer_endpoint(&peer_public), None);
    assert!(registry.peer_owns_address(&peer_public, "10.77.0.2"));

    // A packet encrypted for the revoked session must not authenticate against
    // the newly enrolled session, even though the public key and IP are reused.
    assert_eq!(
        registry.process_datagram(endpoint, &stale_datagram),
        GatewayPacketResult::Dropped
    );
    assert_eq!(registry.peer_endpoint(&peer_public), None);
}


fn udp_inner(source: [u8; 4], source_port: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
    packet[20..22].copy_from_slice(&source_port.to_be_bytes());
    packet[22..24].copy_from_slice(&53u16.to_be_bytes());
    packet[24..26].copy_from_slice(&8u16.to_be_bytes());
    set_ipv4_header_checksum(&mut packet);
    packet
}

#[test]
fn removing_peer_revokes_its_live_flow_state_without_affecting_other_peers() {
    let (gateway_private, gateway_public) = keypair(131);
    let (a_private, a_public) = keypair(132);
    let (b_private, b_public) = keypair(133);
    let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
    registry.add_peer(&a_public, "10.77.0.2").unwrap();
    registry.add_peer(&b_public, "10.77.0.3").unwrap();

    let a_endpoint = SocketAddr::from(([192, 0, 2, 61], 45001));
    let b_endpoint = SocketAddr::from(([192, 0, 2, 62], 45002));
    let mut peer_a = establish_peer(&mut registry, &a_private, &gateway_public, a_endpoint);
    let mut peer_b = establish_peer(&mut registry, &b_private, &gateway_public, b_endpoint);

    assert!(matches!(
        send_raw_inner(&mut peer_a, &mut registry, a_endpoint, &udp_inner([10, 77, 0, 2], 51001)),
        GatewayPacketResult::DecapsulatedIpv4 { .. }
    ));
    assert!(matches!(
        send_raw_inner(&mut peer_b, &mut registry, b_endpoint, &udp_inner([10, 77, 0, 3], 51002)),
        GatewayPacketResult::DecapsulatedIpv4 { .. }
    ));
    assert_eq!(registry.flow_count(), 2);

    assert!(registry.remove_peer(&a_public));
    assert_eq!(registry.flow_count(), 1);
    assert!(registry.contains_peer(&b_public));
    assert_eq!(
        send_raw_inner(&mut peer_b, &mut registry, b_endpoint, &udp_inner([10, 77, 0, 3], 51002)),
        GatewayPacketResult::DecapsulatedIpv4 {
            peer_public_key: b_public.clone(),
            packet: udp_inner([10, 77, 0, 3], 51002),
            destination: "1.1.1.1".parse().unwrap(),
        }
    );
    assert_eq!(registry.flow_count(), 1);
}


/// Exercises one authenticated UDP flow across WireGuard decapsulation,
/// the isolated userspace stack, and authenticated return encapsulation.
/// No real internet socket or NAT is involved in this deterministic test.
#[tokio::test]
async fn authenticated_wireguard_udp_flow_round_trips_through_userspace_stack() {
    use etherparse::PacketBuilder;
    use futures::{SinkExt, StreamExt};
    use netstack_smoltcp::StackBuilder;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    let (gateway_private, gateway_public) = keypair(151);
    let (remote_private, remote_public) = keypair(152);
    let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
    registry.add_peer(&remote_public, "10.77.0.2").unwrap();

    let endpoint = SocketAddr::from(([192, 0, 2, 71], 46001));
    let mut remote = establish_peer(&mut registry, &remote_private, &gateway_public, endpoint);

    let peer_ip = Ipv4Addr::new(10, 77, 0, 2);
    let server_ip = Ipv4Addr::new(1, 1, 1, 1);
    let request = b"onewifi-request";
    let builder = PacketBuilder::ipv4(peer_ip.octets(), server_ip.octets(), 64)
        .udp(41000, 53);
    let mut outbound = Vec::with_capacity(builder.size(request.len()));
    builder.write(&mut outbound, request).unwrap();

    let accepted = send_raw_inner(&mut remote, &mut registry, endpoint, &outbound);
    let GatewayPacketResult::DecapsulatedIpv4 { peer_public_key, packet, destination } = accepted else {
        panic!("Expected authenticated IPv4 packet from the registered peer.");
    };
    assert_eq!(peer_public_key, remote_public, "authenticated owner must accompany the decapsulated packet");
    assert_eq!(destination, server_ip);

    let (stack, runner, udp, _tcp) = StackBuilder::default()
        .stack_buffer_size(8)
        .udp_buffer_size(8)
        .enable_udp(true)
        .enable_tcp(false)
        .build()
        .expect("build isolated UDP stack");
    assert!(runner.is_none(), "UDP-only mode must not require a TCP runner");

    let (mut stack_sink, mut stack_stream) = stack.split();
    let (udp_read, mut udp_write) = udp.expect("UDP socket").split();
    stack_sink.send(packet).await.expect("inject authenticated IP packet");

    let (datagram, _udp_read) = tokio::time::timeout(
        Duration::from_secs(2),
        udp_read.into_future(),
    ).await.expect("userspace stack did not extract UDP");
    let (payload, local, remote_addr) = datagram.expect("UDP datagram");
    assert_eq!(payload, request);
    assert_eq!(local, SocketAddr::new(IpAddr::V4(peer_ip), 41000));
    assert_eq!(remote_addr, SocketAddr::new(IpAddr::V4(server_ip), 53));

    let response = b"onewifi-response";
    udp_write.send((
        response.to_vec(),
        remote_addr,
        local,
    )).await.expect("inject synthetic UDP reply");

    let returned_ip_packet = tokio::time::timeout(
        Duration::from_secs(2),
        stack_stream.next(),
    ).await.expect("userspace stack did not emit the UDP reply")
        .expect("stack output stream closed")
        .expect("valid IP reply packet");

    let (reply_endpoint, encrypted_reply) = registry
        .encapsulate_return_packet(&returned_ip_packet)
        .expect("only the flow-owning authenticated peer may receive the reply");
    assert_eq!(reply_endpoint, endpoint);

    let mut decrypted = vec![0u8; 65_535];
    match remote.decapsulate(Some(endpoint.ip()), &encrypted_reply, &mut decrypted) {
        TunnResult::WriteToTunnelV4(packet, _) => {
            assert_eq!(packet, returned_ip_packet);
        }
        other => panic!("Expected encrypted UDP reply for the remote peer, got {other:?}"),
    }

    assert!(registry.remove_peer(&remote_public));
    assert!(
        registry.encapsulate_return_packet(&returned_ip_packet).is_err(),
        "a revoked peer must not receive a late return packet"
    );
}


/// Joins the authenticated WireGuard ingress, production UDP socket broker,
/// real local UDP exchange, reverse-flow ownership, and encrypted peer reply.
/// The loopback server is deterministic and does not claim internet/NAT reachability.
#[tokio::test]
async fn authenticated_wireguard_udp_egress_returns_real_socket_reply_to_the_same_peer() {
    use crate::udp_egress_broker::UdpEgressBroker;
    use crate::udp_listener::perform_udp_egress;
    use etherparse::PacketBuilder;
    use std::os::fd::IntoRawFd;
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use tokio::time::{timeout, Duration};

    let (gateway_private, gateway_public) = keypair(161);
    let (remote_private, remote_public) = keypair(162);
    let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
    registry.add_peer(&remote_public, "10.77.0.2").unwrap();

    let mut server = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server_address = server.local_addr().unwrap();
    let endpoint = SocketAddr::from(([192, 0, 2, 81], 47001));
    let mut remote = establish_peer(&mut registry, &remote_private, &gateway_public, endpoint);

    let peer_ip = std::net::Ipv4Addr::new(10, 77, 0, 2);
    let payload = b"authenticated-onewifi-egress-request";
    // Use a globally routable destination in the authenticated packet so the
    // production egress policy remains enabled. The test broker receives a
    // connected loopback fixture socket below; no public network is contacted.
    let egress_destination = std::net::Ipv4Addr::new(192, 0, 1, 1);
    let builder = PacketBuilder::ipv4(peer_ip.octets(), egress_destination.octets(), 64)
        .udp(41000, server_address.port());
    let mut outbound = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut outbound, payload).unwrap();

    let accepted = send_raw_inner(&mut remote, &mut registry, endpoint, &outbound);
    let crate::multi_peer::GatewayPacketResult::DecapsulatedIpv4 {
        peer_public_key, packet, destination,
    } = accepted else {
        panic!("WireGuard-authenticated UDP request was not admitted");
    };
    assert_eq!(peer_public_key, remote_public);
    assert_eq!(destination, egress_destination);
    assert_eq!(registry.flow_count(), 1);

    let broker = Arc::new(UdpEgressBroker::new(42));
    let egress = {
        let broker = Arc::clone(&broker);
        let peer = remote_public.clone();
        tokio::spawn(async move {
            perform_udp_egress(
                broker,
                peer,
                7001,
                egress_destination,
                server_address.port(),
                peer_ip,
                41000,
                payload.to_vec(),
            ).await
        })
    };

    let request = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(request) = broker.poll_request() {
                break request;
            }
            tokio::task::yield_now().await;
        }
    }).await.expect("production egress broker did not publish the socket request");
    assert_eq!(request.peer_public_key, remote_public);
    assert_eq!(request.destination, SocketAddr::new(egress_destination.into(), server_address.port()));

    // This is the same ownership handoff boundary used by the Android worker:
    // a connected UDP descriptor is transferred to the native broker.
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.connect(server_address).unwrap();
    socket.set_nonblocking(true).unwrap();
    broker.submit_socket_fd(request.request_id, 42, socket.into_raw_fd()).unwrap();

    let mut received = [0u8; 256];
    let (length, client) = timeout(Duration::from_secs(2), server.recv_from(&mut received))
        .await.expect("local UDP server did not receive egress payload").unwrap();
    assert_eq!(&received[..length], payload);
    server.send_to(b"real-local-udp-response", client).await.unwrap();

    let returned_packet = timeout(Duration::from_secs(3), egress)
        .await.expect("production UDP egress did not return").unwrap()
        .expect("production UDP egress rejected the socket response");
    let (reply_endpoint, encrypted_reply) = registry
        .encapsulate_return_packet(&returned_packet)
        .expect("only the authenticated flow owner may receive the real socket response");
    assert_eq!(reply_endpoint, endpoint);

    let mut decrypted = vec![0u8; 65_535];
    match remote.decapsulate(Some(endpoint.ip()), &encrypted_reply, &mut decrypted) {
        TunnResult::WriteToTunnelV4(reply, _) => {
            let headers = etherparse::PacketHeaders::from_ip_slice(reply).unwrap();
            match headers.transport.unwrap() {
                etherparse::TransportHeader::Udp(header) => {
                    assert_eq!(header.source_port, server_address.port());
                    assert_eq!(header.destination_port, 41000);
                }
                _ => panic!("expected UDP response"),
            }
            assert_eq!(&reply[28..], b"real-local-udp-response");
        }
        other => panic!("Expected encrypted response for the initiating peer, got {other:?}"),
    }
}


/// Exercises the authenticated WireGuard TCP path through smoltcp, the native
/// TCP socket broker, a real loopback TCP server, and encrypted return traffic.
/// This is a deterministic local socket test, not proof of public internet access.
#[tokio::test]
async fn authenticated_wireguard_tcp_egress_bridges_real_socket_and_encrypts_reply() {
    use crate::udp_egress_broker::{EgressProtocol, UdpEgressBroker};
    use crate::udp_listener::perform_tcp_egress;
    use etherparse::{PacketBuilder, PacketHeaders, TransportHeader};
    use futures::{SinkExt, StreamExt};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::fd::IntoRawFd;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{timeout, Duration};

    let (gateway_private, gateway_public) = keypair(171);
    let (remote_private, remote_public) = keypair(172);
    let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
    registry.add_peer(&remote_public, "10.77.0.2").unwrap();
    let endpoint = SocketAddr::from(([192, 0, 2, 91], 48001));
    let mut remote = establish_peer(&mut registry, &remote_private, &gateway_public, endpoint);

    let (stack, runner, _udp, tcp_listener) = netstack_smoltcp::StackBuilder::default()
        .stack_buffer_size(16)
        .tcp_buffer_size(16)
        .tcp_recv_buffer_size(4096)
        .tcp_send_buffer_size(4096)
        .enable_udp(false)
        .enable_tcp(true)
        .build().expect("build bounded TCP stack");
    tokio::spawn(runner.expect("TCP runner"));
    let (mut stack_sink, mut stack_stream) = stack.split();
    let mut tcp_listener = tcp_listener.expect("TCP listener");

    let peer_ip = Ipv4Addr::new(10, 77, 0, 2);
    let server_ip = Ipv4Addr::new(1, 1, 1, 1);
    let peer_port = 42001;
    let server_port = 8081;
    let peer_isn = 3000u32;

    let make_tcp_packet = |sequence: u32, acknowledgment: Option<u32>, syn: bool,
                           fin: bool, payload: &[u8]| {
        let mut builder = PacketBuilder::ipv4(peer_ip.octets(), server_ip.octets(), 64)
            .tcp(peer_port, server_port, sequence, 4096);
        if syn { builder = builder.syn(); }
        if let Some(ack) = acknowledgment { builder = builder.ack(ack); }
        if fin { builder = builder.fin(); }
        if !payload.is_empty() { builder = builder.psh(); }
        let mut packet = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut packet, payload).expect("build peer TCP packet");
        packet
    };

    let syn = make_tcp_packet(peer_isn, None, true, false, &[]);
    let accepted = send_raw_inner(&mut remote, &mut registry, endpoint, &syn);
    let GatewayPacketResult::DecapsulatedIpv4 { packet, .. } = accepted else {
        panic!("authenticated TCP SYN was not admitted");
    };
    stack_sink.send(packet).await.expect("inject authenticated SYN");

    let syn_ack = timeout(Duration::from_secs(2), stack_stream.next())
        .await.expect("TCP SYN-ACK timed out")
        .expect("TCP stack output closed").expect("valid SYN-ACK");
    let parsed = PacketHeaders::from_ip_slice(&syn_ack).unwrap();
    let server_isn = match parsed.transport.unwrap() {
        TransportHeader::Tcp(header) => {
            assert!(header.syn && header.ack, "expected SYN-ACK");
            header.sequence_number
        }
        _ => panic!("expected TCP SYN-ACK header"),
    };
    let (reply_endpoint, encrypted_syn_ack) = registry
        .encapsulate_return_packet(&syn_ack)
        .expect("SYN-ACK must return to the authenticated flow owner");
    assert_eq!(reply_endpoint, endpoint);
    let mut decrypted = vec![0u8; 65_535];
    assert!(matches!(
        remote.decapsulate(Some(endpoint.ip()), &encrypted_syn_ack, &mut decrypted),
        TunnResult::WriteToTunnelV4(_, _)
    ));

    let ack = make_tcp_packet(peer_isn + 1, Some(server_isn + 1), false, false, &[]);
    let accepted = send_raw_inner(&mut remote, &mut registry, endpoint, &ack);
    let GatewayPacketResult::DecapsulatedIpv4 { packet, .. } = accepted else {
        panic!("authenticated TCP ACK was not admitted");
    };
    stack_sink.send(packet).await.expect("inject authenticated ACK");

    let (client, local, logical_remote) = timeout(Duration::from_secs(2), tcp_listener.next())
        .await.expect("TCP listener did not accept peer")
        .expect("TCP listener stream ended");
    assert_eq!(local, SocketAddr::new(IpAddr::V4(peer_ip), peer_port));
    assert_eq!(logical_remote, SocketAddr::new(IpAddr::V4(server_ip), server_port));

    let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let upstream_address = upstream_listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let mut request = vec![0u8; b"onewifi-authenticated-tcp".len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"onewifi-authenticated-tcp");
        stream.write_all(b"onewifi-tcp-response").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let broker = Arc::new(UdpEgressBroker::new(42));
    let bridge_task = {
        let broker = Arc::clone(&broker);
        let peer = remote_public.clone();
        tokio::spawn(async move {
            perform_tcp_egress(
                broker, peer, 8001, upstream_address, client,
            ).await
        })
    };

    let request = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(request) = broker.poll_request() { break request; }
            tokio::task::yield_now().await;
        }
    }).await.expect("TCP egress request was not queued");
    assert_eq!(request.protocol, EgressProtocol::Tcp);
    assert_eq!(request.peer_public_key, remote_public);
    assert_eq!(request.destination, upstream_address);

    // Simulate the Android worker connecting on the selected physical network,
    // then transfer the connected descriptor through the real native broker.
    let upstream_socket = std::net::TcpStream::connect(upstream_address).unwrap();
    upstream_socket.set_nonblocking(true).unwrap();
    broker.submit_socket_fd(request.request_id, 42, upstream_socket.into_raw_fd()).unwrap();

    let payload = b"onewifi-authenticated-tcp";
    let data = make_tcp_packet(peer_isn + 1, Some(server_isn + 1), false, false, payload);
    let accepted = send_raw_inner(&mut remote, &mut registry, endpoint, &data);
    let GatewayPacketResult::DecapsulatedIpv4 { packet, .. } = accepted else {
        panic!("authenticated TCP payload was not admitted");
    };
    stack_sink.send(packet).await.expect("inject authenticated TCP payload");

    let returned_packet = timeout(Duration::from_secs(4), async {
        loop {
            let packet = stack_stream.next().await
                .expect("TCP stack output stream closed")
                .expect("valid TCP output packet");
            let parsed = PacketHeaders::from_ip_slice(&packet).expect("parse TCP output");
            if let Some(TransportHeader::Tcp(header)) = parsed.transport {
                if header.source_port == server_port && header.destination_port == peer_port
                    && matches!(parsed.payload, etherparse::PayloadSlice::Tcp(body)
                        if body == b"onewifi-tcp-response")
                {
                    break packet;
                }
            }
        }
    }).await.expect("real TCP socket response did not reach the peer flow");

    let (reply_endpoint, encrypted_reply) = registry
        .encapsulate_return_packet(&returned_packet)
        .expect("only the initiating peer may receive the TCP response");
    assert_eq!(reply_endpoint, endpoint);
    let mut decrypted_reply = vec![0u8; 65_535];
    match remote.decapsulate(Some(endpoint.ip()), &encrypted_reply, &mut decrypted_reply) {
        TunnResult::WriteToTunnelV4(reply, _) => {
            let parsed = PacketHeaders::from_ip_slice(reply).expect("parse decrypted TCP reply");
            match parsed.transport.unwrap() {
                TransportHeader::Tcp(header) => {
                    assert_eq!(header.source_port, server_port);
                    assert_eq!(header.destination_port, peer_port);
                }
                _ => panic!("expected TCP response"),
            }
            assert!(matches!(
                parsed.payload,
                etherparse::PayloadSlice::Tcp(body) if body == b"onewifi-tcp-response"
            ));
        }
        other => panic!("Expected encrypted TCP response for authenticated peer, got {other:?}"),
    }

    server_task.await.expect("local TCP server completed");
    bridge_task.abort();
}

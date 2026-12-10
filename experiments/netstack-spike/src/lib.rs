//! Isolated compile/API and packet-path probe for candidate user-space stacks.
//! This crate is not linked into the Android app or production gateway.

pub mod flow_dispatch;
pub mod stack_ingress;
pub mod ipv4_ingress;
pub mod flow_registry;
pub mod tcp_admission;
pub mod udp_egress;
pub mod tcp_egress;

pub fn build_tcp_udp_stack() -> std::io::Result<()> {
    let (_stack, runner, udp, tcp) = netstack_smoltcp::StackBuilder::default()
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

    if runner.is_none() || udp.is_none() || tcp.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "candidate did not create the requested TCP/UDP interfaces",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;
    use futures::{SinkExt, StreamExt};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    const MAX_DIRECT_TCP_SOCKETS: usize = 4;
    const MAX_TCP_SOCKETS_PER_PEER: usize = 2;
    const DIRECT_TCP_RX_BYTES: usize = 1024;
    const DIRECT_TCP_TX_BYTES: usize = 1024;
    const MAX_DIRECT_TCP_BUFFER_BYTES: usize =
        MAX_DIRECT_TCP_SOCKETS * (DIRECT_TCP_RX_BYTES + DIRECT_TCP_TX_BYTES);

    fn try_add_direct_tcp_socket_for_peer<'a>(
        sockets: &mut smoltcp::iface::SocketSet<'a>,
        owners: &mut Vec<(smoltcp::iface::SocketHandle, String)>,
        peer_id: &str,
    ) -> Option<smoltcp::iface::SocketHandle> {
        use smoltcp::iface::SocketHandle;
        use smoltcp::socket::tcp;

        let peer_count = owners.iter().filter(|(_, owner)| owner == peer_id).count();
        if peer_count >= MAX_TCP_SOCKETS_PER_PEER
            || sockets.iter().count() >= MAX_DIRECT_TCP_SOCKETS
        {
            return None;
        }

        let rx = tcp::SocketBuffer::new(vec![0; DIRECT_TCP_RX_BYTES]);
        let tx = tcp::SocketBuffer::new(vec![0; DIRECT_TCP_TX_BYTES]);
        let handle: SocketHandle = sockets.add(tcp::Socket::new(rx, tx));
        owners.push((handle, peer_id.to_owned()));
        Some(handle)
    }

    fn remove_direct_tcp_socket<'a>(
        sockets: &mut smoltcp::iface::SocketSet<'a>,
        owners: &mut Vec<(smoltcp::iface::SocketHandle, String)>,
        handle: smoltcp::iface::SocketHandle,
    ) {
        drop(sockets.remove(handle));
        owners.retain(|(owned_handle, _)| *owned_handle != handle);
    }

    fn udp_ipv4_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let builder = PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
            .udp(src_port, dst_port);
        let mut packet = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut packet, payload).expect("build UDP packet");
        packet
    }

    #[test]
    fn candidate_builds_bounded_tcp_udp_stack() {
        build_tcp_udp_stack().expect("candidate TCP/UDP stack should initialize");
    }

    #[test]
    fn candidate_rejects_icmp_without_tcp_runner() {
        let result = netstack_smoltcp::StackBuilder::default()
            .enable_icmp(true)
            .enable_tcp(false)
            .build();
        assert!(result.is_err(), "ICMP without TCP runner must be rejected");
    }

    #[test]
    fn direct_smoltcp_tcp_sockets_enforce_global_peer_and_memory_limits() {
        use smoltcp::iface::{SocketSet, SocketStorage};

        let mut storage: [SocketStorage<'_>; MAX_DIRECT_TCP_SOCKETS] =
            std::array::from_fn(|_| SocketStorage::EMPTY);
        let mut sockets = SocketSet::new(&mut storage[..]);
        let mut owners = Vec::with_capacity(MAX_DIRECT_TCP_SOCKETS);

        let peer_a_first = try_add_direct_tcp_socket_for_peer(
            &mut sockets, &mut owners, "peer-a",
        ).expect("peer A first socket should be admitted");
        let _peer_a_second = try_add_direct_tcp_socket_for_peer(
            &mut sockets, &mut owners, "peer-a",
        ).expect("peer A second socket should be admitted");
        assert!(
            try_add_direct_tcp_socket_for_peer(&mut sockets, &mut owners, "peer-a").is_none(),
            "peer A must not exceed its per-peer socket limit"
        );

        try_add_direct_tcp_socket_for_peer(&mut sockets, &mut owners, "peer-b")
            .expect("peer B first socket should be admitted");
        try_add_direct_tcp_socket_for_peer(&mut sockets, &mut owners, "peer-b")
            .expect("peer B second socket should be admitted");

        assert_eq!(sockets.iter().count(), MAX_DIRECT_TCP_SOCKETS);
        assert_eq!(owners.len(), MAX_DIRECT_TCP_SOCKETS);
        assert!(
            try_add_direct_tcp_socket_for_peer(&mut sockets, &mut owners, "peer-c").is_none(),
            "global socket limit must reject a fifth socket"
        );
        assert_eq!(MAX_DIRECT_TCP_BUFFER_BYTES, 8192);

        remove_direct_tcp_socket(&mut sockets, &mut owners, peer_a_first);
        assert_eq!(sockets.iter().count(), MAX_DIRECT_TCP_SOCKETS - 1);
        assert_eq!(owners.iter().filter(|(_, id)| id == "peer-a").count(), 1);
        try_add_direct_tcp_socket_for_peer(&mut sockets, &mut owners, "peer-a")
            .expect("peer A should reuse the released slot");
        assert_eq!(sockets.iter().count(), MAX_DIRECT_TCP_SOCKETS);
        assert_eq!(owners.len(), MAX_DIRECT_TCP_SOCKETS);
    }

    #[tokio::test]
    async fn udp_packet_is_extracted_and_response_is_emitted_as_ip_packet() {
        let (stack, runner, udp, _tcp) = netstack_smoltcp::StackBuilder::default()
            .stack_buffer_size(8)
            .udp_buffer_size(8)
            .enable_udp(true)
            .enable_tcp(false)
            .build()
            .expect("build UDP-only candidate");
        assert!(runner.is_none(), "UDP-only mode should not need TCP runner");

        let (mut stack_sink, mut stack_stream) = stack.split();
        let (mut udp_read, mut udp_write) = udp.expect("UDP interface").split();

        let peer = Ipv4Addr::new(10, 77, 0, 2);
        let server = Ipv4Addr::new(1, 1, 1, 1);
        let request = b"onewifi-udp-probe";
        let packet = udp_ipv4_packet(peer, server, 41000, 53, request);

        stack_sink.send(packet).await.expect("inject outbound IP packet");
        let datagram = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            udp_read.next(),
        )
        .await
        .expect("UDP extraction timed out");
        let (payload, local, remote) = datagram.expect("UDP datagram should be extracted");

        assert_eq!(payload, request);
        assert_eq!(local, SocketAddr::new(IpAddr::V4(peer), 41000));
        assert_eq!(remote, SocketAddr::new(IpAddr::V4(server), 53));

        let response = b"onewifi-udp-response";
        udp_write
            .send((
                response.to_vec(),
                SocketAddr::new(IpAddr::V4(server), 53),
                SocketAddr::new(IpAddr::V4(peer), 41000),
            ))
            .await
            .expect("inject UDP response into stack");

        let emitted = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stack_stream.next(),
        )
        .await
        .expect("IP packet emission timed out")
        .expect("stack stream closed")
        .expect("valid emitted IP packet");

        let parsed = etherparse::PacketHeaders::from_ip_slice(&emitted)
            .expect("emitted response should be a valid IP packet");
        let udp_header = parsed.transport.expect("UDP transport header");
        let udp_header = match udp_header {
            etherparse::TransportHeader::Udp(header) => header,
            _ => panic!("expected UDP response"),
        };
        assert_eq!(udp_header.source_port, 53);
        assert_eq!(udp_header.destination_port, 41000);
        assert!(
            matches!(parsed.payload, etherparse::PayloadSlice::Udp(payload) if payload == response),
            "emitted UDP payload must match the response bytes"
        );
    }

    #[tokio::test]
    async fn udp_stack_flow_uses_a_real_bound_socket_and_returns_reply_to_peer() {
        use tokio::net::UdpSocket;
        use std::time::Duration;

        let (stack, _runner, udp, _tcp) = netstack_smoltcp::StackBuilder::default()
            .stack_buffer_size(8)
            .udp_buffer_size(8)
            .enable_udp(true)
            .enable_tcp(false)
            .build()
            .expect("build UDP-only candidate");
        let (mut stack_sink, mut stack_stream) = stack.split();
        let (udp_read, mut udp_write) = udp.expect("UDP interface").split();

        // A local echo server stands in for a deterministic upstream UDP service.
        // The egress socket is a distinct socket, as it will be when Android
        // supplies a Wi-Fi-bound descriptor to the gateway.
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buffer = [0u8; 256];
            let (length, source) = upstream.recv_from(&mut buffer).await.unwrap();
            upstream.send_to(&buffer[..length], source).await.unwrap();
        });
        let egress = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        let peer_ip = Ipv4Addr::new(10, 77, 0, 2);
        let logical_server_ip = Ipv4Addr::new(1, 1, 1, 1);
        let peer_socket = SocketAddr::new(IpAddr::V4(peer_ip), 41000);
        let logical_server = SocketAddr::new(IpAddr::V4(logical_server_ip), 53);
        let request = b"onewifi-real-udp-egress";
        let packet = udp_ipv4_packet(peer_ip, logical_server_ip, 41000, 53, request);
        stack_sink.send(packet).await.expect("inject peer IP packet");

        let (datagram, _udp_read) = tokio::time::timeout(
            Duration::from_secs(2),
            udp_read.into_future(),
        ).await.expect("stack did not extract peer UDP datagram");
        let (payload, local, remote) = datagram.expect("valid extracted datagram");
        assert_eq!(payload, request);
        assert_eq!(local, peer_socket);
        assert_eq!(remote, logical_server);

        let response = crate::udp_egress::exchange_udp_datagram(
            &egress,
            upstream_address,
            &payload,
            Duration::from_secs(2),
        )
        .await
        .expect("bounded egress helper should return only the matching upstream reply");
        upstream_task.await.unwrap();

        udp_write.send((response.clone(), remote, local)).await
            .expect("inject upstream response for the owning peer");

        let reply_packet = tokio::time::timeout(
            Duration::from_secs(2),
            stack_stream.next(),
        ).await.expect("stack did not emit peer reply")
            .expect("stack output stream closed")
            .expect("valid emitted IPv4 packet");
        let parsed = etherparse::PacketHeaders::from_ip_slice(&reply_packet)
            .expect("reply must be a valid IP packet");
        assert!(parsed.net.is_some(), "reply must contain an IP header");

        let udp_header = match parsed.transport.expect("UDP response header") {
            etherparse::TransportHeader::Udp(header) => header,
            _ => panic!("expected UDP response"),
        };
        assert_eq!(udp_header.source_port, 53);
        assert_eq!(udp_header.destination_port, 41000);
        assert!(matches!(parsed.payload, etherparse::PayloadSlice::Udp(body) if body == response.as_slice()));
    }


    fn tcp_ipv4_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        sequence: u32,
        acknowledgment: Option<u32>,
        syn: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut builder = PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
            .tcp(src_port, dst_port, sequence, 4096);
        if syn {
            builder = builder.syn();
        }
        if let Some(ack) = acknowledgment {
            builder = builder.ack(ack);
        }
        if !payload.is_empty() {
            builder = builder.psh();
        }
        let mut packet = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut packet, payload).expect("build TCP packet");
        packet
    }

    #[tokio::test]
    async fn tcp_stack_flow_uses_a_real_socket_and_returns_reply_to_peer() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream};

        let (stack, runner, _udp, tcp_listener) = netstack_smoltcp::StackBuilder::default()
            .stack_buffer_size(16)
            .tcp_buffer_size(16)
            .tcp_recv_buffer_size(4096)
            .tcp_send_buffer_size(4096)
            .enable_udp(false)
            .enable_tcp(true)
            .build()
            .expect("build bounded TCP candidate");
        tokio::spawn(runner.expect("TCP runner"));

        let (mut stack_sink, mut stack_stream) = stack.split();
        let mut tcp_listener = tcp_listener.expect("TCP listener");
        let peer_ip = Ipv4Addr::new(10, 77, 0, 2);
        let logical_server_ip = Ipv4Addr::new(1, 1, 1, 1);
        let peer_port = 42000;
        let server_port = 8080;
        let peer_isn = 1000;

        stack_sink.send(tcp_ipv4_packet(
            peer_ip, logical_server_ip, peer_port, server_port,
            peer_isn, None, true, &[],
        )).await.expect("inject peer SYN");

        let syn_ack = tokio::time::timeout(Duration::from_secs(2), stack_stream.next())
            .await.expect("TCP SYN-ACK timed out")
            .expect("stack output closed")
            .expect("valid SYN-ACK packet");
        let parsed = etherparse::PacketHeaders::from_ip_slice(&syn_ack)
            .expect("parse SYN-ACK");
        let server_isn = match parsed.transport.expect("TCP transport") {
            etherparse::TransportHeader::Tcp(header) => {
                assert!(header.syn && header.ack, "expected SYN-ACK flags");
                header.sequence_number
            }
            _ => panic!("expected TCP SYN-ACK"),
        };

        stack_sink.send(tcp_ipv4_packet(
            peer_ip, logical_server_ip, peer_port, server_port,
            peer_isn + 1, Some(server_isn + 1), false, &[],
        )).await.expect("inject peer handshake ACK");

        let (mut peer_stream, local, remote) = tokio::time::timeout(
            Duration::from_secs(2), tcp_listener.next(),
        ).await.expect("TCP listener did not accept peer")
            .expect("TCP listener stream ended");
        assert_eq!(local, SocketAddr::new(IpAddr::V4(peer_ip), peer_port));
        assert_eq!(remote, SocketAddr::new(IpAddr::V4(logical_server_ip), server_port));

        let upstream = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            let mut request = [0u8; 64];
            socket.read_exact(&mut request[..b"onewifi-tcp-egress".len()]).await.unwrap();
            socket.write_all(&request[..b"onewifi-tcp-egress".len()]).await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let egress = TokioTcpStream::connect(upstream_address).await
            .expect("connect through independent TCP egress socket");
        let bridge_limits = crate::tcp_egress::TcpEgressLimits {
            max_bytes_per_direction: 1024,
            idle_timeout: Duration::from_secs(2),
        };
        let bridge_task = tokio::spawn(async move {
            crate::tcp_egress::bridge_tcp_streams(peer_stream, egress, bridge_limits).await
        });

        let request = b"onewifi-tcp-egress";
        stack_sink.send(tcp_ipv4_packet(
            peer_ip, logical_server_ip, peer_port, server_port,
            peer_isn + 1, Some(server_isn + 1), false, request,
        )).await.expect("inject peer TCP payload");

        let reply_packet = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let packet = stack_stream.next().await
                    .expect("TCP stack output stream closed")
                    .expect("valid emitted TCP packet");
                let parsed = etherparse::PacketHeaders::from_ip_slice(&packet)
                    .expect("parse emitted TCP packet");
                if let Some(etherparse::TransportHeader::Tcp(header)) = parsed.transport {
                    if header.source_port == server_port
                        && header.destination_port == peer_port
                        && matches!(parsed.payload, etherparse::PayloadSlice::Tcp(body) if body == request)
                    {
                        break packet;
                    }
                }
            }
        }).await.expect("bounded TCP egress response did not reach owning peer");

        let parsed = etherparse::PacketHeaders::from_ip_slice(&reply_packet)
            .expect("parse emitted TCP reply");
        match parsed.transport.expect("TCP response header") {
            etherparse::TransportHeader::Tcp(header) => {
                assert_eq!(header.source_port, server_port);
                assert_eq!(header.destination_port, peer_port);
            }
            _ => panic!("expected emitted TCP response"),
        }
        assert!(matches!(
            parsed.payload,
            etherparse::PayloadSlice::Tcp(body) if body == request
        ));

        upstream_task.await.expect("upstream echo task");
        // The remote peer has not sent FIN, so the client-to-upstream half is
        // still open. Stop the test bridge after verifying the returned data.
        bridge_task.abort();
    }



    #[tokio::test]
    async fn dns_query_uses_udp_egress_and_returns_a_dns_answer_to_peer() {
        use std::time::Duration;
        use tokio::net::UdpSocket;

        let (stack, _runner, udp, _tcp) = netstack_smoltcp::StackBuilder::default()
            .stack_buffer_size(8)
            .udp_buffer_size(8)
            .enable_udp(true)
            .enable_tcp(false)
            .build()
            .expect("build DNS UDP candidate");
        let (mut stack_sink, mut stack_stream) = stack.split();
        let (udp_read, mut udp_write) = udp.expect("UDP interface").split();

        // Deterministic DNS fixture: example.com A -> 93.184.216.34.
        // This validates DNS-shaped transport, not recursive DNS service.
        let dns_upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dns_address = dns_upstream.local_addr().unwrap();
        let dns_task = tokio::spawn(async move {
            let mut query = [0u8; 512];
            let (length, source) = dns_upstream.recv_from(&mut query).await.unwrap();
            assert!(length >= 12, "DNS header must be present");
            assert_eq!(&query[0..2], &[0x12, 0x34], "DNS transaction ID");
            assert_eq!(&query[4..6], &[0, 1], "one DNS question");
            assert!(query[12..length].windows(13).any(|w| w == [
                0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
                0x03, b'c', b'o', b'm', 0x00,
            ]), "query must ask for example.com");

            let mut response = query[..length].to_vec();
            response[2..4].copy_from_slice(&[0x81, 0x80]);
            response[6..8].copy_from_slice(&[0, 1]);
            response.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
                93, 184, 216, 34,
            ]);
            dns_upstream.send_to(&response, source).await.unwrap();
        });
        let egress = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        let peer_ip = Ipv4Addr::new(10, 77, 0, 2);
        let resolver_ip = Ipv4Addr::new(1, 1, 1, 1);
        let peer = SocketAddr::new(IpAddr::V4(peer_ip), 53000);
        let resolver = SocketAddr::new(IpAddr::V4(resolver_ip), 53);
        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        let packet = udp_ipv4_packet(peer_ip, resolver_ip, 53000, 53, &query);
        stack_sink.send(packet).await.expect("inject DNS query packet");

        let (datagram, _udp_read) = tokio::time::timeout(
            Duration::from_secs(2), udp_read.into_future(),
        ).await.expect("DNS query was not extracted");
        let (payload, local, remote) = datagram.expect("valid DNS datagram");
        assert_eq!(payload, query);
        assert_eq!(local, peer);
        assert_eq!(remote, resolver);

        let response = crate::udp_egress::exchange_udp_datagram(
            &egress,
            dns_address,
            &payload,
            Duration::from_secs(2),
        )
        .await
        .expect("bounded egress helper should return the DNS reply from the configured resolver");
        dns_task.await.expect("DNS fixture task");

        let response = response.as_slice();
        assert_eq!(&response[0..2], &[0x12, 0x34], "response transaction ID");
        assert_eq!(&response[2..4], &[0x81, 0x80], "successful DNS response flags");
        assert_eq!(&response[6..8], &[0, 1], "one DNS answer");
        assert!(response.ends_with(&[93, 184, 216, 34]), "expected A record address");

        udp_write.send((response.to_vec(), remote, local)).await
            .expect("return DNS response to original peer flow");
        let reply = tokio::time::timeout(Duration::from_secs(2), stack_stream.next())
            .await.expect("DNS reply IP packet timed out")
            .expect("stack output stream closed")
            .expect("valid DNS reply IP packet");
        let parsed = etherparse::PacketHeaders::from_ip_slice(&reply)
            .expect("parse DNS reply packet");
        let udp_header = match parsed.transport.expect("DNS UDP header") {
            etherparse::TransportHeader::Udp(header) => header,
            _ => panic!("expected UDP DNS response"),
        };
        assert_eq!(udp_header.source_port, 53);
        assert_eq!(udp_header.destination_port, 53000);
        assert!(matches!(
            parsed.payload,
            etherparse::PayloadSlice::Udp(body) if body == response
        ));
    }



    #[tokio::test]
    async fn only_authenticated_validated_peer_packets_reach_the_userspace_stack() {
        use std::time::Duration;
        use crate::flow_dispatch::FlowDispatcher;

        let (stack, _runner, udp, _tcp) = netstack_smoltcp::StackBuilder::default()
            .stack_buffer_size(8)
            .udp_buffer_size(8)
            .enable_udp(true)
            .enable_tcp(false)
            .build()
            .expect("build isolated UDP stack");
        let (mut stack_sink, _stack_stream) = stack.split();
        let (mut udp_read, _udp_write) = udp.expect("UDP interface").split();

        let assigned_ip = Ipv4Addr::new(10, 77, 0, 2);
        let destination_ip = Ipv4Addr::new(1, 1, 1, 1);
        let packet = udp_ipv4_packet(
            assigned_ip,
            destination_ip,
            41000,
            53,
            b"authenticated-ingress",
        );

        let mut dispatcher = FlowDispatcher::new();
        assert!(dispatcher.register_peer("approved-phone", IpAddr::V4(assigned_ip)));

        // Unknown identities are rejected before their bytes can enter smoltcp.
        assert!(dispatcher
            .register_ipv4_packet("unapproved-phone", &packet)
            .is_err());
        assert!(tokio::time::timeout(
            Duration::from_millis(100),
            udp_read.next(),
        )
        .await
        .is_err(), "unauthorized packet must not reach the UDP stack");

        // The same packet reaches the stack only after validation and peer binding.
        let parsed = dispatcher
            .register_ipv4_packet("approved-phone", &packet)
            .expect("approved peer packet should pass ingress validation");
        assert_eq!(parsed.flow.source_ip, IpAddr::V4(assigned_ip));
        stack_sink
            .send(packet)
            .await
            .expect("inject only the validated packet into smoltcp");

        let (datagram, _udp_read) = tokio::time::timeout(
            Duration::from_secs(2),
            udp_read.into_future(),
        )
        .await
        .expect("validated packet did not reach UDP stack");
        let (payload, local, remote) = datagram.expect("valid UDP datagram");
        assert_eq!(payload, b"authenticated-ingress");
        assert_eq!(local, SocketAddr::new(IpAddr::V4(assigned_ip), 41000));
        assert_eq!(remote, SocketAddr::new(IpAddr::V4(destination_ip), 53));
    }

}

//! Isolated compile/API and packet-path probe for candidate user-space stacks.
//! This crate is not linked into the Android app or production gateway.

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
    const DIRECT_TCP_RX_BYTES: usize = 1024;
    const DIRECT_TCP_TX_BYTES: usize = 1024;

    fn try_add_direct_tcp_socket<'a>(
        sockets: &mut smoltcp::iface::SocketSet<'a>,
    ) -> Option<smoltcp::iface::SocketHandle> {
        use smoltcp::socket::tcp;

        // SocketSet::add panics when fixed storage is full. Check the actual
        // occupied slot count first; never call add beyond the hard limit.
        if sockets.iter().count() >= MAX_DIRECT_TCP_SOCKETS {
            return None;
        }

        let rx = tcp::SocketBuffer::new(vec![0; DIRECT_TCP_RX_BYTES]);
        let tx = tcp::SocketBuffer::new(vec![0; DIRECT_TCP_TX_BYTES]);
        Some(sockets.add(tcp::Socket::new(rx, tx)))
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
    fn direct_smoltcp_fixed_storage_enforces_real_tcp_socket_limit_and_reuses_slot() {
        use smoltcp::iface::{SocketSet, SocketStorage};

        let mut storage: [SocketStorage<'_>; MAX_DIRECT_TCP_SOCKETS] =
            std::array::from_fn(|_| SocketStorage::EMPTY);
        let mut sockets = SocketSet::new(&mut storage[..]);

        let mut handles = Vec::with_capacity(MAX_DIRECT_TCP_SOCKETS);
        for _ in 0..MAX_DIRECT_TCP_SOCKETS {
            handles.push(
                try_add_direct_tcp_socket(&mut sockets)
                    .expect("socket should be admitted below the global limit"),
            );
        }

        assert_eq!(sockets.iter().count(), MAX_DIRECT_TCP_SOCKETS);
        assert!(
            try_add_direct_tcp_socket(&mut sockets).is_none(),
            "a fifth real TCP socket must be rejected before SocketSet::add"
        );
        assert_eq!(sockets.iter().count(), MAX_DIRECT_TCP_SOCKETS);

        // Removing a socket frees its fixed storage slot. A later connection
        // can reuse that slot without growing the backing array.
        let removed = sockets.remove(handles.pop().expect("one admitted handle"));
        drop(removed);
        assert_eq!(sockets.iter().count(), MAX_DIRECT_TCP_SOCKETS - 1);

        try_add_direct_tcp_socket(&mut sockets)
            .expect("released fixed-storage slot should be reusable");
        assert_eq!(sockets.iter().count(), MAX_DIRECT_TCP_SOCKETS);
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
        let (udp_read, mut udp_write) = udp.expect("UDP interface").split();

        let peer = Ipv4Addr::new(10, 77, 0, 2);
        let server = Ipv4Addr::new(1, 1, 1, 1);
        let request = b"onewifi-udp-probe";
        let packet = udp_ipv4_packet(peer, server, 41000, 53, request);

        stack_sink.send(packet).await.expect("inject outbound IP packet");
        let (datagram, _udp_read) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            udp_read.into_future(),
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
}

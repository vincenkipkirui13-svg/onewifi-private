//! Shared UDP socket for the ONEWIFI home gateway.
//!
//! This listener only handles WireGuard UDP datagrams. Authenticated inner IP
//! packets are deliberately discarded until the separate forwarding/NAT stage
//! is implemented and tested.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::{interval, MissedTickBehavior};

use crate::multi_peer::{GatewayPacketResult, MultiPeerSessionRegistry};

const MAX_DATAGRAM_SIZE: usize = 65_535;

/// Bind one UDP socket, process packets serially, and stop when shutdown is signalled.
pub async fn run_udp_listener(
    bind_address: SocketAddr,
    mut registry: MultiPeerSessionRegistry,
    mut shutdown: oneshot::Receiver<()>,
) -> io::Result<()> {
    let socket = UdpSocket::bind(bind_address).await?;
    let mut receive_buffer = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut timer = interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                return Ok(());
            }
            received = socket.recv_from(&mut receive_buffer) => {
                let (length, source) = received?;
                match registry.process_datagram(source, &receive_buffer[..length]) {
                    GatewayPacketResult::SendToNetwork { endpoint, packets, .. } => {
                        for packet in packets {
                            socket.send_to(&packet, endpoint).await?;
                        }
                    }
                    // These are authenticated inner packets. They are intentionally
                    // not forwarded until the home-Wi-Fi egress stage is complete.
                    GatewayPacketResult::DecapsulatedIpv4 { .. }
                    | GatewayPacketResult::DecapsulatedIpv6 { .. }
                    | GatewayPacketResult::Accepted
                    | GatewayPacketResult::Dropped => {}
                }
            }
            _ = timer.tick() => {
                for (endpoint, packet) in registry.poll_timers() {
                    socket.send_to(&packet, endpoint).await?;
                }
            }
        }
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

    #[tokio::test]
    async fn shared_listener_completes_wireguard_handshake_and_stops_cleanly() {
        let (gateway_private, gateway_public) = keypair(81);
        let (remote_private, remote_public) = keypair(82);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
        registry.add_peer(&remote_public, "10.77.0.2").unwrap();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let listener = tokio::spawn(run_udp_listener(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            registry,
            shutdown_rx,
        ));

        // Discover the ephemeral listener port by retrying a UDP handshake to
        // the reserved test port is not possible, so bind a known free port first.
        // The listener's successful response below proves it has bound and is live.
        let reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        // Restart on the known address to avoid relying on an unobservable port.
        let _ = shutdown_tx.send(());
        assert!(listener.await.unwrap().is_ok());

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let listener = tokio::spawn(run_udp_listener(address, {
            let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
            registry.add_peer(&remote_public, "10.77.0.2").unwrap();
            registry
        }, shutdown_rx));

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
        let mut remote_output = [0u8; 512];
        let _ = remote.decapsulate(Some(source.ip()), &response[..length], &mut remote_output);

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
    }

    #[tokio::test]
    async fn listener_rejects_port_conflicts() {
        let gateway_private = "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=";
        let registry = MultiPeerSessionRegistry::new(gateway_private).unwrap();
        let occupied = UdpSocket::bind((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await.unwrap();
        let address = occupied.local_addr().unwrap();
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let result = run_udp_listener(address, registry, shutdown_rx).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }
}

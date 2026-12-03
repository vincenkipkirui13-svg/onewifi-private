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
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn listener_binds_and_stops_cleanly() {
        let gateway_private = "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=";
        let registry = MultiPeerSessionRegistry::new(gateway_private).unwrap();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        drop(socket);

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(run_udp_listener(address, registry, shutdown_rx));
        // Give the listener a chance to bind before requesting shutdown.
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let _ = probe.send_to(&[0, 0, 0, 0], address).await;
        drop(probe);
        let _ = shutdown_tx.send(());
        assert!(task.await.unwrap().is_ok());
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

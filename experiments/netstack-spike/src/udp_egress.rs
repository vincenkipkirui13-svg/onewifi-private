//! Bounded one-datagram UDP egress primitive for the isolated gateway spike.
//!
//! The caller must supply a socket already bound to the selected physical
//! home-Wi-Fi network. This module does not create sockets, perform NAT, or
//! route packets into a WireGuard tunnel. A caller should use one socket per
//! tracked flow so replies cannot be confused across peers or destinations.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::time::timeout;

pub const MAX_UDP_PAYLOAD_BYTES: usize = 1232;
pub const MAX_UDP_RESPONSE_BYTES: usize = 1232;
pub const MAX_UDP_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Eq, PartialEq)]
pub enum UdpEgressError {
    InvalidDestination,
    PayloadTooLarge,
    InvalidTimeout,
    Socket(std::io::ErrorKind),
    TimedOut,
}

impl From<std::io::Error> for UdpEgressError {
    fn from(error: std::io::Error) -> Self {
        Self::Socket(error.kind())
    }
}

/// Sends one bounded UDP datagram and accepts a reply only from the exact
/// destination address. The supplied socket must already be bound to the
/// intended egress network by the platform-specific socket factory.
pub async fn exchange_udp_datagram(
    socket: &TokioUdpSocket,
    destination: SocketAddr,
    payload: &[u8],
    response_timeout: Duration,
) -> Result<Vec<u8>, UdpEgressError> {
    if destination.ip().is_unspecified() || destination.ip().is_multicast() {
        return Err(UdpEgressError::InvalidDestination);
    }
    if payload.len() > MAX_UDP_PAYLOAD_BYTES {
        return Err(UdpEgressError::PayloadTooLarge);
    }
    if response_timeout.is_zero() || response_timeout > MAX_UDP_EXCHANGE_TIMEOUT {
        return Err(UdpEgressError::InvalidTimeout);
    }

    socket.send_to(payload, destination).await?;
    let mut buffer = [0u8; MAX_UDP_RESPONSE_BYTES];

    let received = timeout(response_timeout, async {
        loop {
            let (length, source) = socket.recv_from(&mut buffer).await?;
            // Ignore packets from other sources; never deliver them as this
            // flow's response. The caller owns the socket/flow association.
            if source == destination {
                return Ok::<Vec<u8>, std::io::Error>(buffer[..length].to_vec());
            }
        }
    })
    .await
    .map_err(|_| UdpEgressError::TimedOut)??;

    Ok(received)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn exchanges_udp_datagram_and_returns_matching_source_reply() {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut request = [0u8; 64];
            let (length, client) = upstream.recv_from(&mut request).await.unwrap();
            assert_eq!(&request[..length], b"onewifi-udp-request");
            upstream.send_to(b"onewifi-udp-response", client).await.unwrap();
        });

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let response = exchange_udp_datagram(
            &socket,
            destination,
            b"onewifi-udp-request",
            Duration::from_secs(2),
        )
        .await
        .expect("matching UDP response should be returned");

        assert_eq!(response, b"onewifi-udp-response");
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn ignores_reply_from_wrong_source_before_accepting_matching_reply() {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = upstream.local_addr().unwrap();
        let spoof = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let task = tokio::spawn(async move {
            let mut request = [0u8; 64];
            let (_, client) = upstream.recv_from(&mut request).await.unwrap();
            spoof.send_to(b"wrong-source", client).await.unwrap();
            upstream.send_to(b"correct-source", client).await.unwrap();
        });

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let response = exchange_udp_datagram(
            &socket,
            destination,
            b"request",
            Duration::from_secs(2),
        )
        .await
        .expect("reply from requested destination should be accepted");

        assert_eq!(response, b"correct-source");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_oversized_payload_and_unsafe_destinations() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);

        assert_eq!(
            exchange_udp_datagram(
                &socket,
                destination,
                &vec![0; MAX_UDP_PAYLOAD_BYTES + 1],
                Duration::from_secs(1),
            )
            .await,
            Err(UdpEgressError::PayloadTooLarge)
        );

        let multicast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 53);
        assert_eq!(
            exchange_udp_datagram(&socket, multicast, b"dns", Duration::from_secs(1)).await,
            Err(UdpEgressError::InvalidDestination)
        );
    }

    #[tokio::test]
    async fn rejects_unbounded_timeouts() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);

        assert_eq!(
            exchange_udp_datagram(
                &socket,
                destination,
                b"request",
                MAX_UDP_EXCHANGE_TIMEOUT + Duration::from_secs(1),
            )
            .await,
            Err(UdpEgressError::InvalidTimeout)
        );
    }
}

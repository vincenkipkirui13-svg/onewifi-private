//! Bounded bidirectional TCP egress bridge for the isolated gateway spike.
//!
//! The caller is responsible for authenticating the owning peer, validating
//! the destination against that peer's admitted flow, and connecting the
//! upstream socket through the selected physical home-Wi-Fi network.
//! This module never resolves destinations or opens outbound connections.
//!
//! Each direction has a fixed-size buffer, a hard byte budget, and an idle
//! timeout. EOF is propagated as a write-half shutdown so normal TCP half-close
//! behavior is preserved.

use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

pub const TCP_EGRESS_BUFFER_BYTES: usize = 1024;
pub const MAX_TCP_EGRESS_BYTES_PER_DIRECTION: u64 = 256 * 1024 * 1024;
pub const MAX_TCP_EGRESS_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Eq, PartialEq)]
pub enum TcpEgressError {
    InvalidByteLimit,
    InvalidIdleTimeout,
    ByteLimitExceeded,
    IdleTimedOut,
    Io(io::ErrorKind),
}

impl From<io::Error> for TcpEgressError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpEgressLimits {
    pub max_bytes_per_direction: u64,
    pub idle_timeout: Duration,
}

impl Default for TcpEgressLimits {
    fn default() -> Self {
        Self {
            max_bytes_per_direction: MAX_TCP_EGRESS_BYTES_PER_DIRECTION,
            idle_timeout: MAX_TCP_EGRESS_IDLE_TIMEOUT,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpEgressReport {
    pub client_to_upstream_bytes: u64,
    pub upstream_to_client_bytes: u64,
}

async fn copy_bounded<R, W>(
    reader: &mut R,
    writer: &mut W,
    limits: TcpEgressLimits,
) -> Result<u64, TcpEgressError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0u8; TCP_EGRESS_BUFFER_BYTES];
    let mut copied = 0u64;

    loop {
        let read = timeout(limits.idle_timeout, reader.read(&mut buffer))
            .await
            .map_err(|_| TcpEgressError::IdleTimedOut)??;
        if read == 0 {
            timeout(limits.idle_timeout, writer.shutdown())
                .await
                .map_err(|_| TcpEgressError::IdleTimedOut)??;
            return Ok(copied);
        }

        let next_total = copied
            .checked_add(read as u64)
            .ok_or(TcpEgressError::ByteLimitExceeded)?;
        if next_total > limits.max_bytes_per_direction {
            return Err(TcpEgressError::ByteLimitExceeded);
        }

        timeout(limits.idle_timeout, writer.write_all(&buffer[..read]))
            .await
            .map_err(|_| TcpEgressError::IdleTimedOut)??;
        copied = next_total;
    }
}

/// Bridges two already-connected TCP streams with bounded memory, byte counts,
/// and idle timeouts. The supplied upstream stream must already be connected
/// using the platform's Wi-Fi-bound socket factory.
pub async fn bridge_tcp_streams<C, U>(
    client: C,
    upstream: U,
    limits: TcpEgressLimits,
) -> Result<TcpEgressReport, TcpEgressError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if limits.max_bytes_per_direction == 0
        || limits.max_bytes_per_direction > MAX_TCP_EGRESS_BYTES_PER_DIRECTION
    {
        return Err(TcpEgressError::InvalidByteLimit);
    }
    if limits.idle_timeout.is_zero() || limits.idle_timeout > MAX_TCP_EGRESS_IDLE_TIMEOUT {
        return Err(TcpEgressError::InvalidIdleTimeout);
    }

    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    let (client_to_upstream_bytes, upstream_to_client_bytes) = tokio::try_join!(
        copy_bounded(&mut client_read, &mut upstream_write, limits),
        copy_bounded(&mut upstream_read, &mut client_write, limits),
    )?;

    Ok(TcpEgressReport {
        client_to_upstream_bytes,
        upstream_to_client_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn bridges_both_directions_and_preserves_half_close() {
        let (mut client, bridge_client) = duplex(256);
        let (bridge_upstream, mut upstream) = duplex(256);
        let limits = TcpEgressLimits {
            max_bytes_per_direction: 64,
            idle_timeout: Duration::from_secs(2),
        };

        let bridge = tokio::spawn(async move {
            bridge_tcp_streams(bridge_client, bridge_upstream, limits).await
        });

        client.write_all(b"request-from-peer").await.unwrap();
        client.shutdown().await.unwrap();

        let mut request = Vec::new();
        upstream.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request-from-peer");

        upstream.write_all(b"reply-from-upstream").await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply-from-upstream");

        let report = bridge.await.unwrap().expect("bounded bridge succeeds");
        assert_eq!(report.client_to_upstream_bytes, 17);
        assert_eq!(report.upstream_to_client_bytes, 19);
    }

    #[tokio::test]
    async fn default_budget_allows_transfers_larger_than_the_old_one_megabyte_cap() {
        // The test endpoints must buffer the full payload because this test
        // deliberately writes each half before reading the opposite half.
        let endpoint_capacity = 2 * 1024 * 1024;
        let (mut client, bridge_client) = duplex(endpoint_capacity);
        let (bridge_upstream, mut upstream) = duplex(endpoint_capacity);
        let limits = TcpEgressLimits::default();
        let request = vec![0x41; 1024 * 1024 + 1];
        let reply = vec![0x52; 1024 * 1024 + 17];
        let expected_request_len = request.len() as u64;
        let expected_reply_len = reply.len() as u64;

        let bridge = tokio::spawn(async move {
            bridge_tcp_streams(bridge_client, bridge_upstream, limits).await
        });

        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();

        let mut received_request = Vec::new();
        upstream.read_to_end(&mut received_request).await.unwrap();
        assert_eq!(received_request, request);

        upstream.write_all(&reply).await.unwrap();
        upstream.shutdown().await.unwrap();

        let mut received_reply = Vec::new();
        client.read_to_end(&mut received_reply).await.unwrap();
        assert_eq!(received_reply, reply);

        let report = bridge.await.unwrap().expect("larger bounded transfer succeeds");
        assert_eq!(report.client_to_upstream_bytes, expected_request_len);
        assert_eq!(report.upstream_to_client_bytes, expected_reply_len);
    }

    #[tokio::test]
    async fn rejects_zero_and_excessive_limits_before_copying() {
        let (client, bridge_client) = duplex(64);
        let (bridge_upstream, upstream) = duplex(64);
        let zero = TcpEgressLimits {
            max_bytes_per_direction: 0,
            idle_timeout: Duration::from_secs(1),
        };
        assert_eq!(
            bridge_tcp_streams(bridge_client, bridge_upstream, zero).await,
            Err(TcpEgressError::InvalidByteLimit)
        );
        drop((client, upstream));

        let (client, bridge_client) = duplex(64);
        let (bridge_upstream, upstream) = duplex(64);
        let excessive = TcpEgressLimits {
            max_bytes_per_direction: MAX_TCP_EGRESS_BYTES_PER_DIRECTION + 1,
            idle_timeout: Duration::from_secs(1),
        };
        assert_eq!(
            bridge_tcp_streams(bridge_client, bridge_upstream, excessive).await,
            Err(TcpEgressError::InvalidByteLimit)
        );
        drop((client, upstream));
    }

    #[tokio::test]
    async fn rejects_idle_timeout_outside_the_allowed_range() {
        let (client, bridge_client) = duplex(64);
        let (bridge_upstream, upstream) = duplex(64);
        let limits = TcpEgressLimits {
            max_bytes_per_direction: 32,
            idle_timeout: MAX_TCP_EGRESS_IDLE_TIMEOUT + Duration::from_secs(1),
        };
        assert_eq!(
            bridge_tcp_streams(bridge_client, bridge_upstream, limits).await,
            Err(TcpEgressError::InvalidIdleTimeout)
        );
        drop((client, upstream));
    }

    #[tokio::test]
    async fn enforces_per_direction_byte_budget() {
        let (mut client, bridge_client) = duplex(256);
        let (bridge_upstream, mut upstream) = duplex(256);
        let limits = TcpEgressLimits {
            max_bytes_per_direction: 8,
            idle_timeout: Duration::from_secs(2),
        };

        let bridge = tokio::spawn(async move {
            bridge_tcp_streams(bridge_client, bridge_upstream, limits).await
        });
        client.write_all(b"123456789").await.unwrap();
        client.shutdown().await.unwrap();

        assert_eq!(bridge.await.unwrap(), Err(TcpEgressError::ByteLimitExceeded));
        drop((client, upstream));
    }
}

#[cfg(test)]
mod real_tcp_socket_integration_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn bridges_a_real_tcp_client_and_upstream_server_bidirectionally() {
        let gateway_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_address = gateway_listener.local_addr().unwrap();
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream_listener.local_addr().unwrap();

        let upstream_server = tokio::spawn(async move {
            let (mut server, _) = upstream_listener.accept().await.unwrap();
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"onewifi-real-tcp-request");
            server.write_all(b"onewifi-real-tcp-response").await.unwrap();
            server.shutdown().await.unwrap();
        });

        let mut peer = TcpStream::connect(gateway_address).await.unwrap();
        let (gateway_side, _) = gateway_listener.accept().await.unwrap();
        let upstream = TcpStream::connect(upstream_address).await.unwrap();

        let bridge = tokio::spawn(async move {
            bridge_tcp_streams(
                gateway_side,
                upstream,
                TcpEgressLimits::default(),
            ).await
        });

        peer.write_all(b"onewifi-real-tcp-request").await.unwrap();
        peer.shutdown().await.unwrap();

        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"onewifi-real-tcp-response");

        let report = bridge.await.unwrap().expect("real TCP bridge should complete");
        assert_eq!(report.client_to_upstream_bytes, 24);
        assert_eq!(report.upstream_to_client_bytes, 25);
        upstream_server.await.unwrap();
    }
}

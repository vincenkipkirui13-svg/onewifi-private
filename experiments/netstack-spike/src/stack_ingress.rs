//! Safe adapter from authenticated, validated IPv4 ingress to a userspace IP stack.
//! The caller must provide peer identity only after encrypted-tunnel authentication.
//! This module does not authenticate the tunnel or provide internet/NAT forwarding.

use futures::{Sink, SinkExt};

use crate::flow_dispatch::{FlowDispatcher, IngressDispatchError};
use crate::ipv4_ingress::ParsedIpv4Packet;

#[derive(Debug, PartialEq)]
pub enum StackIngressError<E> {
    Rejected(IngressDispatchError),
    Stack(E),
}

/// Validate peer ownership and packet structure before admitting the original
/// packet bytes to the stack sink. If the sink rejects the packet, roll back
/// the flow registration so a failed admission cannot leave a stale reply route.
pub async fn dispatch_authenticated_ipv4_packet<S>(
    dispatcher: &mut FlowDispatcher,
    authenticated_peer_id: &str,
    packet: Vec<u8>,
    stack_sink: &mut S,
) -> Result<ParsedIpv4Packet, StackIngressError<S::Error>>
where
    S: Sink<Vec<u8>> + Unpin,
{
    let parsed = dispatcher
        .register_ipv4_packet(authenticated_peer_id, &packet)
        .map_err(StackIngressError::Rejected)?;

    if let Err(error) = stack_sink.send(packet).await {
        // register_ipv4_packet only succeeds for a newly admitted tuple, so
        // removing it here cannot delete a pre-existing flow belonging to
        // another packet or peer. The mutable dispatcher borrow also prevents
        // concurrent flow changes during this transaction.
        dispatcher.remove_flow(parsed.flow);
        return Err(StackIngressError::Stack(error));
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow_dispatch::IngressDispatchError;
    use futures::sink;
    use std::net::{IpAddr, Ipv4Addr};

    fn packet(source: [u8; 4]) -> Vec<u8> {
        // A minimal valid IPv4 UDP packet with zero (permitted) UDP checksum.
        let mut bytes = vec![0u8; 28];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&28u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&source);
        bytes[16..20].copy_from_slice(&[1, 1, 1, 1]);
        bytes[20..22].copy_from_slice(&41000u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&53u16.to_be_bytes());
        bytes[24..26].copy_from_slice(&8u16.to_be_bytes());
        let mut sum = 0u32;
        for word in bytes[..20].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        bytes[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        bytes
    }

    #[tokio::test]
    async fn only_approved_peer_packet_is_admitted_to_stack_sink() {
        let assigned = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2));
        let mut dispatcher = FlowDispatcher::new();
        assert!(dispatcher.register_peer("approved-phone", assigned));

        let mut stack_sink = sink::drain::<Vec<u8>>();
        let parsed = dispatch_authenticated_ipv4_packet(
            &mut dispatcher,
            "approved-phone",
            packet([10, 77, 0, 2]),
            &mut stack_sink,
        )
        .await
        .expect("approved packet should be admitted");
        assert_eq!(parsed.flow.source_ip, assigned);
        assert_eq!(dispatcher.flow_count(), 1);

        let result = dispatch_authenticated_ipv4_packet(
            &mut dispatcher,
            "unknown-phone",
            packet([10, 77, 0, 2]),
            &mut stack_sink,
        )
        .await;
        assert_eq!(
            result,
            Err(StackIngressError::Rejected(IngressDispatchError::UnauthorizedPeer))
        );
        assert_eq!(dispatcher.flow_count(), 1, "rejected peer must not register a flow");
    }

    #[tokio::test]
    async fn failed_stack_admission_rolls_back_new_flow_registration() {
        let assigned = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2));
        let mut dispatcher = FlowDispatcher::new();
        assert!(dispatcher.register_peer("approved-phone", assigned));

        let mut failing_sink = Box::pin(sink::unfold((), |_state, _packet: Vec<u8>| async {
            Err::<(), &'static str>("stack unavailable")
        }));

        let result = dispatch_authenticated_ipv4_packet(
            &mut dispatcher,
            "approved-phone",
            packet([10, 77, 0, 2]),
            &mut failing_sink,
        )
        .await;

        assert_eq!(
            result,
            Err(StackIngressError::Stack("stack unavailable"))
        );
        assert_eq!(
            dispatcher.flow_count(),
            0,
            "failed stack admission must not leave a stale flow or reply route"
        );
    }
}

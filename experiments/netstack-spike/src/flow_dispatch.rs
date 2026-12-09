//! Authenticated-peer gate for the isolated flow registry.
//! The caller must supply identity only after authenticating the encrypted peer.
//! This module does not parse packets, authenticate tunnels, or forward traffic.

use std::net::IpAddr;

use crate::flow_registry::{FlowKey, FlowRegistry, MAX_FLOW_PEER_ID_BYTES};
use crate::ipv4_ingress::{parse_ipv4_tcp_udp, PacketError, ParsedIpv4Packet};

pub const MAX_AUTHENTICATED_PEERS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngressDispatchError {
    InvalidPacket(PacketError),
    UnauthorizedPeer,
    SourceAddressMismatch,
    FlowRejected,
}

#[derive(Debug, Default)]
pub struct FlowDispatcher {
    peers: Vec<(String, IpAddr)>,
    flows: FlowRegistry,
}

impl FlowDispatcher {
    pub fn new() -> Self {
        Self {
            peers: Vec::with_capacity(MAX_AUTHENTICATED_PEERS),
            flows: FlowRegistry::new(),
        }
    }

    /// Bind an authenticated peer identity to its assigned tunnel source IP.
    /// Duplicate identities and duplicate assigned addresses are rejected.
    pub fn register_peer(&mut self, peer_id: &str, assigned_ip: IpAddr) -> bool {
        if peer_id.is_empty()
            || peer_id.len() > MAX_FLOW_PEER_ID_BYTES
            || self.peers.len() >= MAX_AUTHENTICATED_PEERS
            || self.peers.iter().any(|(id, _)| id == peer_id)
            || self.peers.iter().any(|(_, ip)| *ip == assigned_ip)
        {
            return false;
        }

        self.peers.push((peer_id.to_owned(), assigned_ip));
        true
    }

    /// Record a candidate outbound flow only if the authenticated peer's
    /// assigned tunnel IP matches the flow's source address.
    pub fn register_outbound_flow(&mut self, authenticated_peer_id: &str, flow: FlowKey) -> bool {
        let assigned_ip = match self.peers.iter()
            .find(|(id, _)| id == authenticated_peer_id)
            .map(|(_, ip)| *ip)
        {
            Some(ip) => ip,
            None => return false,
        };

        if flow.source_ip != assigned_ip {
            return false;
        }

        self.flows.register(flow, authenticated_peer_id)
    }

    /// Validate a complete IPv4 TCP/UDP packet, bind it to the authenticated
    /// peer identity, and register its flow only after all checks succeed.
    /// The peer identity must come from the already-authenticated tunnel layer.
    pub fn register_ipv4_packet(
        &mut self,
        authenticated_peer_id: &str,
        packet: &[u8],
    ) -> Result<ParsedIpv4Packet, IngressDispatchError> {
        // Reject unknown identities before spending work parsing attacker-controlled
        // packet bytes. The identity must already have been authenticated by the
        // encrypted tunnel layer before this method is called.
        let assigned_ip = self.peers.iter()
            .find(|(id, _)| id == authenticated_peer_id)
            .map(|(_, ip)| *ip)
            .ok_or(IngressDispatchError::UnauthorizedPeer)?;
        let parsed = parse_ipv4_tcp_udp(packet)
            .map_err(IngressDispatchError::InvalidPacket)?;
        if parsed.flow.source_ip != assigned_ip {
            return Err(IngressDispatchError::SourceAddressMismatch);
        }
        if !self.flows.register(parsed.flow, authenticated_peer_id) {
            return Err(IngressDispatchError::FlowRejected);
        }
        Ok(parsed)
    }

    /// Resolve a reverse tuple only while its owning peer remains registered.
    pub fn peer_for_reply(&self, reply: FlowKey) -> Option<&str> {
        let owner = self.flows.owner_for_reply(reply)?;
        self.peers.iter()
            .any(|(id, _)| id == owner)
            .then_some(owner)
    }

    /// Remove a completed outbound flow and release its bounded registry slot.
    /// The key must be the original outbound tuple, not its reversed reply tuple.
    pub fn remove_flow(&mut self, flow: FlowKey) -> bool {
        self.flows.remove(flow)
    }

    pub fn revoke_peer(&mut self, peer_id: &str) -> usize {
        self.peers.retain(|(id, _)| id != peer_id);
        self.flows.revoke_peer(peer_id)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow_registry::TransportProtocol;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn flow(source_ip: IpAddr, source_port: u16) -> FlowKey {
        FlowKey {
            protocol: TransportProtocol::Tcp,
            source_ip,
            source_port,
            destination_ip: ip(1, 1, 1, 1),
            destination_port: 443,
        }
    }

    fn valid_udp_packet(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0u8; 31];
        packet[0] = 0x45;
        let total_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&41000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        packet[24..26].copy_from_slice(&11u16.to_be_bytes());
        packet[28..].copy_from_slice(b"abc");
        let mut sum = 0u32;
        for chunk in packet[..20].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        packet
    }

    #[test]
    fn packet_ingress_validates_then_dispatches_only_to_authenticated_owner() {
        let mut dispatcher = FlowDispatcher::new();
        let assigned = ip(10, 77, 0, 2);
        assert!(dispatcher.register_peer("peer-a", assigned));

        let packet = valid_udp_packet([10, 77, 0, 2], [1, 1, 1, 1]);
        let parsed = dispatcher.register_ipv4_packet("peer-a", &packet).unwrap();
        assert_eq!(parsed.flow.source_port, 41000);
        assert_eq!(dispatcher.flow_count(), 1);

        assert_eq!(
            dispatcher.register_ipv4_packet("unknown-peer", &packet),
            Err(IngressDispatchError::UnauthorizedPeer)
        );

        let spoofed = valid_udp_packet([10, 77, 0, 99], [1, 1, 1, 1]);
        assert_eq!(
            dispatcher.register_ipv4_packet("peer-a", &spoofed),
            Err(IngressDispatchError::SourceAddressMismatch)
        );

        let mut corrupted = packet.clone();
        corrupted[10] ^= 0xff;
        assert_eq!(
            dispatcher.register_ipv4_packet("peer-a", &corrupted),
            Err(IngressDispatchError::InvalidPacket(PacketError::InvalidHeaderChecksum))
        );
        assert_eq!(dispatcher.flow_count(), 1, "rejected packets must not consume flow slots");

        // Authentication is checked before parsing untrusted bytes, so an
        // unknown peer cannot use parser errors as an ingress oracle.
        assert_eq!(
            dispatcher.register_ipv4_packet("unknown-peer", &[0u8; 1]),
            Err(IngressDispatchError::UnauthorizedPeer)
        );
        assert_eq!(dispatcher.flow_count(), 1, "unauthorized input must not consume flow slots");
    }

    #[test]
    fn only_authenticated_registered_peer_with_its_assigned_ip_can_add_flow() {
        let mut dispatcher = FlowDispatcher::new();
        let peer_a_ip = ip(10, 77, 0, 2);
        assert!(dispatcher.register_peer("peer-a", peer_a_ip));

        assert!(dispatcher.register_outbound_flow("peer-a", flow(peer_a_ip, 41000)));
        assert!(!dispatcher.register_outbound_flow("unknown-peer", flow(peer_a_ip, 41001)));
        assert!(!dispatcher.register_outbound_flow("peer-a", flow(ip(10, 77, 0, 99), 41002)));
        assert_eq!(dispatcher.flow_count(), 1);
    }

    #[test]
    fn peer_identity_and_assigned_addresses_cannot_be_duplicated() {
        let mut dispatcher = FlowDispatcher::new();
        let address = ip(10, 77, 0, 2);
        assert!(dispatcher.register_peer("peer-a", address));
        assert!(!dispatcher.register_peer("peer-a", ip(10, 77, 0, 3)));
        assert!(!dispatcher.register_peer("peer-b", address));
        assert!(dispatcher.register_peer("peer-b", ip(10, 77, 0, 3)));
        assert_eq!(dispatcher.peer_count(), 2);
    }

    #[test]
    fn revocation_removes_peer_flows_and_prevents_reply_delivery() {
        let mut dispatcher = FlowDispatcher::new();
        let a_ip = ip(10, 77, 0, 2);
        let b_ip = ip(10, 77, 0, 3);
        let a_flow = flow(a_ip, 42000);
        let b_flow = flow(b_ip, 42001);

        assert!(dispatcher.register_peer("peer-a", a_ip));
        assert!(dispatcher.register_peer("peer-b", b_ip));
        assert!(dispatcher.register_outbound_flow("peer-a", a_flow));
        assert!(dispatcher.register_outbound_flow("peer-b", b_flow));

        assert_eq!(dispatcher.peer_for_reply(a_flow.reversed()), Some("peer-a"));
        assert_eq!(dispatcher.revoke_peer("peer-a"), 1);
        assert_eq!(dispatcher.peer_for_reply(a_flow.reversed()), None);
        assert_eq!(dispatcher.peer_for_reply(b_flow.reversed()), Some("peer-b"));
        assert_eq!(dispatcher.peer_count(), 1);
        assert_eq!(dispatcher.flow_count(), 1);
    }

    #[test]
    fn completed_flow_cleanup_releases_slot_and_stops_reply_routing() {
        let mut dispatcher = FlowDispatcher::new();
        let peer_ip = ip(10, 77, 0, 2);
        assert!(dispatcher.register_peer("peer-a", peer_ip));

        let completed = flow(peer_ip, 43000);
        assert!(dispatcher.register_outbound_flow("peer-a", completed));
        assert_eq!(dispatcher.peer_for_reply(completed.reversed()), Some("peer-a"));
        assert_eq!(dispatcher.flow_count(), 1);

        assert!(dispatcher.remove_flow(completed));
        assert!(!dispatcher.remove_flow(completed), "removing twice is harmless");
        assert_eq!(dispatcher.peer_for_reply(completed.reversed()), None);
        assert_eq!(dispatcher.flow_count(), 0);

        let replacement = flow(peer_ip, 43001);
        assert!(dispatcher.register_outbound_flow("peer-a", replacement));
        assert_eq!(dispatcher.flow_count(), 1, "released capacity can be reused");
    }

    #[test]
    fn authenticated_peer_and_flow_capacity_are_bounded() {
        let mut dispatcher = FlowDispatcher::new();
        for n in 0..MAX_AUTHENTICATED_PEERS {
            assert!(dispatcher.register_peer(
                &format!("peer-{n}"),
                ip(10, 77, 0, 10 + n as u8)
            ));
        }
        assert!(!dispatcher.register_peer("overflow", ip(10, 77, 0, 30)));
        assert_eq!(dispatcher.peer_count(), MAX_AUTHENTICATED_PEERS);
    }
}

//! Authenticated-peer gate for the isolated flow registry.
//! The caller must supply identity only after authenticating the encrypted peer.
//! This module does not parse packets, authenticate tunnels, or forward traffic.

use std::net::IpAddr;

use crate::flow_registry::{FlowKey, FlowRegistry, MAX_FLOW_PEER_ID_BYTES};

pub const MAX_AUTHENTICATED_PEERS: usize = 8;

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

    /// Resolve a reverse tuple only while its owning peer remains registered.
    pub fn peer_for_reply(&self, reply: FlowKey) -> Option<&str> {
        let owner = self.flows.owner_for_reply(reply)?;
        self.peers.iter()
            .any(|(id, _)| id == owner)
            .then_some(owner)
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

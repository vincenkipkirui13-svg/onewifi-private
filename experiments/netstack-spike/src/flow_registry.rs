//! Bounded peer ownership registry for outbound TCP/UDP flows.
//! This isolated experiment does not open sockets or forward packets.

use std::net::IpAddr;

pub const MAX_FLOWS_GLOBAL: usize = 32;
pub const MAX_FLOWS_PER_PEER: usize = 8;
pub const MAX_FLOW_PEER_ID_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FlowKey {
    pub protocol: TransportProtocol,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub destination_ip: IpAddr,
    pub destination_port: u16,
}

impl FlowKey {
    /// Construct the reverse tuple used to match a reply from the upstream.
    pub fn reversed(self) -> Self {
        Self {
            protocol: self.protocol,
            source_ip: self.destination_ip,
            source_port: self.destination_port,
            destination_ip: self.source_ip,
            destination_port: self.source_port,
        }
    }
}

#[derive(Debug, Default)]
pub struct FlowRegistry {
    entries: Vec<(FlowKey, String)>,
}

impl FlowRegistry {
    pub fn new() -> Self {
        Self { entries: Vec::with_capacity(MAX_FLOWS_GLOBAL) }
    }

    /// Register one outbound flow without allowing duplicate tuples to change
    /// ownership. Capacity is checked before adding an entry.
    pub fn register(&mut self, key: FlowKey, peer_id: &str) -> bool {
        if peer_id.is_empty()
            || peer_id.len() > MAX_FLOW_PEER_ID_BYTES
            || self.entries.len() >= MAX_FLOWS_GLOBAL
            || self.entries.iter().any(|(existing, _)| *existing == key)
        {
            return false;
        }

        let peer_count = self.entries.iter().filter(|(_, owner)| owner == peer_id).count();
        if peer_count >= MAX_FLOWS_PER_PEER {
            return false;
        }

        self.entries.push((key, peer_id.to_owned()));
        true
    }

    /// Find the owner of an outbound tuple.
    pub fn owner_for(&self, key: FlowKey) -> Option<&str> {
        self.entries.iter()
            .find(|(existing, _)| *existing == key)
            .map(|(_, owner)| owner.as_str())
    }

    /// Match an upstream reply by reversing its tuple, returning the original
    /// peer that owns the outbound flow.
    pub fn owner_for_reply(&self, reply: FlowKey) -> Option<&str> {
        self.owner_for(reply.reversed())
    }

    pub fn remove(&mut self, key: FlowKey) -> bool {
        let before = self.entries.len();
        self.entries.retain(|(existing, _)| *existing != key);
        self.entries.len() != before
    }

    pub fn revoke_peer(&mut self, peer_id: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|(_, owner)| owner != peer_id);
        before - self.entries.len()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn flow(source_port: u16, destination_port: u16, protocol: TransportProtocol) -> FlowKey {
        FlowKey {
            protocol,
            source_ip: IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2)),
            source_port,
            destination_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            destination_port,
        }
    }

    #[test]
    fn reply_tuple_resolves_to_the_original_peer_only() {
        let mut registry = FlowRegistry::new();
        let peer_a = flow(41000, 443, TransportProtocol::Tcp);
        let peer_b = flow(41001, 443, TransportProtocol::Tcp);
        assert!(registry.register(peer_a, "peer-a"));
        assert!(registry.register(peer_b, "peer-b"));

        assert_eq!(registry.owner_for(peer_a), Some("peer-a"));
        assert_eq!(registry.owner_for_reply(peer_a.reversed()), Some("peer-a"));
        assert_eq!(registry.owner_for_reply(peer_b.reversed()), Some("peer-b"));
        assert_eq!(registry.owner_for_reply(flow(41002, 443, TransportProtocol::Tcp).reversed()), None);
    }

    #[test]
    fn enforces_peer_global_identity_and_duplicate_limits() {
        let mut registry = FlowRegistry::new();
        for n in 0..MAX_FLOWS_PER_PEER {
            assert!(registry.register(
                flow(42000 + n as u16, 53, TransportProtocol::Udp),
                "peer-a"
            ));
        }
        assert!(!registry.register(flow(42100, 53, TransportProtocol::Udp), "peer-a"));
        assert!(!registry.register(flow(42000, 53, TransportProtocol::Udp), "peer-b"));
        assert!(!registry.register(flow(42101, 53, TransportProtocol::Udp), ""));
        assert!(!registry.register(flow(42102, 53, TransportProtocol::Udp), &"x".repeat(MAX_FLOW_PEER_ID_BYTES + 1)));

        for n in 0..(MAX_FLOWS_GLOBAL - MAX_FLOWS_PER_PEER) {
            assert!(registry.register(
                flow(43000 + n as u16, 443, TransportProtocol::Tcp),
                &format!("peer-{n}")
            ));
        }
        assert_eq!(registry.len(), MAX_FLOWS_GLOBAL);
        assert!(!registry.register(flow(44000, 443, TransportProtocol::Tcp), "overflow"));
    }

    #[test]
    fn removal_and_peer_revocation_release_capacity_without_cross_peer_leaks() {
        let mut registry = FlowRegistry::new();
        let a1 = flow(45000, 443, TransportProtocol::Tcp);
        let a2 = flow(45001, 443, TransportProtocol::Tcp);
        let b1 = flow(45002, 53, TransportProtocol::Udp);
        assert!(registry.register(a1, "peer-a"));
        assert!(registry.register(a2, "peer-a"));
        assert!(registry.register(b1, "peer-b"));

        assert!(registry.remove(a1));
        assert_eq!(registry.owner_for(a1), None);
        assert_eq!(registry.revoke_peer("peer-a"), 1);
        assert_eq!(registry.owner_for(a2), None);
        assert_eq!(registry.owner_for(b1), Some("peer-b"));
        assert_eq!(registry.len(), 1);

        // Repeated create/revoke cycles must not grow the registry past its cap.
        for n in 0..1000 {
            let key = flow(46000 + (n % 1000) as u16, 443, TransportProtocol::Tcp);
            assert!(registry.register(key, "churn"));
            assert_eq!(registry.revoke_peer("churn"), 1);
            assert!(registry.len() <= MAX_FLOWS_GLOBAL);
        }
    }
}

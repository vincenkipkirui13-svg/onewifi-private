//! Bounded multi-peer WireGuard session registry prototype.
//!
//! This module deliberately does not open sockets or forward packets yet.
//! It proves that one gateway identity can own several independent BoringTun
//! peer sessions and enforce unique tunnel-address ownership.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use boringtun::noise::Tunn;
use boringtun::x25519::{PublicKey, StaticSecret};

pub const MAX_PROTOTYPE_PEERS: usize = 3;
const FIRST_PEER_IP: u32 = 0x0A4D0002; // 10.77.0.2
const LAST_PEER_IP: u32 = 0x0A4D00FE;  // 10.77.0.254

struct PeerSession {
    _tunnel: Tunn,
    assigned_ip: Ipv4Addr,
    _public_key: PublicKey,
}

/// Owns one gateway identity and multiple independent WireGuard peer sessions.
/// Packet I/O, endpoint tracking, and TCP/UDP forwarding are intentionally
/// outside this first registry-only milestone.
pub struct MultiPeerSessionRegistry {
    gateway_private_key: StaticSecret,
    peers: HashMap<String, PeerSession>,
    ip_owners: HashMap<Ipv4Addr, String>,
    next_index: u32,
}

impl MultiPeerSessionRegistry {
    pub fn new(gateway_private_key_base64: &str) -> Result<Self, String> {
        let bytes = decode_canonical_key(gateway_private_key_base64, "gateway private key")?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        if key.iter().all(|byte| *byte == 0) {
            return Err("Gateway private key cannot be all zero.".into());
        }
        Ok(Self {
            gateway_private_key: StaticSecret::from(key),
            peers: HashMap::new(),
            ip_owners: HashMap::new(),
            next_index: 1,
        })
    }

    pub fn add_peer(
        &mut self,
        peer_public_key_base64: &str,
        assigned_ip: &str,
    ) -> Result<(), String> {
        if self.peers.len() >= MAX_PROTOTYPE_PEERS {
            return Err("Prototype peer limit reached.".into());
        }
        if self.peers.contains_key(peer_public_key_base64) {
            return Err("Peer is already registered.".into());
        }

        let bytes = decode_canonical_key(peer_public_key_base64, "peer public key")?;
        let mut public_key_bytes = [0u8; 32];
        public_key_bytes.copy_from_slice(&bytes);
        if public_key_bytes.iter().all(|byte| *byte == 0) {
            return Err("Peer public key cannot be all zero.".into());
        }

        let ip: Ipv4Addr = assigned_ip
            .parse()
            .map_err(|_| "Assigned peer address must be a valid IPv4 address.".to_string())?;
        let numeric_ip = u32::from(ip);
        if !(FIRST_PEER_IP..=LAST_PEER_IP).contains(&numeric_ip) {
            return Err("Assigned peer address is outside the reserved ONEWIFI pool.".into());
        }
        if self.ip_owners.contains_key(&ip) {
            return Err("Assigned peer address is already in use.".into());
        }

        let public_key = PublicKey::from(public_key_bytes);
        let tunnel = Tunn::new(
            self.gateway_private_key.clone(),
            public_key.clone(),
            None,
            Some(25),
            self.next_index,
            None,
        )
        .map_err(|_| "Could not create the WireGuard peer session.".to_string())?;
        self.next_index = self.next_index.checked_add(1)
            .ok_or_else(|| "WireGuard peer index space exhausted.".to_string())?;

        self.ip_owners.insert(ip, peer_public_key_base64.to_string());
        self.peers.insert(
            peer_public_key_base64.to_string(),
            PeerSession { _tunnel: tunnel, assigned_ip: ip, _public_key: public_key },
        );
        Ok(())
    }

    pub fn remove_peer(&mut self, peer_public_key_base64: &str) -> bool {
        let Some(peer) = self.peers.remove(peer_public_key_base64) else {
            return false;
        };
        self.ip_owners.remove(&peer.assigned_ip);
        true
    }

    pub fn contains_peer(&self, peer_public_key_base64: &str) -> bool {
        self.peers.contains_key(peer_public_key_base64)
    }

    pub fn peer_owns_address(&self, peer_public_key_base64: &str, address: &str) -> bool {
        let Ok(ip) = address.parse::<Ipv4Addr>() else {
            return false;
        };
        self.ip_owners.get(&ip).is_some_and(|owner| owner == peer_public_key_base64)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }
}

fn decode_canonical_key(value: &str, label: &str) -> Result<Vec<u8>, String> {
    let decoded = STANDARD.decode(value)
        .map_err(|_| format!("{label} must be valid standard Base64."))?;
    if decoded.len() != 32 || STANDARD.encode(&decoded) != value {
        return Err(format!("{label} must be canonical Base64 encoding of exactly 32 bytes."));
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(seed: u8) -> (String, String) {
        let private = StaticSecret::from([seed; 32]);
        let public = PublicKey::from(&private);
        (STANDARD.encode(private.to_bytes()), STANDARD.encode(public.as_bytes()))
    }

    #[test]
    fn one_gateway_can_register_multiple_independent_peers() {
        let (gateway_private, _) = keypair(11);
        let (_, peer_a) = keypair(21);
        let (_, peer_b) = keypair(22);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();

        registry.add_peer(&peer_a, "10.77.0.2").unwrap();
        registry.add_peer(&peer_b, "10.77.0.3").unwrap();

        assert_eq!(registry.peer_count(), 2);
        assert!(registry.peer_owns_address(&peer_a, "10.77.0.2"));
        assert!(registry.peer_owns_address(&peer_b, "10.77.0.3"));
        assert!(!registry.peer_owns_address(&peer_a, "10.77.0.3"));
    }

    #[test]
    fn duplicate_peer_and_address_are_rejected() {
        let (gateway_private, _) = keypair(31);
        let (_, peer_a) = keypair(32);
        let (_, peer_b) = keypair(33);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();

        registry.add_peer(&peer_a, "10.77.0.2").unwrap();
        assert!(registry.add_peer(&peer_a, "10.77.0.3").is_err());
        assert!(registry.add_peer(&peer_b, "10.77.0.2").is_err());
        assert_eq!(registry.peer_count(), 1);
    }

    #[test]
    fn address_pool_and_key_validation_fail_closed() {
        let (gateway_private, _) = keypair(41);
        let (_, peer_a) = keypair(42);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();

        assert!(registry.add_peer(&peer_a, "10.77.1.2").is_err());
        assert!(registry.add_peer("not-base64", "10.77.0.2").is_err());
        assert!(registry.add_peer(&peer_a, "10.77.0.1").is_err());
        assert_eq!(registry.peer_count(), 0);
    }

    #[test]
    fn removing_one_peer_releases_only_its_address() {
        let (gateway_private, _) = keypair(51);
        let (_, peer_a) = keypair(52);
        let (_, peer_b) = keypair(53);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();

        registry.add_peer(&peer_a, "10.77.0.2").unwrap();
        registry.add_peer(&peer_b, "10.77.0.3").unwrap();
        assert!(registry.remove_peer(&peer_a));
        assert!(!registry.contains_peer(&peer_a));
        assert!(registry.contains_peer(&peer_b));
        assert!(!registry.peer_owns_address(&peer_a, "10.77.0.2"));
        assert!(registry.peer_owns_address(&peer_b, "10.77.0.3"));
    }

    #[test]
    fn prototype_peer_limit_is_enforced() {
        let (gateway_private, _) = keypair(61);
        let (_, peer_a) = keypair(62);
        let (_, peer_b) = keypair(63);
        let (_, peer_c) = keypair(64);
        let (_, peer_d) = keypair(65);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();

        registry.add_peer(&peer_a, "10.77.0.2").unwrap();
        registry.add_peer(&peer_b, "10.77.0.3").unwrap();
        registry.add_peer(&peer_c, "10.77.0.4").unwrap();
        assert!(registry.add_peer(&peer_d, "10.77.0.5").is_err());
        assert_eq!(registry.peer_count(), MAX_PROTOTYPE_PEERS);
    }
}

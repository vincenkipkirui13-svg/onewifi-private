//! Bounded multi-peer WireGuard session registry.
//!
//! This module owns bounded BoringTun peer sessions, authenticates incoming
//! datagrams, and tracks each peer's assigned IPv4 address and flow ownership.
//! The shared UDP listener and Android socket broker perform the experimental
//! TCP/UDP egress path. Full end-to-end reachability remains unverified.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

use crate::flow_policy::FlowPolicy;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};

pub const MAX_GATEWAY_PEERS: usize = 16;
const FIRST_PEER_IP: u32 = 0x0A4D0002; // 10.77.0.2
const LAST_PEER_IP: u32 = 0x0A4D00FE;  // 10.77.0.254

struct PeerSession {
    _tunnel: Tunn,
    assigned_ip: Ipv4Addr,
    _public_key: PublicKey,
    index: u32,
    endpoint: Option<SocketAddr>,
}

/// An owned result from the gateway packet processor.
#[derive(Debug, PartialEq, Eq)]
pub enum GatewayPacketResult {
    /// An encrypted WireGuard datagram to send back through the shared UDP socket.
    SendToNetwork { peer_public_key: String, endpoint: SocketAddr, packets: Vec<Vec<u8>> },
    /// An authenticated inner IPv4 packet. It is NOT forwarded to the internet yet.
    DecapsulatedIpv4 { peer_public_key: String, packet: Vec<u8>, destination: Ipv4Addr },
    /// An authenticated inner IPv6 packet. It is NOT forwarded to the internet yet.
    DecapsulatedIpv6 { packet: Vec<u8>, destination: std::net::Ipv6Addr },
    /// A valid packet that produced no immediate output.
    Accepted,
    /// A malformed, unknown, or cryptographically rejected datagram.
    Dropped,
}

/// Owns one gateway identity and multiple independent WireGuard peer sessions.
/// Packet I/O is handled by the shared UDP socket. Endpoint tracking is
/// updated only after BoringTun accepts a handshake or authenticated data packet.
pub struct MultiPeerSessionRegistry {
    gateway_private_key: StaticSecret,
    peers: HashMap<String, PeerSession>,
    peer_by_index: HashMap<u32, String>,
    ip_owners: HashMap<Ipv4Addr, String>,
    next_index: u32,
    flow_policy: FlowPolicy,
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
            peer_by_index: HashMap::new(),
            ip_owners: HashMap::new(),
            next_index: 1,
            flow_policy: FlowPolicy::new(4096).expect("fixed flow capacity is valid"),
        })
    }

    pub fn add_peer(
        &mut self,
        peer_public_key_base64: &str,
        assigned_ip: &str,
    ) -> Result<(), String> {
        if self.peers.len() >= MAX_GATEWAY_PEERS {
            return Err("Gateway peer capacity reached.".into());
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
        let peer_index = self.next_index;
        let tunnel = Tunn::new(
            self.gateway_private_key.clone(),
            public_key.clone(),
            None,
            Some(25),
            peer_index,
            None,
        )
        .map_err(|_| "Could not create the WireGuard peer session.".to_string())?;
        self.next_index = self.next_index.checked_add(1)
            .ok_or_else(|| "WireGuard peer index space exhausted.".to_string())?;

        self.ip_owners.insert(ip, peer_public_key_base64.to_string());
        self.peer_by_index.insert(peer_index, peer_public_key_base64.to_string());
        self.peers.insert(
            peer_public_key_base64.to_string(),
            PeerSession { _tunnel: tunnel, assigned_ip: ip, _public_key: public_key, index: peer_index, endpoint: None },
        );
        Ok(())
    }

    pub fn remove_peer(&mut self, peer_public_key_base64: &str) -> bool {
        let Some(peer) = self.peers.remove(peer_public_key_base64) else {
            return false;
        };
        self.ip_owners.remove(&peer.assigned_ip);
        self.peer_by_index.remove(&peer.index);
        self.flow_policy.revoke_peer(peer_public_key_base64);
        true
    }

    pub fn contains_peer(&self, peer_public_key_base64: &str) -> bool {
        self.peers.contains_key(peer_public_key_base64)
    }

    /// Resolve an authenticated virtual source address to its registered peer.
    /// Callers must only use this for packets already decapsulated by BoringTun.
    pub fn peer_for_assigned_ip(&self, address: Ipv4Addr) -> Option<&str> {
        self.ip_owners.get(&address).map(String::as_str)
    }

    /// Check whether a peer still owns the supplied virtual source address.
    pub fn owns_assigned_ip(&self, peer_public_key_base64: &str, address: Ipv4Addr) -> bool {
        self.ip_owners.get(&address).is_some_and(|owner| owner == peer_public_key_base64)
    }

    /// Verify both peer address ownership and the exact admitted TCP five-tuple.
    pub fn owns_tcp_flow(
        &mut self,
        peer_public_key_base64: &str,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        source_port: u16,
        destination_port: u16,
    ) -> bool {
        self.owns_assigned_ip(peer_public_key_base64, source)
            && self.flow_policy.owns_tcp_flow(
                peer_public_key_base64,
                source,
                destination,
                source_port,
                destination_port,
                Instant::now(),
            )
    }

    pub fn peer_owns_address(&self, peer_public_key_base64: &str, address: &str) -> bool {
        let Ok(ip) = address.parse::<Ipv4Addr>() else {
            return false;
        };
        self.ip_owners.get(&ip).is_some_and(|owner| owner == peer_public_key_base64)
    }

    /// Process one inbound WireGuard datagram against this gateway's peer sessions.
    ///
    /// Receiver-index-bearing packets are tried against exactly one peer. A
    /// handshake initiation has no receiver index, so it is tried against the
    /// bounded peer set. The receiver index is only a lookup hint: BoringTun
    /// still performs cryptographic authentication before any plaintext exits.
    ///
    /// The caller owns the shared UDP socket and must send every
    /// SendToNetwork result to the datagram's source SocketAddr. Endpoint
    /// changes are accepted only after BoringTun returns a non-error
    /// result for the selected peer. Forwarding remains a separate milestone.
    pub fn process_datagram(
        &mut self,
        source: SocketAddr,
        datagram: &[u8],
    ) -> GatewayPacketResult {
        let receiver_index = match Self::receiver_index_hint(datagram) {
            Ok(index) => index,
            Err(_) => return GatewayPacketResult::Dropped,
        };

        let candidate_keys: Vec<String> = match receiver_index {
            Some(index) => match self.peer_for_receiver_index(index) {
                Some(key) => vec![key.to_string()],
                None => return GatewayPacketResult::Dropped,
            },
            None => self.peers.keys().cloned().collect(),
        };

        for peer_key in candidate_keys {
            let Some(peer) = self.peers.get_mut(&peer_key) else {
                continue;
            };
            let mut output = vec![0u8; 65_535];
            let result = peer._tunnel.decapsulate(Some(source.ip()), datagram, &mut output);
            match result {
                TunnResult::Done => {
                    if receiver_index.is_some() {
                        return GatewayPacketResult::Accepted;
                    }
                    continue;
                },
                TunnResult::Err(_) => continue,
                TunnResult::WriteToNetwork(packet) => {
                    let mut packets = vec![packet.to_vec()];
                    loop {
                        match peer._tunnel.decapsulate(None, &[], &mut output) {
                            TunnResult::WriteToNetwork(queued) => packets.push(queued.to_vec()),
                            TunnResult::Done => break,
                            TunnResult::Err(_) => return GatewayPacketResult::Dropped,
                            TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {
                                return GatewayPacketResult::Dropped;
                            }
                        }
                    }
                    return GatewayPacketResult::SendToNetwork {
                        peer_public_key: peer_key,
                        endpoint: source,
                        packets,
                    };
                }
                TunnResult::WriteToTunnelV4(packet, _tunnel_address) => {
                    if !ipv4_source_matches(packet, peer.assigned_ip) {
                        return GatewayPacketResult::Dropped;
                    }
                    // BoringTun's auxiliary IPv4 address is the tunnel-side
                    // source/peer address, not the packet's remote destination.
                    // Read the actual destination from the validated IPv4 header.
                    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                    // The gateway stack currently supports only authenticated
                    // TCP and UDP flows. Do not inject ICMP or any other IPv4
                    // protocol into the userspace stack: ICMP handling and its
                    // return-path ownership policy are not implemented.
                    if !packet.get(9).is_some_and(|protocol| *protocol == 6 || *protocol == 17) {
                        return GatewayPacketResult::Dropped;
                    }
                    if self.flow_policy.authorize_outbound(
                        &peer_key,
                        peer.assigned_ip,
                        packet,
                        Instant::now(),
                    ).is_err() {
                        return GatewayPacketResult::Dropped;
                    }
                    peer.endpoint = Some(source);
                    return GatewayPacketResult::DecapsulatedIpv4 {
                        peer_public_key: peer_key.clone(),
                        packet: packet.to_vec(),
                        destination,
                    };
                }
                TunnResult::WriteToTunnelV6(_, _) => return GatewayPacketResult::Dropped,
            }
        }
        GatewayPacketResult::Dropped
    }

    /// Encrypt a reply only for the authenticated peer that owns its exact
    /// reverse TCP/UDP flow. The packet must already be addressed to that
    /// peer's assigned tunnel IP. This does not perform NAT or internet egress.
    pub fn encapsulate_return_packet(
        &mut self,
        packet: &[u8],
    ) -> Result<(SocketAddr, Vec<u8>), &'static str> {
        let peer_key = self.flow_policy.authorize_return(packet, Instant::now())?;
        let peer = self.peers.get_mut(&peer_key)
            .ok_or("The flow owner is no longer a registered peer.")?;
        let endpoint = peer.endpoint
            .ok_or("The flow owner has no authenticated UDP endpoint.")?;
        let mut output = vec![0u8; 65_535];
        match peer._tunnel.encapsulate(packet, &mut output) {
            TunnResult::WriteToNetwork(encrypted) => Ok((endpoint, encrypted.to_vec())),
            TunnResult::Err(_) => Err("WireGuard could not encrypt the return packet."),
            TunnResult::Done => Err("WireGuard did not produce a return packet."),
            TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {
                Err("Unexpected tunnel output while encrypting a return packet.")
            }
        }
    }

    /// Return the most recently authenticated UDP endpoint for a peer.
    pub fn peer_endpoint(&self, peer_public_key_base64: &str) -> Option<SocketAddr> {
        self.peers.get(peer_public_key_base64).and_then(|peer| peer.endpoint)
    }

    /// Advance WireGuard timers and collect encrypted packets for known endpoints.
    pub fn poll_timers(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut outgoing = Vec::new();
        for peer in self.peers.values_mut() {
            let Some(endpoint) = peer.endpoint else { continue };
            let mut output = vec![0u8; 65_535];
            match peer._tunnel.update_timers(&mut output) {
                TunnResult::WriteToNetwork(packet) => {
                    outgoing.push((endpoint, packet.to_vec()));
                    loop {
                        match peer._tunnel.decapsulate(None, &[], &mut output) {
                            TunnResult::WriteToNetwork(queued) => outgoing.push((endpoint, queued.to_vec())),
                            TunnResult::Done | TunnResult::Err(_) => break,
                            TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => break,
                        }
                    }
                }
                TunnResult::Done
                | TunnResult::Err(_)
                | TunnResult::WriteToTunnelV4(_, _)
                | TunnResult::WriteToTunnelV6(_, _) => {}
            }
        }
        outgoing
    }

    pub fn peer_count(&self) -> usize { self.peers.len() }

    pub fn flow_count(&self) -> usize { self.flow_policy.len() }

    pub fn peer_for_receiver_index(&self, receiver_index: u32) -> Option<&str> {
        self.peer_by_index.get(&(receiver_index >> 8)).map(String::as_str)
    }

    pub fn receiver_index_hint(datagram: &[u8]) -> Result<Option<u32>, String> {
        match Tunn::parse_incoming_packet(datagram)
            .map_err(|_| "Malformed WireGuard packet.".to_string())?
        {
            Packet::HandshakeInit(_) => Ok(None),
            Packet::HandshakeResponse(packet) => Ok(Some(packet.receiver_idx)),
            Packet::PacketCookieReply(packet) => Ok(Some(packet.receiver_idx)),
            Packet::PacketData(packet) => Ok(Some(packet.receiver_idx)),
        }
    }
}

fn ipv4_source_matches(packet: &[u8], expected_source: Ipv4Addr) -> bool {
    if packet.len() < 20 || packet[0] >> 4 != 4 { return false; }
    let header_length = usize::from(packet[0] & 0x0f) * 4;
    if header_length < 20 || packet.len() < header_length { return false; }
    let total_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_length < header_length || total_length != packet.len() { return false; }
    let actual_source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    actual_source == expected_source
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

    #[test]
    fn ipv4_source_validation_rejects_malformed_lengths_and_headers() {
        let expected = Ipv4Addr::new(10, 77, 0, 2);
        let mut valid = vec![0u8; 20];
        valid[0] = 0x45;
        valid[2..4].copy_from_slice(&20u16.to_be_bytes());
        valid[12..16].copy_from_slice(&[10, 77, 0, 2]);
        assert!(ipv4_source_matches(&valid, expected));
        let mut short_total_length = valid.clone();
        short_total_length[2..4].copy_from_slice(&19u16.to_be_bytes());
        assert!(!ipv4_source_matches(&short_total_length, expected));
        let mut oversized_total_length = valid.clone();
        oversized_total_length[2..4].copy_from_slice(&21u16.to_be_bytes());
        assert!(!ipv4_source_matches(&oversized_total_length, expected));
        let mut invalid_header_length = valid.clone();
        invalid_header_length[0] = 0x44;
        assert!(!ipv4_source_matches(&invalid_header_length, expected));
        let mut wrong_source = valid.clone();
        wrong_source[12..16].copy_from_slice(&[10, 77, 0, 3]);
        assert!(!ipv4_source_matches(&wrong_source, expected));
        assert!(!ipv4_source_matches(&valid[..19], expected));
    }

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
        assert_eq!(registry.peer_for_receiver_index(1 << 8), Some(peer_a.as_str()));
        assert_eq!(registry.peer_for_receiver_index(2 << 8), Some(peer_b.as_str()));
        assert_eq!(registry.peer_for_receiver_index(99 << 8), None);
    }

    #[test]
    fn endpoint_is_pinned_only_after_authenticated_peer_data() {
        let (gateway_private, gateway_public) = keypair(71);
        let (remote_private, remote_public) = keypair(72);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
        registry.add_peer(&remote_public, "10.77.0.2").unwrap();
        let remote_private_bytes: [u8; 32] = STANDARD.decode(remote_private).unwrap().try_into().unwrap();
        let gateway_public_bytes: [u8; 32] = STANDARD.decode(gateway_public).unwrap().try_into().unwrap();
        let mut remote = Tunn::new(StaticSecret::from(remote_private_bytes), PublicKey::from(gateway_public_bytes), None, None, 7, None).unwrap();
        let source = SocketAddr::from(([192, 0, 2, 10], 51820));
        let mut initiation_buffer = [0u8; 256];
        let initiation = match remote.format_handshake_initiation(&mut initiation_buffer, false) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected handshake initiation, got {other:?}"),
        };
        let response = registry.process_datagram(source, &initiation);
        let GatewayPacketResult::SendToNetwork { packets, endpoint, .. } = response else { panic!("Expected a handshake response."); };
        assert_eq!(endpoint, source);
        assert_eq!(registry.peer_endpoint(&remote_public), None);
        let mut remote_output = [0u8; 256];
        for packet in packets { let _ = remote.decapsulate(Some(source.ip()), &packet, &mut remote_output); }
        let mut inner_packet = vec![0u8; 28];
        inner_packet[0] = 0x45;
        inner_packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        inner_packet[8] = 64;
        inner_packet[9] = 17; // UDP is supported by the gateway egress policy.
        inner_packet[12..16].copy_from_slice(&[10, 77, 0, 2]);
        inner_packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        inner_packet[20..22].copy_from_slice(&40000u16.to_be_bytes());
        inner_packet[22..24].copy_from_slice(&53u16.to_be_bytes());
        inner_packet[24..26].copy_from_slice(&8u16.to_be_bytes());
        // The flow-policy admission gate validates the IPv4 header checksum.
        let mut checksum_sum = 0u32;
        for word in inner_packet[..20].chunks_exact(2) {
            checksum_sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while (checksum_sum >> 16) != 0 {
            checksum_sum = (checksum_sum & 0xffff) + (checksum_sum >> 16);
        }
        inner_packet[10..12].copy_from_slice(&(!(checksum_sum as u16)).to_be_bytes());
        let mut encrypted_buffer = [0u8; 256];
        let encrypted = match remote.encapsulate(&inner_packet, &mut encrypted_buffer) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected encrypted WireGuard data, got {other:?}"),
        };
        let accepted = registry.process_datagram(source, &encrypted);
        assert!(matches!(accepted, GatewayPacketResult::DecapsulatedIpv4 { .. }));
        assert_eq!(registry.peer_endpoint(&remote_public), Some(source));
        inner_packet[12..16].copy_from_slice(&[10, 77, 0, 99]);
        let spoofed = match remote.encapsulate(&inner_packet, &mut encrypted_buffer) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            other => panic!("Expected encrypted spoofed packet, got {other:?}"),
        };
        let rejected = registry.process_datagram(source, &spoofed);
        assert_eq!(rejected, GatewayPacketResult::Dropped);
        assert_eq!(registry.peer_endpoint(&remote_public), Some(source));
    }

    #[test]
    fn rejected_datagrams_cannot_change_a_peer_endpoint() {
        let (gateway_private, _) = keypair(73);
        let (_, remote_public) = keypair(74);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
        registry.add_peer(&remote_public, "10.77.0.2").unwrap();
        let result = registry.process_datagram(SocketAddr::from(([203, 0, 113, 9], 40000)), &[1, 2, 3, 4]);
        assert_eq!(result, GatewayPacketResult::Dropped);
        assert_eq!(registry.peer_endpoint(&remote_public), None);
    }

    #[test]
    fn malformed_wireguard_datagrams_are_rejected() {
        assert!(MultiPeerSessionRegistry::receiver_index_hint(&[1, 2, 3]).is_err());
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
        assert_eq!(registry.peer_for_receiver_index(1 << 8), None);
        assert_eq!(registry.peer_for_receiver_index(2 << 8), Some(peer_b.as_str()));
        assert!(registry.peer_owns_address(&peer_b, "10.77.0.3"));
    }

    #[test]
    fn gateway_peer_capacity_is_enforced() {
        let (gateway_private, _) = keypair(61);
        let mut registry = MultiPeerSessionRegistry::new(&gateway_private).unwrap();
        for index in 0..MAX_GATEWAY_PEERS {
            let (_, peer_public) = keypair(100 + index as u8);
            let address = Ipv4Addr::from(0x0A4D0002u32 + index as u32).to_string();
            registry.add_peer(&peer_public, &address).unwrap();
        }
        let (_, overflow_peer) = keypair(120);
        let overflow_address = Ipv4Addr::from(
            0x0A4D0002u32 + MAX_GATEWAY_PEERS as u32
        ).to_string();
        assert_eq!(
            registry.add_peer(&overflow_peer, &overflow_address),
            Err("Gateway peer capacity reached.".to_string())
        );
        assert_eq!(registry.peer_count(), MAX_GATEWAY_PEERS);
    }
}

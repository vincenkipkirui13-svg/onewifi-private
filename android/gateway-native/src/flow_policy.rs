//! Bounded, dependency-free flow ownership policy for the gateway packet path.
//!
//! The policy records which authenticated peer initiated a TCP/UDP IPv4 flow
//! and authorizes only matching reverse packets to return to that same peer.
//! Socket creation and the experimental egress/NAT boundary live in the shared
//! UDP listener and Android socket broker; end-to-end reachability is unverified.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_FLOW_TABLE_CAPACITY: usize = 4096;
const MAX_PEER_ID_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowTuple {
    protocol: Protocol,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
}

impl FlowTuple {
    fn reverse(self) -> Self {
        Self {
            protocol: self.protocol,
            source: self.destination,
            destination: self.source,
            source_port: self.destination_port,
            destination_port: self.source_port,
        }
    }

    fn idle_timeout(self) -> Duration {
        match self.protocol {
            Protocol::Tcp => TCP_IDLE_TIMEOUT,
            Protocol::Udp => UDP_IDLE_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug)]
struct FlowRecord {
    peer_id: String,
    last_seen: Instant,
}

/// A deliberately small, bounded ownership table. A full table rejects new
/// flows rather than evicting a live peer's state and risking misdelivery.
pub struct FlowPolicy {
    flows: HashMap<FlowTuple, FlowRecord>,
    max_flows: usize,
}

impl FlowPolicy {
    pub fn new(max_flows: usize) -> Result<Self, &'static str> {
        if max_flows == 0 || max_flows > MAX_FLOW_TABLE_CAPACITY {
            return Err("Flow table capacity must be between 1 and 4096.");
        }
        Ok(Self {
            flows: HashMap::with_capacity(max_flows),
            max_flows,
        })
    }

    /// Authorize an outbound TCP/UDP packet from one peer and register its flow.
    /// The assigned tunnel address is checked before any flow state is created.
    pub fn authorize_outbound(
        &mut self,
        peer_id: &str,
        assigned_ip: Ipv4Addr,
        packet: &[u8],
        now: Instant,
    ) -> Result<(), &'static str> {
        if peer_id.is_empty() || peer_id.len() > MAX_PEER_ID_BYTES {
            return Err("Peer identity must contain between 1 and 128 bytes.");
        }
        let tuple = parse_ipv4_transport(packet)?;
        if tuple.source != assigned_ip {
            return Err("Packet source does not match the authenticated peer address.");
        }
        // Apply the public-destination policy only to new outbound requests.
        // Return packets must be allowed to target the peer's private tunnel IP.
        if !is_globally_routable_ipv4(tuple.destination) {
            return Err("Special-use or non-public IPv4 destinations are not allowed.");
        }
        self.expire(now);

        if let Some(record) = self.flows.get_mut(&tuple) {
            if record.peer_id != peer_id {
                return Err("Flow tuple is already owned by another peer.");
            }
            record.last_seen = now;
            return Ok(());
        }
        if self.flows.len() >= self.max_flows {
            return Err("Flow table capacity reached.");
        }
        self.flows.insert(tuple, FlowRecord {
            peer_id: peer_id.to_owned(),
            last_seen: now,
        });
        Ok(())
    }

    /// Return the owning peer only when an exact reverse TCP/UDP tuple exists.
    /// Unknown, expired, malformed, or unrelated packets are rejected.
    pub fn authorize_return(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Result<String, &'static str> {
        let reverse_tuple = parse_ipv4_transport(packet)?;
        self.expire(now);
        let outbound_tuple = reverse_tuple.reverse();
        let record = self.flows.get_mut(&outbound_tuple)
            .ok_or("No authenticated peer owns this return flow.")?;
        record.last_seen = now;
        Ok(record.peer_id.clone())
    }

    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.flows.len();
        self.flows.retain(|tuple, record| {
            now.saturating_duration_since(record.last_seen) < tuple.idle_timeout()
        });
        before - self.flows.len()
    }

    /// Remove every flow owned by a peer after its assignment is revoked.
    /// This prevents late return packets from being delivered to a removed peer.
    pub fn revoke_peer(&mut self, peer_id: &str) -> usize {
        let before = self.flows.len();
        self.flows.retain(|_, record| record.peer_id != peer_id);
        before - self.flows.len()
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Confirm that an accepted TCP stream matches a currently authorized
    /// outbound five-tuple owned by the same authenticated peer.
    pub fn owns_tcp_flow(
        &mut self,
        peer_id: &str,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        source_port: u16,
        destination_port: u16,
        now: Instant,
    ) -> bool {
        self.expire(now);
        let tuple = FlowTuple {
            protocol: Protocol::Tcp,
            source,
            destination,
            source_port,
            destination_port,
        };
        self.flows.get_mut(&tuple).is_some_and(|record| {
            if record.peer_id == peer_id {
                record.last_seen = now;
                true
            } else {
                false
            }
        })
    }
}

fn ipv4_header_checksum_valid(header: &[u8]) -> bool {
    if header.len() != 20 { return false; }
    let mut sum = 0u32;
    for word in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Validate TCP/UDP checksums against the IPv4 pseudo-header.
/// IPv4 UDP explicitly permits a zero checksum; TCP does not.
fn transport_checksum_valid(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    segment: &[u8],
) -> bool {
    if protocol == 17 && segment.len() >= 8 && segment[6] == 0 && segment[7] == 0 {
        return true;
    }
    let mut sum = 0u64;
    let mut add_words = |bytes: &[u8]| {
        for word in bytes.chunks(2) {
            let value = if word.len() == 2 {
                u16::from_be_bytes([word[0], word[1]])
            } else {
                u16::from_be_bytes([word[0], 0])
            };
            sum += u64::from(value);
        }
    };
    add_words(&source.octets());
    add_words(&destination.octets());
    add_words(&[0, protocol]);
    add_words(&(segment.len() as u16).to_be_bytes());
    add_words(segment);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}


/// Defense-in-depth destination filter. Android repeats this policy immediately
/// before creating a physical-Wi-Fi socket; rejecting here prevents private,
/// link-local, documentation, and special-use destinations from entering the
/// egress broker queue at all.
fn is_globally_routable_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 { return false; }
    if a == 100 && (64..=127).contains(&b) { return false; }
    if a == 169 && b == 254 { return false; }
    if a == 172 && (16..=31).contains(&b) { return false; }
    if a == 192 && b == 0 && (c == 0 || c == 2) { return false; }
    if a == 192 && b == 168 { return false; }
    if a == 192 && b == 31 && c == 196 { return false; }
    if a == 192 && b == 52 && c == 193 { return false; }
    if a == 192 && b == 88 && c == 99 { return false; }
    if a == 192 && b == 175 && c == 48 { return false; }
    if a == 198 && (b == 18 || b == 19) { return false; }
    if a == 198 && b == 51 && c == 100 { return false; }
    if a == 203 && b == 0 && c == 113 { return false; }
    true
}

/// Parse a complete, unfragmented IPv4 TCP/UDP packet into its five-tuple.
/// Fragmentation is rejected until reassembly is explicitly implemented.
fn parse_ipv4_transport(packet: &[u8]) -> Result<FlowTuple, &'static str> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Err("Malformed IPv4 header.");
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    // The current egress path supports only a plain IPv4 header; rejecting
    // options avoids ambiguous source-routing semantics.
    if header_len != 20 || header_len > packet.len() {
        return Err("IPv4 options are not supported by gateway egress.");
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len != packet.len() || total_len < header_len {
        return Err("IPv4 total length does not match packet size.");
    }
    let fragment_field = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment_field & 0xbfff != 0 {
        return Err("Reserved or fragmented IPv4 packets are not supported.");
    }
    if !ipv4_header_checksum_valid(&packet[..header_len]) {
        return Err("IPv4 header checksum is invalid.");
    }

    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if source.is_unspecified() || source.is_multicast() || source == Ipv4Addr::BROADCAST
        || destination.is_unspecified() || destination.is_multicast()
        || destination == Ipv4Addr::BROADCAST
    {
        return Err("Unspecified, multicast, or broadcast addresses are not allowed.");
    }

    let transport = &packet[header_len..total_len];
    let (protocol, source_port, destination_port) = match packet[9] {
        6 => {
            if transport.len() < 20 {
                return Err("Truncated TCP header.");
            }
            let tcp_header_len = usize::from(transport[12] >> 4) * 4;
            if tcp_header_len < 20 || tcp_header_len > transport.len() {
                return Err("Invalid TCP header length.");
            }
            if !transport_checksum_valid(source, destination, 6, transport) {
                return Err("TCP checksum is invalid.");
            }
            (Protocol::Tcp,
             u16::from_be_bytes([transport[0], transport[1]]),
             u16::from_be_bytes([transport[2], transport[3]]))
        }
        17 => {
            if transport.len() < 8 {
                return Err("Truncated UDP header.");
            }
            let udp_len = usize::from(u16::from_be_bytes([transport[4], transport[5]]));
            if udp_len != transport.len() || udp_len < 8 {
                return Err("Invalid UDP length.");
            }
            if !transport_checksum_valid(source, destination, 17, transport) {
                return Err("UDP checksum is invalid.");
            }
            (Protocol::Udp,
             u16::from_be_bytes([transport[0], transport[1]]),
             u16::from_be_bytes([transport[2], transport[3]]))
        }
        _ => return Err("Only TCP and UDP flows are supported by this policy."),
    };
    if source_port == 0 || destination_port == 0 {
        return Err("Transport ports must be nonzero.");
    }

    Ok(FlowTuple { protocol, source, destination, source_port, destination_port })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER_A: &str = "peer-a";
    const PEER_B: &str = "peer-b";
    const A_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
    const B_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 3);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

    fn packet(protocol: u8, source: Ipv4Addr, destination: Ipv4Addr,
              source_port: u16, destination_port: u16) -> Vec<u8> {
        let transport_len = if protocol == 6 { 20 } else { 8 };
        let mut bytes = vec![0u8; 20 + transport_len];
        bytes[0] = 0x45;
        let packet_len = bytes.len() as u16;
        bytes[2..4].copy_from_slice(&packet_len.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = protocol;
        bytes[12..16].copy_from_slice(&source.octets());
        bytes[16..20].copy_from_slice(&destination.octets());
        bytes[20..22].copy_from_slice(&source_port.to_be_bytes());
        bytes[22..24].copy_from_slice(&destination_port.to_be_bytes());
        if protocol == 6 {
            bytes[32] = 0x50;
        } else {
            bytes[24..26].copy_from_slice(&(8u16).to_be_bytes());
        }
        let mut sum = 0u32;
        for word in bytes[..20].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        bytes[10..12].copy_from_slice(&checksum.to_be_bytes());

        // Construct valid transport checksums so policy tests exercise the
        // same validation path as packets emitted by a real tunnel peer.
        let transport = &bytes[20..];
        let source_octets = source.octets();
        let destination_octets = destination.octets();
        let protocol_bytes = [0, protocol];
        let length_bytes = (transport.len() as u16).to_be_bytes();
        let mut pseudo_sum = 0u64;
        for word in [
            source_octets.as_slice(),
            destination_octets.as_slice(),
            protocol_bytes.as_slice(),
            length_bytes.as_slice(),
            transport,
        ].into_iter().flat_map(|part| part.chunks(2)) {
            let value = if word.len() == 2 { u16::from_be_bytes([word[0], word[1]]) }
                else { u16::from_be_bytes([word[0], 0]) };
            pseudo_sum += u64::from(value);
        }
        while (pseudo_sum >> 16) != 0 {
            pseudo_sum = (pseudo_sum & 0xffff) + (pseudo_sum >> 16);
        }
        let mut transport_checksum = !(pseudo_sum as u16);
        if transport_checksum == 0 { transport_checksum = 0xffff; }
        let checksum_offset = if protocol == 6 { 36 } else { 26 };
        bytes[checksum_offset..checksum_offset + 2]
            .copy_from_slice(&transport_checksum.to_be_bytes());
        bytes
    }

    #[test]
    fn rejects_invalid_tcp_and_udp_transport_checksums() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(8).unwrap();

        let mut bad_tcp = packet(6, A_IP, SERVER_IP, 41000, 443);
        bad_tcp[36] ^= 0x01;
        assert!(policy.authorize_outbound(PEER_A, A_IP, &bad_tcp, now).is_err());

        let mut bad_udp = packet(17, A_IP, SERVER_IP, 41001, 53);
        bad_udp[26] ^= 0x01;
        assert!(policy.authorize_outbound(PEER_A, A_IP, &bad_udp, now).is_err());
        assert!(policy.is_empty());
    }

    #[test]
    fn rejects_non_public_and_special_use_ipv4_egress_destinations() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(32).unwrap();
        let blocked = [
            "0.1.2.3", "10.1.2.3", "100.64.0.1", "127.0.0.1",
            "169.254.1.1", "172.16.0.1", "192.0.0.1", "192.0.2.1",
            "192.31.196.1", "192.52.193.1", "192.88.99.1",
            "192.168.1.1", "192.175.48.1", "198.18.0.1",
            "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
        ];
        for (index, address) in blocked.iter().enumerate() {
            let destination = address.parse().unwrap();
            let packet = packet(
                17, A_IP, destination, 52000 + index as u16, 53,
            );
            assert!(
                policy.authorize_outbound(PEER_A, A_IP, &packet, now).is_err(),
                "{address} must not enter the egress flow table",
            );
        }
        assert!(policy.is_empty());
    }

    #[test]
    fn accepts_public_ipv4_egress_destinations() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(4).unwrap();
        for (index, address) in ["1.1.1.1", "8.8.8.8", "192.0.1.1"].iter().enumerate() {
            let destination = address.parse().unwrap();
            let packet = packet(17, A_IP, destination, 53000 + index as u16, 53);
            policy.authorize_outbound(PEER_A, A_IP, &packet, now).unwrap();
        }
        assert_eq!(policy.len(), 3);
    }

    #[test]
    fn accepts_ipv4_udp_packets_with_checksum_disabled() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(2).unwrap();
        let mut packet = packet(17, A_IP, SERVER_IP, 41002, 53);
        packet[26] = 0;
        packet[27] = 0;
        policy.authorize_outbound(PEER_A, A_IP, &packet, now).unwrap();
    }

    #[test]
    fn rejects_ipv4_options_reserved_flags_and_invalid_header_checksum() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(8).unwrap();
        let valid = packet(17, A_IP, SERVER_IP, 41000, 53);
        let mut reserved_flag = valid.clone();
        reserved_flag[6..8].copy_from_slice(&0x8000u16.to_be_bytes());
        assert!(policy.authorize_outbound(PEER_A, A_IP, &reserved_flag, now).is_err());
        let mut bad_checksum = valid.clone();
        bad_checksum[8] ^= 1;
        assert!(policy.authorize_outbound(PEER_A, A_IP, &bad_checksum, now).is_err());
        let mut options = valid;
        options[0] = 0x46;
        assert!(policy.authorize_outbound(PEER_A, A_IP, &options, now).is_err());
        assert!(policy.is_empty());
    }

    #[test]
    fn return_packets_are_delivered_only_to_the_initiating_peer() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(8).unwrap();
        let outbound = packet(17, A_IP, SERVER_IP, 41000, 53);
        let reply = packet(17, SERVER_IP, A_IP, 53, 41000);

        policy.authorize_outbound(PEER_A, A_IP, &outbound, now).unwrap();
        assert_eq!(policy.authorize_return(&reply, now).unwrap(), PEER_A);
        assert!(policy.authorize_return(
            &packet(17, SERVER_IP, B_IP, 53, 41000), now
        ).is_err());
        assert!(policy.authorize_return(
            &packet(17, SERVER_IP, A_IP, 53, 41001), now
        ).is_err());
        assert_eq!(policy.len(), 1);
    }

    #[test]
    fn peer_cannot_register_a_flow_using_another_peers_tunnel_address() {
        let mut policy = FlowPolicy::new(8).unwrap();
        let forged = packet(6, B_IP, SERVER_IP, 42000, 443);
        assert!(policy.authorize_outbound(PEER_A, A_IP, &forged, Instant::now()).is_err());
        assert!(policy.is_empty());
    }

    #[test]
    fn flow_capacity_rejects_new_flows_without_evicting_existing_owner() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(1).unwrap();
        let first = packet(17, A_IP, SERVER_IP, 43000, 53);
        let second = packet(17, B_IP, SERVER_IP, 43001, 53);
        policy.authorize_outbound(PEER_A, A_IP, &first, now).unwrap();
        assert!(policy.authorize_outbound(PEER_B, B_IP, &second, now).is_err());
        assert_eq!(policy.authorize_return(
            &packet(17, SERVER_IP, A_IP, 53, 43000), now
        ).unwrap(), PEER_A);
    }

    #[test]
    fn expired_flows_cannot_authorize_late_replies() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(2).unwrap();
        let outbound = packet(17, A_IP, SERVER_IP, 44000, 53);
        let reply = packet(17, SERVER_IP, A_IP, 53, 44000);
        policy.authorize_outbound(PEER_A, A_IP, &outbound, now).unwrap();
        let later = now + UDP_IDLE_TIMEOUT + Duration::from_secs(1);
        assert!(policy.authorize_return(&reply, later).is_err());
        assert!(policy.is_empty());
    }

    #[test]
    fn accepts_ipv4_dont_fragment_flag() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(2).unwrap();
        let mut packet = packet(17, A_IP, SERVER_IP, 45001, 53);
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        packet[10] = 0;
        packet[11] = 0;
        let mut sum = 0u32;
        for word in packet[..20].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        policy.authorize_outbound(PEER_A, A_IP, &packet, now).unwrap();
    }

    #[test]
    fn malformed_fragmented_and_unsupported_packets_are_rejected() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(4).unwrap();
        let mut bad_length = packet(17, A_IP, SERVER_IP, 45000, 53);
        bad_length[2..4].copy_from_slice(&19u16.to_be_bytes());
        assert!(policy.authorize_outbound(PEER_A, A_IP, &bad_length, now).is_err());

        let mut fragmented = packet(17, A_IP, SERVER_IP, 45000, 53);
        fragmented[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        fragmented[10] = 0;
        fragmented[11] = 0;
        let mut fragment_sum = 0u32;
        for word in fragmented[..20].chunks_exact(2) {
            fragment_sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while (fragment_sum >> 16) != 0 {
            fragment_sum = (fragment_sum & 0xffff) + (fragment_sum >> 16);
        }
        fragmented[10..12].copy_from_slice(&(!(fragment_sum as u16)).to_be_bytes());
        assert!(policy.authorize_outbound(PEER_A, A_IP, &fragmented, now).is_err());

        let icmp = packet(1, A_IP, SERVER_IP, 45000, 53);
        assert!(policy.authorize_outbound(PEER_A, A_IP, &icmp, now).is_err());
        assert!(policy.is_empty());
    }

    #[test]
    fn flow_table_capacity_and_peer_identity_are_hard_bounded() {
        assert!(FlowPolicy::new(0).is_err());
        assert!(FlowPolicy::new(MAX_FLOW_TABLE_CAPACITY + 1).is_err());
        assert!(FlowPolicy::new(MAX_FLOW_TABLE_CAPACITY).is_ok());

        let now = Instant::now();
        let mut policy = FlowPolicy::new(2).unwrap();
        let outbound = packet(17, A_IP, SERVER_IP, 47000, 53);
        let oversized_peer_id = "x".repeat(MAX_PEER_ID_BYTES + 1);
        assert!(policy.authorize_outbound(
            &oversized_peer_id, A_IP, &outbound, now
        ).is_err());
        assert!(policy.authorize_outbound("", A_IP, &outbound, now).is_err());
        assert!(policy.is_empty());
    }

    #[test]
    fn tcp_return_packets_are_bound_to_the_exact_initiating_peer_and_tuple() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(4).unwrap();
        let outbound = packet(6, A_IP, SERVER_IP, 48000, 443);
        let valid_reply = packet(6, SERVER_IP, A_IP, 443, 48000);
        let wrong_peer_reply = packet(6, SERVER_IP, B_IP, 443, 48000);
        let wrong_port_reply = packet(6, SERVER_IP, A_IP, 443, 48001);

        policy.authorize_outbound(PEER_A, A_IP, &outbound, now).unwrap();
        assert_eq!(policy.authorize_return(&valid_reply, now).unwrap(), PEER_A);
        assert!(policy.authorize_return(&wrong_peer_reply, now).is_err());
        assert!(policy.authorize_return(&wrong_port_reply, now).is_err());
        assert_eq!(policy.len(), 1);
    }

    #[test]
    fn revoking_a_peer_removes_all_owned_flows_but_preserves_other_peers() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(8).unwrap();
        let a_udp = packet(17, A_IP, SERVER_IP, 49000, 53);
        let a_tcp = packet(6, A_IP, SERVER_IP, 49001, 443);
        let b_udp = packet(17, B_IP, SERVER_IP, 49002, 53);
        policy.authorize_outbound(PEER_A, A_IP, &a_udp, now).unwrap();
        policy.authorize_outbound(PEER_A, A_IP, &a_tcp, now).unwrap();
        policy.authorize_outbound(PEER_B, B_IP, &b_udp, now).unwrap();

        assert_eq!(policy.revoke_peer(PEER_A), 2);
        assert_eq!(policy.revoke_peer(PEER_A), 0);
        assert_eq!(policy.len(), 1);
        assert!(policy.authorize_return(
            &packet(17, SERVER_IP, A_IP, 53, 49000), now
        ).is_err());
        assert_eq!(policy.authorize_return(
            &packet(17, SERVER_IP, B_IP, 53, 49002), now
        ).unwrap(), PEER_B);
    }

    #[test]
    fn tcp_flows_expire_after_idle_timeout_and_activity_refreshes_expiry() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(2).unwrap();
        let outbound = packet(6, A_IP, SERVER_IP, 50000, 443);
        let reply = packet(6, SERVER_IP, A_IP, 443, 50000);
        policy.authorize_outbound(PEER_A, A_IP, &outbound, now).unwrap();

        let refreshed = now + TCP_IDLE_TIMEOUT - Duration::from_secs(10);
        assert_eq!(policy.authorize_return(&reply, refreshed).unwrap(), PEER_A);
        let before_expiry = refreshed + TCP_IDLE_TIMEOUT - Duration::from_secs(1);
        assert_eq!(policy.expire(before_expiry), 0);
        let after_expiry = refreshed + TCP_IDLE_TIMEOUT + Duration::from_secs(1);
        assert_eq!(policy.expire(after_expiry), 1);
        assert!(policy.authorize_return(&reply, after_expiry).is_err());
    }

    #[test]
    fn tcp_and_udp_use_independent_flow_keys() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(4).unwrap();
        let tcp = packet(6, A_IP, SERVER_IP, 46000, 443);
        let udp = packet(17, A_IP, SERVER_IP, 46000, 443);
        policy.authorize_outbound(PEER_A, A_IP, &tcp, now).unwrap();
        policy.authorize_outbound(PEER_A, A_IP, &udp, now).unwrap();
        assert_eq!(policy.len(), 2);
    }
    #[test]
    fn accepted_tcp_stream_requires_exact_live_peer_owned_tuple() {
        let now = Instant::now();
        let mut policy = FlowPolicy::new(4).unwrap();
        let outbound = packet(6, A_IP, SERVER_IP, 51000, 443);
        policy.authorize_outbound(PEER_A, A_IP, &outbound, now).unwrap();

        assert!(policy.owns_tcp_flow(PEER_A, A_IP, SERVER_IP, 51000, 443, now));
        assert!(!policy.owns_tcp_flow(PEER_B, A_IP, SERVER_IP, 51000, 443, now));
        assert!(!policy.owns_tcp_flow(PEER_A, A_IP, SERVER_IP, 51001, 443, now));
        assert!(!policy.owns_tcp_flow(PEER_A, B_IP, SERVER_IP, 51000, 443, now));

        let expired = now + TCP_IDLE_TIMEOUT + Duration::from_secs(1);
        assert!(!policy.owns_tcp_flow(PEER_A, A_IP, SERVER_IP, 51000, 443, expired));
        assert!(policy.is_empty());
    }

}

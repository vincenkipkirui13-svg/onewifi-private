//! Strict, allocation-free IPv4 ingress validation for the isolated gateway spike.
//! This parser does not authenticate peers or forward packets. Callers must pass
//! the returned flow through FlowDispatcher after tunnel authentication.

use std::net::{IpAddr, Ipv4Addr};

use crate::flow_registry::{FlowKey, TransportProtocol};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketError {
    TruncatedHeader,
    NotIpv4,
    InvalidHeaderLength,
    InvalidTotalLength,
    InvalidHeaderChecksum,
    FragmentedPacket,
    UnsupportedProtocol,
    TruncatedTransportHeader,
    InvalidTcpHeaderLength,
    InvalidUdpLength,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParsedIpv4Packet {
    pub flow: FlowKey,
    pub header_len: usize,
    pub packet_len: usize,
    pub transport_header_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
}

/// Parse a complete IPv4 TCP/UDP datagram, rejecting fragments and malformed
/// lengths before any flow registration or socket allocation takes place.
pub fn parse_ipv4_tcp_udp(packet: &[u8]) -> Result<ParsedIpv4Packet, PacketError> {
    if packet.len() < 20 {
        return Err(PacketError::TruncatedHeader);
    }
    if packet[0] >> 4 != 4 {
        return Err(PacketError::NotIpv4);
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len > packet.len() {
        return Err(PacketError::InvalidHeaderLength);
    }

    let packet_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if packet_len < header_len || packet_len > packet.len() {
        return Err(PacketError::InvalidTotalLength);
    }
    if !checksum_valid(&packet[..header_len]) {
        return Err(PacketError::InvalidHeaderChecksum);
    }

    // Reject MF and non-zero fragment offsets. DF (0x4000) is permitted.
    let fragment_field = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment_field & 0x3fff != 0 {
        return Err(PacketError::FragmentedPacket);
    }

    let protocol = match packet[9] {
        6 => TransportProtocol::Tcp,
        17 => TransportProtocol::Udp,
        _ => return Err(PacketError::UnsupportedProtocol),
    };
    let transport = &packet[header_len..packet_len];
    if transport.len() < 8 {
        return Err(PacketError::TruncatedTransportHeader);
    }

    let source_port = u16::from_be_bytes([transport[0], transport[1]]);
    let destination_port = u16::from_be_bytes([transport[2], transport[3]]);
    let transport_header_len = match protocol {
        TransportProtocol::Tcp => {
            if transport.len() < 20 {
                return Err(PacketError::TruncatedTransportHeader);
            }
            let length = usize::from(transport[12] >> 4) * 4;
            if length < 20 || length > transport.len() {
                return Err(PacketError::InvalidTcpHeaderLength);
            }
            length
        }
        TransportProtocol::Udp => {
            let length = usize::from(u16::from_be_bytes([transport[4], transport[5]]));
            if length < 8 || length != transport.len() {
                return Err(PacketError::InvalidUdpLength);
            }
            8
        }
    };

    let source_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let payload_offset = header_len + transport_header_len;
    Ok(ParsedIpv4Packet {
        flow: FlowKey {
            protocol,
            source_ip: IpAddr::V4(source_ip),
            source_port,
            destination_ip: IpAddr::V4(destination_ip),
            destination_port,
        },
        header_len,
        packet_len,
        transport_header_len,
        payload_offset,
        payload_len: packet_len - payload_offset,
    })
}

fn checksum_valid(header: &[u8]) -> bool {
    let mut sum = 0u32;
    for chunk in header.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if header.len() % 2 != 0 {
        sum += u32::from(header[header.len() - 1]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(protocol: u8, transport: &[u8]) -> Vec<u8> {
        let total_len = 20 + transport.len();
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't fragment.
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 77, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        packet[20..].copy_from_slice(transport);
        let checksum = header_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    fn header_checksum(header: &[u8]) -> u16 {
        let mut sum = 0u32;
        for chunk in header.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn udp_packet() -> Vec<u8> {
        let mut udp = vec![0u8; 11];
        udp[0..2].copy_from_slice(&41000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53u16.to_be_bytes());
        udp[4..6].copy_from_slice(&11u16.to_be_bytes());
        udp[8..].copy_from_slice(b"abc");
        ipv4_packet(17, &udp)
    }

    fn tcp_packet() -> Vec<u8> {
        let mut tcp = vec![0u8; 23];
        tcp[0..2].copy_from_slice(&42000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
        tcp[12] = 5 << 4; // 20-byte TCP header.
        tcp[20..].copy_from_slice(b"xyz");
        ipv4_packet(6, &tcp)
    }

    #[test]
    fn parses_udp_tuple_and_payload_without_copying() {
        let packet = udp_packet();
        let parsed = parse_ipv4_tcp_udp(&packet).unwrap();
        assert_eq!(parsed.flow.protocol, TransportProtocol::Udp);
        assert_eq!(parsed.flow.source_port, 41000);
        assert_eq!(parsed.flow.destination_port, 53);
        assert_eq!(&packet[parsed.payload_offset..parsed.packet_len], b"abc");
        assert_eq!(parsed.payload_len, 3);
    }

    #[test]
    fn parses_tcp_tuple_and_payload_without_copying() {
        let packet = tcp_packet();
        let parsed = parse_ipv4_tcp_udp(&packet).unwrap();
        assert_eq!(parsed.flow.protocol, TransportProtocol::Tcp);
        assert_eq!(parsed.flow.source_port, 42000);
        assert_eq!(parsed.flow.destination_port, 443);
        assert_eq!(&packet[parsed.payload_offset..parsed.packet_len], b"xyz");
    }

    #[test]
    fn rejects_truncation_bad_checksum_and_invalid_lengths() {
        assert_eq!(parse_ipv4_tcp_udp(&[0u8; 10]), Err(PacketError::TruncatedHeader));
        let mut bad_checksum = udp_packet();
        bad_checksum[10] ^= 0xff;
        assert_eq!(parse_ipv4_tcp_udp(&bad_checksum), Err(PacketError::InvalidHeaderChecksum));
        let mut bad_length = udp_packet();
        bad_length[2..4].copy_from_slice(&19u16.to_be_bytes());
        let checksum = header_checksum(&bad_length[..20]);
        bad_length[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(parse_ipv4_tcp_udp(&bad_length), Err(PacketError::InvalidTotalLength));
    }

    #[test]
    fn rejects_fragments_and_unsupported_protocols() {
        let mut fragment = udp_packet();
        fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let checksum = header_checksum(&fragment[..20]);
        fragment[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(parse_ipv4_tcp_udp(&fragment), Err(PacketError::FragmentedPacket));

        let unsupported = ipv4_packet(1, &[0; 8]);
        assert_eq!(parse_ipv4_tcp_udp(&unsupported), Err(PacketError::UnsupportedProtocol));
    }

    #[test]
    fn rejects_malformed_tcp_and_udp_lengths() {
        let mut bad_tcp = tcp_packet();
        bad_tcp[32] = 4 << 4; // TCP data offset below minimum.
        let checksum = header_checksum(&bad_tcp[..20]);
        bad_tcp[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(parse_ipv4_tcp_udp(&bad_tcp), Err(PacketError::InvalidTcpHeaderLength));

        let mut bad_udp = udp_packet();
        bad_udp[24..26].copy_from_slice(&10u16.to_be_bytes());
        let checksum = header_checksum(&bad_udp[..20]);
        bad_udp[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(parse_ipv4_tcp_udp(&bad_udp), Err(PacketError::InvalidUdpLength));
    }
}

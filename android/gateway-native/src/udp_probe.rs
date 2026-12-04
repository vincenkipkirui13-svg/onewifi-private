//! ONEWIFI UDP reachability probe protocol v1.
//!
//! These frames are intercepted by the shared UDP listener before BoringTun.
//! They never contain endpoint claims; the verifier observes the source tuple.

use hmac::{Hmac, Mac};
use sha2::Sha256;

const MAGIC: &[u8; 4] = b"OWF1";
const VERSION: u8 = 1;
const REGISTER: u8 = 1;
const CHALLENGE: u8 = 2;
const RESPONSE: u8 = 3;
const HEADER_LEN: usize = 22;
const CHALLENGE_LEN: usize = 54;
const RESPONSE_LEN: usize = 86;
const DOMAIN: &[u8] = b"ONEWIFI/UDP/1/RESPONSE\0";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeFrame {
    Registration { challenge_id: [u8; 16] },
    Challenge { challenge_id: [u8; 16], nonce: [u8; 32] },
    Response { challenge_id: [u8; 16], nonce: [u8; 32], mac: [u8; 32] },
}

/// Returns true for datagrams bearing our protocol magic, including malformed
/// frames. This prevents malformed probe traffic from being handed to BoringTun.
pub fn has_probe_magic(datagram: &[u8]) -> bool {
    datagram.len() >= 4 && &datagram[..4] == MAGIC
}

/// Parse only exact v1 frame lengths. Unknown or trailing bytes are rejected.
pub fn parse_frame(datagram: &[u8]) -> Option<ProbeFrame> {
    if datagram.len() < HEADER_LEN || datagram.len() > RESPONSE_LEN {
        return None;
    }
    if &datagram[..4] != MAGIC || datagram[4] != VERSION {
        return None;
    }
    let mut challenge_id = [0u8; 16];
    challenge_id.copy_from_slice(&datagram[6..22]);
    match (datagram[5], datagram.len()) {
        (REGISTER, HEADER_LEN) => Some(ProbeFrame::Registration { challenge_id }),
        (CHALLENGE, CHALLENGE_LEN) => {
            let mut nonce = [0u8; 32];
            nonce.copy_from_slice(&datagram[22..54]);
            Some(ProbeFrame::Challenge { challenge_id, nonce })
        }
        (RESPONSE, RESPONSE_LEN) => {
            let mut nonce = [0u8; 32];
            nonce.copy_from_slice(&datagram[22..54]);
            let mut mac = [0u8; 32];
            mac.copy_from_slice(&datagram[54..86]);
            Some(ProbeFrame::Response { challenge_id, nonce, mac })
        }
        _ => None,
    }
}

pub fn registration_frame(challenge_id: [u8; 16]) -> [u8; HEADER_LEN] {
    let mut frame = [0u8; HEADER_LEN];
    frame[..4].copy_from_slice(MAGIC);
    frame[4] = VERSION;
    frame[5] = REGISTER;
    frame[6..22].copy_from_slice(&challenge_id);
    frame
}

/// Build the exact HMAC response expected by the verifier.
pub fn response_frame(
    challenge_id: [u8; 16],
    nonce: [u8; 32],
    secret: &[u8; 32],
) -> [u8; RESPONSE_LEN] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts a 32-byte key");
    mac.update(DOMAIN);
    mac.update(&challenge_id);
    mac.update(&nonce);
    let digest = mac.finalize().into_bytes();

    let mut frame = [0u8; RESPONSE_LEN];
    frame[..4].copy_from_slice(MAGIC);
    frame[4] = VERSION;
    frame[5] = RESPONSE;
    frame[6..22].copy_from_slice(&challenge_id);
    frame[22..54].copy_from_slice(&nonce);
    frame[54..86].copy_from_slice(&digest);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_registration_and_parses_challenge_and_response() {
        let id = [0x11; 16];
        let registration = registration_frame(id);
        assert_eq!(registration.len(), HEADER_LEN);
        assert_eq!(parse_frame(&registration), Some(ProbeFrame::Registration { challenge_id: id }));

        let nonce = [0x22; 32];
        let mut challenge = [0u8; CHALLENGE_LEN];
        challenge[..22].copy_from_slice(&registration);
        challenge[5] = CHALLENGE;
        challenge[22..].copy_from_slice(&nonce);
        assert_eq!(parse_frame(&challenge), Some(ProbeFrame::Challenge { challenge_id: id, nonce }));

        let response = response_frame(id, nonce, &[0x33; 32]);
        assert_eq!(response.len(), RESPONSE_LEN);
        assert_eq!(
            parse_frame(&response),
            Some(ProbeFrame::Response { challenge_id: id, nonce, mac: response[54..86].try_into().unwrap() })
        );
    }

    #[test]
    fn rejects_unknown_types_versions_and_non_exact_lengths() {
        let mut frame = registration_frame([7; 16]);
        assert!(parse_frame(&frame).is_some());
        frame[4] = 2;
        assert!(parse_frame(&frame).is_none());
        frame[4] = VERSION;
        frame[5] = 99;
        assert!(parse_frame(&frame).is_none());
        frame[5] = REGISTER;
        let mut trailing = frame.to_vec();
        trailing.push(0);
        assert!(has_probe_magic(&trailing));
        assert!(parse_frame(&trailing).is_none());
    }

    #[test]
    fn response_mac_is_bound_to_id_nonce_and_secret() {
        let id = [1; 16];
        let nonce = [2; 32];
        let secret = [3; 32];
        let frame = response_frame(id, nonce, &secret);
        let expected = response_frame(id, nonce, &secret);
        assert_eq!(frame, expected);
        assert_ne!(frame, response_frame([4; 16], nonce, &secret));
        assert_ne!(frame, response_frame(id, [5; 32], &secret));
        assert_ne!(frame, response_frame(id, nonce, &[6; 32]));
    }

    #[test]
    fn non_probe_wireguard_datagrams_are_not_claimed() {
        assert!(!has_probe_magic(&[1, 0, 0, 0, 0, 0]));
        assert!(!has_probe_magic(b"WGPK"));
    }
}

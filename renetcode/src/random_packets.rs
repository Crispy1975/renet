use crate::{crypto::encrypt_in_place, NETCODE_KEY_BYTES, NETCODE_MAC_BYTES, NETCODE_MAX_PACKET_BYTES, NETCODE_VERSION_INFO};

pub const RANDOM_PACKETS: usize = 5_000;

fn random_bytes(rng: &mut fastrand::Rng, max_len: usize) -> Vec<u8> {
    let len = rng.usize(..=max_len);
    std::iter::repeat_with(|| rng.u8(..)).take(len).collect()
}

/// Random bytes, or a valid packet with one bit after its first byte flipped, sometimes cut short
pub fn unauthenticated_packet(rng: &mut fastrand::Rng, valid_packets: &[Vec<u8>]) -> Vec<u8> {
    let mut packet = match rng.choice(valid_packets) {
        Some(valid_packet) if rng.bool() => valid_packet.clone(),
        _ => return random_bytes(rng, NETCODE_MAX_PACKET_BYTES),
    };
    let bit = rng.usize(8..packet.len() * 8);
    packet[bit / 8] ^= 1 << (bit % 8);
    if rng.bool() {
        packet.truncate(rng.usize(..packet.len()));
    }
    packet
}

/// A packet of any encrypted type with random contents, that only the holder of the key can send
pub fn encrypted_packet(rng: &mut fastrand::Rng, protocol_id: u64, key: &[u8; NETCODE_KEY_BYTES]) -> Vec<u8> {
    let sequence_len = rng.usize(..=8);
    let prefix_byte = (sequence_len as u8) << 4 | rng.u8(1..=6);
    let mut sequence_bytes = [0; 8];
    sequence_bytes[..sequence_len].fill_with(|| rng.u8(..));

    let mut packet = vec![prefix_byte];
    packet.extend_from_slice(&sequence_bytes[..sequence_len]);
    let encrypted_start = packet.len();
    packet.extend(random_bytes(rng, NETCODE_MAX_PACKET_BYTES - NETCODE_MAC_BYTES - encrypted_start));
    packet.extend_from_slice(&[0; NETCODE_MAC_BYTES]);

    let additional_data = [&NETCODE_VERSION_INFO[..], &protocol_id.to_le_bytes(), &[prefix_byte]].concat();
    let sequence = u64::from_le_bytes(sequence_bytes);
    encrypt_in_place(&mut packet[encrypted_start..], sequence, key, &additional_data).unwrap();
    packet
}

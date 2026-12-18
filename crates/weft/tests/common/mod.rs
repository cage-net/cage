use etherparse::checksum::Sum16BitWords;

pub fn ipv4(packet: &mut [u8]) {
    let len = usize::from(packet[0] & 0x0f) * 4;
    // The mutation tests deliberately corrupt IHL, including lengths below the checksum field.
    packet[10..12].fill(0);
    let checksum = Sum16BitWords::new()
        .add_slice(&packet[..len])
        .ones_complement();
    packet[10..12].copy_from_slice(&checksum.to_ne_bytes());
}

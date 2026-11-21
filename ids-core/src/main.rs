mod logs;
mod parser;

fn main() {
    logs::info("IDS sistemi baslatiliyor...");
    logs::info("Log modulu hazir.");

    // Parser modülünü sahte paketle test et
    logs::info("Parser modulu test ediliyor...");

    let fake_packet = build_test_packet();
    match parser::parse_ethernet(&fake_packet) {
        Ok(pkt) => {
            logs::info(&format!("Paket basariyla parse edildi: {}", pkt));
        }
        Err(e) => {
            logs::alert(&format!("Parse hatasi: {}", e));
        }
    }

    logs::info("Tum moduller hazir. Sniffer modulu bekleniyor...");
}

/// Test için sahte bir TCP paketi oluşturur (Ethernet + IPv4 + TCP)
fn build_test_packet() -> Vec<u8> {
    let mut pkt = Vec::new();

    // Ethernet başlığı (14 bayt)
    pkt.extend_from_slice(&[0xAA; 6]); // dst mac
    pkt.extend_from_slice(&[0xBB; 6]); // src mac
    pkt.extend_from_slice(&[0x08, 0x00]); // EtherType = IPv4

    // IPv4 başlığı (20 bayt)
    pkt.push(0x45); // Version=4, IHL=5
    pkt.push(0x00); // DSCP
    pkt.extend_from_slice(&[0x00, 0x28]); // Total Length
    pkt.extend_from_slice(&[0x00, 0x00]); // Identification
    pkt.extend_from_slice(&[0x00, 0x00]); // Flags
    pkt.push(64);   // TTL
    pkt.push(6);    // Protocol = TCP
    pkt.extend_from_slice(&[0x00, 0x00]); // Checksum
    pkt.extend_from_slice(&[192, 168, 1, 100]); // Src IP
    pkt.extend_from_slice(&[10, 0, 0, 1]);      // Dst IP

    // TCP portları
    pkt.extend_from_slice(&[0x1F, 0x90]); // Src Port = 8080
    pkt.extend_from_slice(&[0x00, 0x50]); // Dst Port = 80

    // Payload
    pkt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    pkt
}

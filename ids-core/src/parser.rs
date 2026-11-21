use std::fmt;
use std::net::Ipv4Addr;

// ───────── Protokol Enum ─────────
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Protocol {
    TCP,
    UDP,
    ICMP,
    Other(u8),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::TCP => write!(f, "TCP"),
            Protocol::UDP => write!(f, "UDP"),
            Protocol::ICMP => write!(f, "ICMP"),
            Protocol::Other(n) => write!(f, "Other({})", n),
        }
    }
}

// ───────── Paket Struct ─────────
#[derive(Debug, Clone)]
pub struct Packet {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub payload_len: usize,
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let src_port = self.src_port.map_or("--".to_string(), |p| p.to_string());
        let dst_port = self.dst_port.map_or("--".to_string(), |p| p.to_string());
        write!(
            f,
            "{}:{} -> {}:{} [{}] ({} bayt)",
            self.src_ip, src_port, self.dst_ip, dst_port, self.protocol, self.payload_len
        )
    }
}

// ───────── Hata Tipi ─────────
#[derive(Debug)]
pub enum ParseError {
    TooShort(&'static str),
    UnsupportedEtherType(u16),
    InvalidIpVersion(u8),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::TooShort(ctx) => write!(f, "Paket cok kisa: {}", ctx),
            ParseError::UnsupportedEtherType(t) => write!(f, "Desteklenmeyen EtherType: 0x{:04X}", t),
            ParseError::InvalidIpVersion(v) => write!(f, "Gecersiz IP versiyonu: {}", v),
        }
    }
}

// ───────── Genel Paket Çözücü (Ethernet + Loopback + Raw IP) ─────────
pub fn parse_packet(raw: &[u8]) -> Result<Packet, ParseError> {
    if raw.len() < 4 {
        return Err(ParseError::TooShort("Paket cok kisa (min 4 bayt)"));
    }

    // 1. Ethernet Çerçevesi mi? (min 14 bayt, EtherType 0x0800 = IPv4)
    if raw.len() >= 14 && raw[12] == 0x08 && raw[13] == 0x00 {
        return parse_ipv4(&raw[14..]);
    }

    // 2. Loopback Paketi mi? (Npcap DLT_NULL: ilk 4 bayt AF_INET = 2)
    let family_le = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let family_be = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if (family_le == 2 || family_be == 2) && raw.len() >= 24 {
        let ip_version = raw[4] >> 4;
        if ip_version == 4 {
            return parse_ipv4(&raw[4..]);
        }
    }

    // 3. Doğrudan Ham IPv4 paketi mi? (İlk yarım bayt = 4)
    if (raw[0] >> 4) == 4 && raw.len() >= 20 {
        return parse_ipv4(raw);
    }

    // Desteklenmeyen başlık tipi
    if raw.len() >= 14 {
        let ether_type = u16::from_be_bytes([raw[12], raw[13]]);
        Err(ParseError::UnsupportedEtherType(ether_type))
    } else {
        Err(ParseError::InvalidIpVersion(raw[0] >> 4))
    }
}

// Geriye uyumluluk için
pub fn parse_ethernet(raw: &[u8]) -> Result<Packet, ParseError> {
    parse_packet(raw)
}

// ───────── IPv4 Başlığını Çöz ─────────
// IPv4 başlığı: en az 20 bayt
fn parse_ipv4(data: &[u8]) -> Result<Packet, ParseError> {
    if data.len() < 20 {
        return Err(ParseError::TooShort("IPv4 basligi (min 20 bayt)"));
    }

    let version = data[0] >> 4;
    if version != 4 {
        return Err(ParseError::InvalidIpVersion(version));
    }

    // IHL (Internet Header Length) - 4 baytlık birimde
    let ihl = (data[0] & 0x0F) as usize * 4;

    let protocol_num = data[9];
    let protocol = match protocol_num {
        1 => Protocol::ICMP,
        6 => Protocol::TCP,
        17 => Protocol::UDP,
        other => Protocol::Other(other),
    };

    // Kaynak IP bayt 12-15, Hedef IP bayt 16-19
    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);

    let transport_data = if data.len() > ihl { &data[ihl..] } else { &[] };

    let (src_port, dst_port) = match protocol {
        Protocol::TCP | Protocol::UDP => parse_ports(transport_data),
        _ => (None, None),
    };

    let payload_len = if transport_data.len() > 4 {
        transport_data.len() - 4
    } else {
        0
    };

    Ok(Packet {
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        payload_len,
    })
}

// ───────── TCP/UDP Port Bilgilerini Çöz ─────────
fn parse_ports(transport_data: &[u8]) -> (Option<u16>, Option<u16>) {
    if transport_data.len() < 4 {
        return (None, None);
    }
    let src_port = u16::from_be_bytes([transport_data[0], transport_data[1]]);
    let dst_port = u16::from_be_bytes([transport_data[2], transport_data[3]]);
    (Some(src_port), Some(dst_port))
}

// ───────── Birim Testleri ─────────
#[cfg(test)]
mod tests {
    use super::*;

    // Sahte bir TCP paketi oluştur (Ethernet + IPv4 + TCP portları)
    fn build_fake_tcp_packet() -> Vec<u8> {
        let mut pkt = Vec::new();

        // Ethernet başlığı (14 bayt)
        pkt.extend_from_slice(&[0xAA; 6]); // dst mac
        pkt.extend_from_slice(&[0xBB; 6]); // src mac
        pkt.extend_from_slice(&[0x08, 0x00]); // EtherType = IPv4

        // IPv4 başlığı (20 bayt)
        pkt.push(0x45); // Version=4, IHL=5 (20 bayt)
        pkt.push(0x00); // DSCP/ECN
        pkt.extend_from_slice(&[0x00, 0x28]); // Total Length = 40
        pkt.extend_from_slice(&[0x00, 0x00]); // Identification
        pkt.extend_from_slice(&[0x00, 0x00]); // Flags + Fragment Offset
        pkt.push(64);   // TTL
        pkt.push(6);    // Protocol = TCP
        pkt.extend_from_slice(&[0x00, 0x00]); // Header Checksum
        pkt.extend_from_slice(&[192, 168, 1, 100]); // Src IP
        pkt.extend_from_slice(&[10, 0, 0, 1]);      // Dst IP

        // TCP portları (ilk 4 bayt)
        pkt.extend_from_slice(&[0x1F, 0x90]); // Src Port = 8080
        pkt.extend_from_slice(&[0x00, 0x50]); // Dst Port = 80

        // Payload (örnek 4 bayt)
        pkt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        pkt
    }

    #[test]
    fn test_parse_tcp_packet() {
        let raw = build_fake_tcp_packet();
        let pkt = parse_ethernet(&raw).expect("Parse basarisiz");

        assert_eq!(pkt.src_ip, Ipv4Addr::new(192, 168, 1, 100));
        assert_eq!(pkt.dst_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(pkt.protocol, Protocol::TCP);
        assert_eq!(pkt.src_port, Some(8080));
        assert_eq!(pkt.dst_port, Some(80));
    }

    #[test]
    fn test_parse_loopback_packet() {
        // Npcap Loopback paketi: 4 bayt AF_INET (2) + IPv4 + TCP
        let mut pkt = Vec::new();
        // AF_INET = 2 (little-endian)
        pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);

        // IPv4 başlığı
        pkt.push(0x45); // Version=4, IHL=5
        pkt.push(0x00);
        pkt.extend_from_slice(&[0x00, 0x28]);
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.push(64);
        pkt.push(6); // TCP
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&[127, 0, 0, 1]); // 127.0.0.1
        pkt.extend_from_slice(&[127, 0, 0, 1]);

        // TCP portları
        pkt.extend_from_slice(&[0xC0, 0x01]); // Port 49153
        pkt.extend_from_slice(&[0x11, 0x5C]); // Port 4444 (Metasploit)

        let parsed = parse_packet(&pkt).expect("Loopback parse basarisiz");
        assert_eq!(parsed.src_ip, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(parsed.dst_ip, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(parsed.dst_port, Some(4444));
        assert_eq!(parsed.protocol, Protocol::TCP);
    }

    #[test]
    fn test_too_short_packet() {
        let raw = vec![0u8; 10]; // 14 bayttan kısa
        assert!(parse_ethernet(&raw).is_err());
    }

    #[test]
    fn test_unsupported_ether_type() {
        let mut raw = vec![0u8; 20];
        raw[12] = 0x86; // EtherType = 0x86DD (IPv6)
        raw[13] = 0xDD;
        assert!(parse_ethernet(&raw).is_err());
    }

    #[test]
    fn test_display_packet() {
        let pkt = Packet {
            src_ip: Ipv4Addr::new(192, 168, 1, 1),
            dst_ip: Ipv4Addr::new(8, 8, 8, 8),
            protocol: Protocol::UDP,
            src_port: Some(12345),
            dst_port: Some(53),
            payload_len: 32,
        };
        let display = format!("{}", pkt);
        assert!(display.contains("192.168.1.1"));
        assert!(display.contains("8.8.8.8"));
        assert!(display.contains("UDP"));
    }
}

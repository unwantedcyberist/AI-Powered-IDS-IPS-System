use std::fmt;
use std::net::Ipv4Addr;

// ───────── Protokol Enum ─────────
#[derive(Debug, Clone, Copy, PartialEq)]
#[allow(clippy::upper_case_acronyms)]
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

// ───────── TCP Bayrakları ─────────
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub urg: bool,
}

// ───────── Paket Struct ─────────
#[derive(Debug, Clone)]
pub struct Packet {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<TcpFlags>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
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
    if raw.len() >= 14 {
        let outer_type = u16::from_be_bytes([raw[12], raw[13]]);

        if outer_type == 0x0800 {
            return parse_ipv4(&raw[14..]);
        }

        // 802.1Q (0x8100) veya QinQ (0x88A8) etiketlerini atla (en fazla 2 etiket).
        if outer_type == 0x8100 || outer_type == 0x88A8 {
            let mut ether_type = outer_type;
            let mut offset = 14;
            let mut tags = 0;

            while ether_type == 0x8100 || ether_type == 0x88A8 {
                if tags == 2 {
                    return Err(ParseError::UnsupportedEtherType(ether_type));
                }
                if raw.len() < offset + 4 {
                    return Err(ParseError::TooShort("VLAN basligi"));
                }
                ether_type = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]);
                offset += 4;
                tags += 1;
            }

            if ether_type == 0x0800 {
                return parse_ipv4(&raw[offset..]);
            }
            return Err(ParseError::UnsupportedEtherType(ether_type));
        }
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

    // IHL (Internet Header Length) - 4 baytlık birimde (en az 20 bayt)
    let ihl = (data[0] & 0x0F) as usize * 4;
    if ihl < 20 || data.len() < ihl {
        return Err(ParseError::TooShort("Gecersiz IPv4 IHL"));
    }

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

    let transport_data = {
        // IPv4 total length (bayt 2-3). 0 veya basiz ise yakalanan uzunluga dus.
        let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
        let ip_end = if total_len >= ihl {
            total_len.min(data.len())
        } else {
            data.len()
        };

        // Ilk fragment degilse transport basligi (port/bayrak) okunamaz.
        let fragment_offset = u16::from_be_bytes([data[6], data[7]]) & 0x1FFF;
        if fragment_offset != 0 {
            return Ok(Packet {
                src_ip,
                dst_ip,
                protocol,
                src_port: None,
                dst_port: None,
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                payload_len: data[ihl..ip_end].len(),
            });
        }

        // Ethernet padding'ini dislamak icin IP total length ile sinirla.
        &data[ihl..ip_end]
    };

    let (src_port, dst_port) = match protocol {
        Protocol::TCP | Protocol::UDP => parse_ports(transport_data),
        _ => (None, None),
    };

    let tcp_flags = match protocol {
        Protocol::TCP => parse_tcp_flags(transport_data),
        _ => None,
    };

    let (icmp_type, icmp_code) = match protocol {
        Protocol::ICMP => parse_icmp(transport_data),
        _ => (None, None),
    };

    let payload_len = match protocol {
        Protocol::TCP => {
            if transport_data.len() >= 13 {
                let data_offset = ((transport_data[12] >> 4) as usize * 4).max(20);
                transport_data.len().saturating_sub(data_offset)
            } else {
                transport_data.len().saturating_sub(4)
            }
        }
        Protocol::UDP | Protocol::ICMP => transport_data.len().saturating_sub(8),
        Protocol::Other(_) => transport_data.len(),
    };

    Ok(Packet {
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        tcp_flags,
        icmp_type,
        icmp_code,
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

// ───────── TCP Bayraklarını Çöz ─────────
fn parse_tcp_flags(transport_data: &[u8]) -> Option<TcpFlags> {
    if transport_data.len() < 14 {
        return None;
    }
    let flags = transport_data[13];
    Some(TcpFlags {
        syn: (flags & 0x02) != 0,
        ack: (flags & 0x10) != 0,
        fin: (flags & 0x01) != 0,
        rst: (flags & 0x04) != 0,
        psh: (flags & 0x08) != 0,
        urg: (flags & 0x20) != 0,
    })
}

// ───────── ICMP Tip ve Kodunu Çöz ─────────
fn parse_icmp(transport_data: &[u8]) -> (Option<u8>, Option<u8>) {
    if transport_data.len() < 2 {
        return (None, None);
    }
    (Some(transport_data[0]), Some(transport_data[1]))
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
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 32,
        };
        let display = format!("{}", pkt);
        assert!(display.contains("192.168.1.1"));
        assert!(display.contains("8.8.8.8"));
        assert!(display.contains("UDP"));
    }

    #[test]
    fn test_parse_tcp_flags_and_icmp() {
        // TCP paket testi (SYN + ACK: 0x12)
        let mut tcp_data = vec![0u8; 20];
        tcp_data[0..2].copy_from_slice(&8080u16.to_be_bytes());
        tcp_data[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp_data[13] = 0x12; // SYN (0x02) | ACK (0x10)
        let flags = parse_tcp_flags(&tcp_data).expect("Flags parse edilemedi");
        assert!(flags.syn);
        assert!(flags.ack);
        assert!(!flags.fin);
        assert!(!flags.rst);
        assert!(!flags.psh);
        assert!(!flags.urg);

        // ICMP paket testi (Echo Request: Type 8, Code 0)
        let icmp_data = [8u8, 0u8, 0x00, 0x00];
        let (icmp_type, icmp_code) = parse_icmp(&icmp_data);
        assert_eq!(icmp_type, Some(8));
        assert_eq!(icmp_code, Some(0));
    }

    #[test]
    fn test_invalid_ihl_rejected() {
        let mut raw = vec![0u8; 34];
        raw[12] = 0x08;
        raw[13] = 0x00;
        raw[14] = 0x42; // Version=4, IHL=2 (8 bayt < 20 bayt, gecersiz)
        assert!(parse_packet(&raw).is_err());
    }

    #[test]
    fn test_udp_payload_len() {
        let mut raw = vec![0u8; 14 + 20 + 8 + 5];
        raw[12] = 0x08;
        raw[13] = 0x00;
        raw[14] = 0x45; // IPv4 IHL=5
        raw[23] = 17; // UDP
        raw[34..36].copy_from_slice(&5353u16.to_be_bytes());
        raw[36..38].copy_from_slice(&53u16.to_be_bytes());

        let pkt = parse_packet(&raw).expect("UDP parse basarisiz");
        assert_eq!(pkt.protocol, Protocol::UDP);
        assert_eq!(pkt.payload_len, 5);
    }

    // ─── VLAN / Fragment / Padding Testleri ───

    /// Ethernet + (istege bagli VLAN etiketleri) + IPv4 + TCP cercevesi kur.
    fn build_tcp_frame(
        vlan_tpids: &[u16],
        total_len: u16,
        tcp_payload: &[u8],
        padding: usize,
    ) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0xAA; 6]); // dst mac
        pkt.extend_from_slice(&[0xBB; 6]); // src mac

        for (i, tpid) in vlan_tpids.iter().enumerate() {
            pkt.extend_from_slice(&tpid.to_be_bytes());
            pkt.extend_from_slice(&(100 + i as u16).to_be_bytes()); // VLAN id
        }

        pkt.extend_from_slice(&[0x08, 0x00]); // EtherType = IPv4

        // IPv4 basligi
        pkt.push(0x45); // Version=4, IHL=5
        pkt.push(0x00);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00]); // Identification
        pkt.extend_from_slice(&[0x40, 0x00]); // DF
        pkt.push(64); // TTL
        pkt.push(6); // TCP
        pkt.extend_from_slice(&[0x00, 0x00]); // Checksum
        pkt.extend_from_slice(&[192, 168, 1, 100]); // Src IP
        pkt.extend_from_slice(&[10, 0, 0, 1]); // Dst IP

        // TCP basligi (20 bayt)
        pkt.extend_from_slice(&8080u16.to_be_bytes()); // Src port
        pkt.extend_from_slice(&4444u16.to_be_bytes()); // Dst port
        pkt.extend_from_slice(&[0x00; 4]); // Seq
        pkt.extend_from_slice(&[0x00; 4]); // Ack
        pkt.push(0x50); // Data offset = 5
        pkt.push(0x10); // ACK
        pkt.extend_from_slice(&[0x00; 6]); // Window + checksum + urgent

        pkt.extend_from_slice(tcp_payload);
        pkt.extend_from_slice(&vec![0xEE; padding]);
        pkt
    }

    #[test]
    fn test_vlan_tagged_packet_parsed() {
        let raw = build_tcp_frame(&[0x8100], 44, &[0xDE, 0xAD, 0xBE, 0xEF], 0);
        let pkt = parse_packet(&raw).expect("VLAN parse basarisiz");

        assert_eq!(pkt.protocol, Protocol::TCP);
        assert_eq!(pkt.src_port, Some(8080));
        assert_eq!(pkt.dst_port, Some(4444));
        assert!(pkt.tcp_flags.expect("TCP bayraklari yok").ack);
    }

    #[test]
    fn test_qinq_double_tag_parsed() {
        let raw = build_tcp_frame(&[0x88A8, 0x8100], 44, &[], 0);
        let pkt = parse_packet(&raw).expect("QinQ parse basarisiz");
        assert_eq!(pkt.dst_port, Some(4444));
    }

    #[test]
    fn test_vlan_truncated_rejected() {
        let mut raw = vec![0u8; 16];
        raw[12] = 0x81;
        raw[13] = 0x00;
        assert!(parse_packet(&raw).is_err());
    }

    #[test]
    fn test_non_first_fragment_has_no_ports() {
        let mut raw = build_tcp_frame(&[], 44, &[0xDE, 0xAD, 0xBE, 0xEF], 0);
        // IPv4 fragment offset = 1 (ilk fragment degil)
        raw[14 + 6] = 0x00;
        raw[14 + 7] = 0x01;

        let pkt = parse_packet(&raw).expect("Fragment parse basarisiz");
        assert_eq!(pkt.src_ip, Ipv4Addr::new(192, 168, 1, 100));
        assert_eq!(pkt.protocol, Protocol::TCP);
        // Ilk fragment olmadigi icin port/bayrak okunmamali.
        assert_eq!(pkt.src_port, None);
        assert_eq!(pkt.dst_port, None);
        assert_eq!(pkt.tcp_flags, None);
    }

    #[test]
    fn test_ethernet_padding_ignored() {
        // total_len = 20 (IP) + 20 (TCP) + 4 (payload) = 44; 10 bayt padding eklenir.
        let raw = build_tcp_frame(&[], 44, &[0xDE, 0xAD, 0xBE, 0xEF], 10);
        let pkt = parse_packet(&raw).expect("Padding parse basarisiz");
        assert_eq!(pkt.payload_len, 4);
    }
}

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ───────── Protokol Enum ─────────
#[derive(Debug, Clone, Copy, PartialEq)]
#[allow(clippy::upper_case_acronyms)]
pub enum Protocol {
    TCP,
    UDP,
    ICMP,
    ICMPv6,
    ARP,
    Other(u8),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::TCP => write!(f, "TCP"),
            Protocol::UDP => write!(f, "UDP"),
            Protocol::ICMP => write!(f, "ICMP"),
            Protocol::ICMPv6 => write!(f, "ICMPv6"),
            Protocol::ARP => write!(f, "ARP"),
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

// ───────── MAC Adresi ─────────
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

// ───────── ARP Bilgisi ─────────
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpInfo {
    pub sender_mac: MacAddr,
    pub target_mac: MacAddr,
    /// 1 = istek, 2 = yanit.
    pub operation: u16,
}

// ───────── IPv6 Neighbor Discovery Bilgisi ─────────
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NdInfo {
    /// ICMPv6 tipi (133=RS, 134=RA, 135=NS, 136=NA, 137=Redirect)
    pub icmp_type: u8,
    /// Hedef IPv6 adresi (NS/NA/Redirect icin)
    pub target_ip: Option<Ipv6Addr>,
    /// Kaynak MAC adresi (link-layer address option'dan)
    pub sender_mac: Option<MacAddr>,
    /// Hedef MAC adresi (target link-layer address option'dan)
    pub target_mac: Option<MacAddr>,
    /// Bayraklar (NA icin: R=0x80, S=0x40, O=0x20)
    pub flags: u8,
}

// ───────── Paket Struct ─────────
#[derive(Debug, Clone)]
pub struct Packet {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<TcpFlags>,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub payload_len: usize,
    /// Yalnizca `Protocol::ARP` icin dolu.
    pub arp: Option<ArpInfo>,
    /// Yalnizca `Protocol::ICMPv6` ve ND tipleri icin dolu.
    pub nd: Option<NdInfo>,
    /// IPv4 TTL veya IPv6 Hop Limit (ARP icin None).
    pub ttl: Option<u8>,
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
    UnsupportedArp,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::TooShort(ctx) => write!(f, "Paket cok kisa: {}", ctx),
            ParseError::UnsupportedEtherType(t) => {
                write!(f, "Desteklenmeyen EtherType: 0x{:04X}", t)
            }
            ParseError::InvalidIpVersion(v) => write!(f, "Gecersiz IP versiyonu: {}", v),
            ParseError::UnsupportedArp => {
                write!(f, "Desteklenmeyen ARP bicimi (Ethernet/IPv4 bekleniyor)")
            }
        }
    }
}

// ───────── Genel Paket Çözücü (Ethernet + Loopback + Raw IP) ─────────
pub fn parse_packet(raw: &[u8]) -> Result<Packet, ParseError> {
    if raw.len() < 4 {
        return Err(ParseError::TooShort("Paket cok kisa (min 4 bayt)"));
    }

    // 1. Ethernet Çerçevesi mi? (min 14 bayt)
    if raw.len() >= 14 {
        let outer_type = u16::from_be_bytes([raw[12], raw[13]]);

        if outer_type == 0x0800 || outer_type == 0x86DD || outer_type == 0x0806 {
            return parse_l3(outer_type, &raw[14..]);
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

            return parse_l3(ether_type, &raw[offset..]);
        }
    }

    // 2. Loopback Paketi mi? (Npcap DLT_NULL: ilk 4 bayt adres ailesi)
    let family_le = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let family_be = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);

    let is_inet4 = family_le == 2 || family_be == 2;
    // AF_INET6: Windows 23; BSD/macOS 24, 28, 30.
    let is_inet6 = [23, 24, 28, 30].contains(&family_le)
        || [23, 24, 28, 30].contains(&family_be);

    if (is_inet4 || is_inet6) && raw.len() >= 24 {
        let ip_version = raw[4] >> 4;
        if ip_version == 4 {
            return parse_ipv4(&raw[4..]);
        }
        if ip_version == 6 {
            return parse_ipv6(&raw[4..]);
        }
    }

    // 3. Doğrudan Ham IPv4/IPv6 paketi mi?
    if (raw[0] >> 4) == 4 && raw.len() >= 20 {
        return parse_ipv4(raw);
    }
    if (raw[0] >> 4) == 6 && raw.len() >= 40 {
        return parse_ipv6(raw);
    }

    // Desteklenmeyen başlık tipi
    if raw.len() >= 14 {
        let ether_type = u16::from_be_bytes([raw[12], raw[13]]);
        Err(ParseError::UnsupportedEtherType(ether_type))
    } else {
        Err(ParseError::InvalidIpVersion(raw[0] >> 4))
    }
}

/// EtherType'a gore L3 protokolunu coz.
fn parse_l3(ether_type: u16, payload: &[u8]) -> Result<Packet, ParseError> {
    match ether_type {
        0x0800 => parse_ipv4(payload),
        0x86DD => parse_ipv6(payload),
        0x0806 => parse_arp(payload),
        other => Err(ParseError::UnsupportedEtherType(other)),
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

    let ttl = data[8];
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
                src_ip: src_ip.into(),
                dst_ip: dst_ip.into(),
                protocol,
                src_port: None,
                dst_port: None,
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                payload_len: data[ihl..ip_end].len(),
                arp: None,
                nd: None,
                ttl: Some(ttl),
            });
        }

        // Ethernet padding'ini dislamak icin IP total length ile sinirla.
        &data[ihl..ip_end]
    };

    Ok(build_transport_packet(
        src_ip.into(),
        dst_ip.into(),
        protocol,
        Some(ttl),
        transport_data,
    ))
}

// ───────── IPv6 Başlığını Çöz ─────────
// IPv6 basligi: 40 bayt + uzanti basliklari
fn parse_ipv6(data: &[u8]) -> Result<Packet, ParseError> {
    if data.len() < 40 {
        return Err(ParseError::TooShort("IPv6 basligi (min 40 bayt)"));
    }

    let version = data[0] >> 4;
    if version != 6 {
        return Err(ParseError::InvalidIpVersion(version));
    }

    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let mut next_header = data[6];
    let hop_limit = data[7];

    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[8..24]);
    let src_ip = Ipv6Addr::from(src_bytes);

    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&data[24..40]);
    let dst_ip = Ipv6Addr::from(dst_bytes);

    // Payload length 0 ise (jumbogram) yakalanan uzunlugu kullan.
    let ip_end = if payload_len == 0 {
        data.len()
    } else {
        (40 + payload_len).min(data.len())
    };

    let mut offset = 40usize;
    let mut non_first_fragment = false;
    let mut hops = 0;

    // Uzanti basliklarini sirayla atla.
    loop {
        match next_header {
            // Hop-by-hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if data.len() < offset + 2 {
                    break;
                }
                let hdr_len = (data[offset + 1] as usize + 1) * 8;
                if data.len() < offset + hdr_len {
                    break;
                }
                next_header = data[offset];
                offset += hdr_len;
            }
            // Fragment (44): 8 bayt sabit
            44 => {
                if data.len() < offset + 8 {
                    break;
                }
                let frag_field = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                if (frag_field >> 3) != 0 {
                    non_first_fragment = true;
                }
                next_header = data[offset];
                offset += 8;
            }
            // Authentication Header (51): uzunluk 4 baytlik birimde
            51 => {
                if data.len() < offset + 2 {
                    break;
                }
                let hdr_len = (data[offset + 1] as usize + 2) * 4;
                if data.len() < offset + hdr_len {
                    break;
                }
                next_header = data[offset];
                offset += hdr_len;
            }
            _ => break,
        }

        hops += 1;
        if hops > 8 {
            break;
        }
    }

    let protocol = match next_header {
        6 => Protocol::TCP,
        17 => Protocol::UDP,
        58 => Protocol::ICMPv6,
        other => Protocol::Other(other),
    };

    let transport_data: &[u8] = if offset <= ip_end {
        &data[offset..ip_end]
    } else {
        &[]
    };

    if non_first_fragment {
        return Ok(Packet {
            src_ip: src_ip.into(),
            dst_ip: dst_ip.into(),
            protocol,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: transport_data.len(),
            arp: None,
            nd: None,
            ttl: Some(hop_limit),
        });
    }

    Ok(build_transport_packet(
        src_ip.into(),
        dst_ip.into(),
        protocol,
        Some(hop_limit),
        transport_data,
    ))
}

/// IP basligi cozuldukten sonra transport katmanini (port/bayrak/ICMP) doldur.
fn build_transport_packet(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: Protocol,
    ttl: Option<u8>,
    transport_data: &[u8],
) -> Packet {
    let (src_port, dst_port) = match protocol {
        Protocol::TCP | Protocol::UDP => parse_ports(transport_data),
        _ => (None, None),
    };

    let tcp_flags = match protocol {
        Protocol::TCP => parse_tcp_flags(transport_data),
        _ => None,
    };

    let (icmp_type, icmp_code) = match protocol {
        Protocol::ICMP | Protocol::ICMPv6 => parse_icmp(transport_data),
        _ => (None, None),
    };

    // ND (Neighbor Discovery) mesajlarini ozel olarak isle
    let nd = if protocol == Protocol::ICMPv6
        && matches!(icmp_type, Some(133..=137))
    {
        parse_nd(transport_data, icmp_type.unwrap())
    } else {
        None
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
        Protocol::UDP | Protocol::ICMP | Protocol::ICMPv6 => transport_data.len().saturating_sub(8),
        Protocol::ARP => 0,
        Protocol::Other(_) => transport_data.len(),
    };

    Packet {
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        tcp_flags,
        icmp_type,
        icmp_code,
        payload_len,
        arp: None,
        nd,
        ttl,
    }
}

// ───────── ARP Başlığını Çöz ─────────
// Yalnizca Ethernet + IPv4 ARP (28 bayt) desteklenir.
fn parse_arp(data: &[u8]) -> Result<Packet, ParseError> {
    if data.len() < 8 {
        return Err(ParseError::TooShort("ARP basligi (min 8 bayt)"));
    }

    let htype = u16::from_be_bytes([data[0], data[1]]);
    let ptype = u16::from_be_bytes([data[2], data[3]]);
    let hlen = data[4] as usize;
    let plen = data[5] as usize;
    let operation = u16::from_be_bytes([data[6], data[7]]);

    let body_len = 2 * hlen + 2 * plen;
    if data.len() < 8 + body_len {
        return Err(ParseError::TooShort("ARP govdesi"));
    }

    // Yalnizca Ethernet (htype=1) + IPv4 (ptype=0x0800), MAC=6, IP=4.
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return Err(ParseError::UnsupportedArp);
    }

    let mut sha = [0u8; 6];
    sha.copy_from_slice(&data[8..14]);
    let spa = Ipv4Addr::new(data[14], data[15], data[16], data[17]);

    let mut tha = [0u8; 6];
    tha.copy_from_slice(&data[18..24]);
    let tpa = Ipv4Addr::new(data[24], data[25], data[26], data[27]);

    Ok(Packet {
        src_ip: spa.into(),
        dst_ip: tpa.into(),
        protocol: Protocol::ARP,
        src_port: None,
        dst_port: None,
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        payload_len: 0,
        arp: Some(ArpInfo {
            sender_mac: MacAddr(sha),
            target_mac: MacAddr(tha),
            operation,
        }),
        nd: None,
        ttl: None,
    })
}

// ───────── IPv6 Neighbor Discovery (ND) Çözümleme ─────────
// RFC 4861 ICMPv6 ND tipleri ve sabit govde uzunluklari:
//   133=RS (8), 134=RA (16), 135=NS (24), 136=NA (24), 137=Redirect (40)
// Opsiyonlar: Type (1) + Length (1, 8 bayt birimli) + Data
fn parse_nd(transport_data: &[u8], icmp_type: u8) -> Option<NdInfo> {
    let mut offset = match icmp_type {
        133 => 8,
        134 => 16,
        135 | 136 => 24,
        137 => 40,
        _ => return None,
    };

    if transport_data.len() < offset {
        return None;
    }

    let target_ip = if matches!(icmp_type, 135..=137) {
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&transport_data[8..24]);
        Some(Ipv6Addr::from(addr))
    } else {
        None
    };

    let flags = if icmp_type == 136 {
        // NA bayraklari: R (0x80), S (0x40), O (0x20) 4. baytta yer alir
        transport_data[4]
    } else {
        0
    };

    let mut sender_mac = None;
    let mut target_mac = None;

    // Opsiyonlari tara (source/target link-layer address)
    while offset + 2 <= transport_data.len() {
        let opt_type = transport_data[offset];
        let opt_len = transport_data[offset + 1] as usize * 8;

        if opt_len < 8 || offset + opt_len > transport_data.len() {
            break;
        }

        match opt_type {
            1 => {
                // Source Link-Layer Address (MAC)
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&transport_data[offset + 2..offset + 8]);
                sender_mac = Some(MacAddr(mac));
            }
            2 => {
                // Target Link-Layer Address (MAC)
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&transport_data[offset + 2..offset + 8]);
                target_mac = Some(MacAddr(mac));
            }
            _ => {}
        }

        offset += opt_len;
    }

    Some(NdInfo {
        icmp_type,
        target_ip,
        sender_mac,
        target_mac,
        flags,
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

// ───────── ICMP / ICMPv6 Tip ve Kodunu Çöz ─────────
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
        pkt.push(64); // TTL
        pkt.push(6); // Protocol = TCP
        pkt.extend_from_slice(&[0x00, 0x00]); // Header Checksum
        pkt.extend_from_slice(&[192, 168, 1, 100]); // Src IP
        pkt.extend_from_slice(&[10, 0, 0, 1]); // Dst IP

        // TCP portları (ilk 4 bayt)
        pkt.extend_from_slice(&[0x1F, 0x90]); // Src Port = 8080
        pkt.extend_from_slice(&[0x00, 0x50]); // Dst Port = 80

        // Payload (örnek 4 bayt)
        pkt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        pkt
    }

    /// Ethernet + IPv6 + transport cercevesi kur.
    /// `next_header`, IPv6 basligindaki ilk Next Header alanidir.
    fn build_ipv6_frame(next_header: u8, transport: &[u8], payload_len: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0xAA; 6]);
        pkt.extend_from_slice(&[0xBB; 6]);
        pkt.extend_from_slice(&[0x86, 0xDD]); // IPv6

        pkt.push(0x60); // Version=6
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // Traffic class + flow label
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(next_header);
        pkt.push(64); // Hop limit
        pkt.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        pkt.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());

        pkt.extend_from_slice(transport);
        pkt
    }

    fn build_ipv6_tcp(src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&[0x00; 8]); // Seq + Ack
        tcp.push(0x50); // Data offset
        tcp.push(flags);
        tcp.extend_from_slice(&[0x00; 6]);
        build_ipv6_frame(6, &tcp, tcp.len() as u16)
    }

    #[test]
    fn test_parse_tcp_packet() {
        let raw = build_fake_tcp_packet();
        let pkt = parse_ethernet(&raw).expect("Parse basarisiz");

        assert_eq!(pkt.src_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));
        assert_eq!(pkt.dst_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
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
        assert_eq!(parsed.src_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parsed.dst_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parsed.dst_port, Some(4444));
        assert_eq!(parsed.protocol, Protocol::TCP);
    }

    #[test]
    fn test_parse_loopback_ipv6_packet() {
        // Npcap Loopback: AF_INET6 = 23 (little-endian) + IPv6 + TCP
        let ipv6 = build_ipv6_tcp(50000, 443, 0x10);
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0x17, 0x00, 0x00, 0x00]); // AF_INET6 = 23
        pkt.extend_from_slice(&ipv6[14..]); // Ethernet basligini atla

        let parsed = parse_packet(&pkt).expect("IPv6 loopback parse basarisiz");
        assert_eq!(parsed.protocol, Protocol::TCP);
        assert_eq!(parsed.dst_port, Some(443));
        assert!(matches!(parsed.src_ip, IpAddr::V6(_)));
    }

    #[test]
    fn test_too_short_packet() {
        let raw = vec![0u8; 10]; // 14 bayttan kısa
        assert!(parse_ethernet(&raw).is_err());
    }

    #[test]
    fn test_unsupported_ether_type() {
        let mut raw = vec![0u8; 20];
        raw[12] = 0x12; // EtherType = 0x1234 (desteklenmiyor)
        raw[13] = 0x34;
        assert!(parse_ethernet(&raw).is_err());
    }

    #[test]
    fn test_display_packet() {
        let pkt = Packet {
            src_ip: Ipv4Addr::new(192, 168, 1, 1).into(),
            dst_ip: Ipv4Addr::new(8, 8, 8, 8).into(),
            protocol: Protocol::UDP,
            src_port: Some(12345),
            dst_port: Some(53),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 32,
            arp: None,
            nd: None,
            ttl: Some(64),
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

    // ─── IPv6 Testleri ───

    #[test]
    fn test_ipv6_tcp_parsed() {
        let raw = build_ipv6_tcp(54321, 22, 0x02); // SYN
        let pkt = parse_packet(&raw).expect("IPv6 TCP parse basarisiz");

        assert_eq!(pkt.protocol, Protocol::TCP);
        assert_eq!(pkt.src_ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        assert_eq!(pkt.dst_ip, "2001:db8::2".parse::<IpAddr>().unwrap());
        assert_eq!(pkt.src_port, Some(54321));
        assert_eq!(pkt.dst_port, Some(22));
        assert!(pkt.tcp_flags.expect("TCP bayraklari yok").syn);
    }

    #[test]
    fn test_ipv6_icmpv6_echo_request() {
        // ICMPv6 Echo Request: type 128, code 0
        let icmp = [128u8, 0u8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01];
        let raw = build_ipv6_frame(58, &icmp, icmp.len() as u16);

        let pkt = parse_packet(&raw).expect("ICMPv6 parse basarisiz");
        assert_eq!(pkt.protocol, Protocol::ICMPv6);
        assert_eq!(pkt.icmp_type, Some(128));
        assert_eq!(pkt.icmp_code, Some(0));
    }

    #[test]
    fn test_ipv6_extension_header_skipped() {
        // Hop-by-hop uzanti basligi (8 bayt) ardindan UDP gelir.
        let mut ext = Vec::new();
        ext.push(17); // Next header = UDP
        ext.push(0); // Hdr Ext Len = 0 -> 8 bayt
        ext.extend_from_slice(&[0u8; 6]);

        let mut udp = Vec::new();
        udp.extend_from_slice(&1234u16.to_be_bytes());
        udp.extend_from_slice(&53u16.to_be_bytes());
        udp.extend_from_slice(&[0u8; 4]);

        ext.extend_from_slice(&udp);
        let raw = build_ipv6_frame(0, &ext, ext.len() as u16);

        let pkt = parse_packet(&raw).expect("IPv6 uzanti basligi parse basarisiz");
        assert_eq!(pkt.protocol, Protocol::UDP);
        assert_eq!(pkt.dst_port, Some(53));
    }

    #[test]
    fn test_ipv6_non_first_fragment_has_no_ports() {
        // Fragment basligi: offset != 0 -> transport okunmamali.
        let mut frag = Vec::new();
        frag.push(6); // Next header = TCP
        frag.push(0); // Reserved
        frag.extend_from_slice(&0x0008u16.to_be_bytes()); // offset = 1 (>>3)
        frag.extend_from_slice(&[0u8; 4]); // Identification
        frag.extend_from_slice(&[0x00; 20]); // Sahte TCP

        let raw = build_ipv6_frame(44, &frag, frag.len() as u16);
        let pkt = parse_packet(&raw).expect("IPv6 fragment parse basarisiz");

        assert_eq!(pkt.protocol, Protocol::TCP);
        assert_eq!(pkt.src_port, None);
        assert_eq!(pkt.dst_port, None);
        assert_eq!(pkt.tcp_flags, None);
    }

    // ─── ARP Testleri ───

    fn build_arp_frame(sender_mac: [u8; 6], sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0xFF; 6]); // broadcast dst
        pkt.extend_from_slice(&sender_mac);
        pkt.extend_from_slice(&[0x08, 0x06]); // ARP

        pkt.extend_from_slice(&1u16.to_be_bytes()); // htype = Ethernet
        pkt.extend_from_slice(&0x0800u16.to_be_bytes()); // ptype = IPv4
        pkt.push(6); // hlen
        pkt.push(4); // plen
        pkt.extend_from_slice(&2u16.to_be_bytes()); // operation = reply
        pkt.extend_from_slice(&sender_mac);
        pkt.extend_from_slice(&sender_ip);
        pkt.extend_from_slice(&[0x00; 6]); // target mac
        pkt.extend_from_slice(&target_ip);
        pkt
    }

    #[test]
    fn test_arp_packet_parsed() {
        let raw = build_arp_frame([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01], [192, 168, 1, 50], [192, 168, 1, 1]);
        let pkt = parse_packet(&raw).expect("ARP parse basarisiz");

        assert_eq!(pkt.protocol, Protocol::ARP);
        assert_eq!(pkt.src_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(pkt.dst_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        let arp = pkt.arp.expect("ARP bilgisi yok");
        assert_eq!(arp.operation, 2);
        assert_eq!(arp.sender_mac.to_string(), "de:ad:be:ef:00:01");
    }

    #[test]
    fn test_arp_truncated_rejected() {
        let mut raw = build_arp_frame([0xAA; 6], [10, 0, 0, 1], [10, 0, 0, 2]);
        raw.truncate(20);
        assert!(parse_packet(&raw).is_err());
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
        assert_eq!(pkt.src_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)));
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

    #[test]
    fn test_parse_nd_neighbor_advertisement() {
        // ICMPv6 NA (tip 136): 24 bayt sabit + 8 bayt Target Link-Layer Address opsiyonu (type=2, len=1)
        let mut na = vec![0u8; 32];
        na[0] = 136; // Type: Neighbor Advertisement
        na[1] = 0;   // Code
        na[4] = 0x60; // Flags: Solicited (0x40) | Override (0x20)
        // Target Address: fe80::1
        na[8] = 0xfe;
        na[9] = 0x80;
        na[23] = 0x01;
        // Option 2: Target Link-Layer Address
        na[24] = 2;
        na[25] = 1; // 1 * 8 = 8 bayt
        na[26..32].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);

        let nd = parse_nd(&na, 136).expect("NA parse edilemedi");
        assert_eq!(nd.icmp_type, 136);
        assert_eq!(nd.flags, 0x60);
        assert_eq!(nd.target_ip, Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)));
        assert_eq!(nd.target_mac, Some(MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])));
        assert_eq!(nd.sender_mac, None);
    }

    #[test]
    fn test_parse_nd_neighbor_solicitation() {
        // ICMPv6 NS (tip 135): 24 bayt sabit + 8 bayt Source Link-Layer Address opsiyonu (type=1, len=1)
        let mut ns = vec![0u8; 32];
        ns[0] = 135;
        ns[8] = 0xfe;
        ns[9] = 0x80;
        ns[23] = 0x02;
        ns[24] = 1; // Option 1: Source Link-Layer Address
        ns[25] = 1;
        ns[26..32].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

        let nd = parse_nd(&ns, 135).expect("NS parse edilemedi");
        assert_eq!(nd.icmp_type, 135);
        assert_eq!(nd.flags, 0);
        assert_eq!(nd.target_ip, Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)));
        assert_eq!(nd.sender_mac, Some(MacAddr([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])));
        assert_eq!(nd.target_mac, None);
    }
}

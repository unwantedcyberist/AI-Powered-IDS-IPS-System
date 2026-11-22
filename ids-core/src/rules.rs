use std::collections::HashMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::parser::{Packet, Protocol};

// ───────── Önem Seviyesi ─────────
#[derive(Debug, Clone, Copy, PartialEq)]
#[allow(dead_code)]
pub enum Severity {
    Info,
    Warn,
    Alert,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Warn => write!(f, "WARN"),
            Severity::Alert => write!(f, "ALERT"),
        }
    }
}

// ───────── Kural Eşleşme Sonucu ─────────
#[derive(Debug, Clone)]
pub struct RuleMatch {
    pub rule_name: String,
    pub severity: Severity,
    pub packet: Packet,
}

impl fmt::Display for RuleMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} | {}",
            self.severity, self.rule_name, self.packet
        )
    }
}

// ───────── Bilinen Zararlı Portlar ─────────
const DANGEROUS_PORTS: &[(u16, &str)] = &[
    (4444, "Metasploit varsayilan port"),
    (31337, "Back Orifice trojan"),
    (5555, "Android ADB uzaktan erisim"),
    (1337, "Yaygin hackleme portu"),
    (12345, "NetBus trojan"),
    (6667, "IRC botnet C2 kanali"),
    (8443, "Supheli HTTPS alternatif"),
];

// ───────── IP Bazlı Sayaç (Flood Tespiti) ─────────
#[derive(Debug)]
struct FloodTracker {
    counts: HashMap<Ipv4Addr, Vec<Instant>>,
    threshold: usize,       // kaç paket = alarm
    window: Duration,       // kaç saniye içinde
}

impl FloodTracker {
    fn new(threshold: usize, window_secs: u64) -> Self {
        Self {
            counts: HashMap::new(),
            threshold,
            window: Duration::from_secs(window_secs),
        }
    }

    /// Bir IP'den gelen olayı kaydet, eşik aşıldıysa true dön
    fn record(&mut self, ip: Ipv4Addr) -> bool {
        let now = Instant::now();
        let timestamps = self.counts.entry(ip).or_insert_with(Vec::new);

        // Zaman penceresi dışındaki kayıtları temizle
        timestamps.retain(|t| now.duration_since(*t) < self.window);

        // Yeni kaydı ekle
        timestamps.push(now);

        timestamps.len() >= self.threshold
    }

    /// Test için: anında sayaç değerini kontrol et
    fn count(&self, ip: &Ipv4Addr) -> usize {
        self.counts.get(ip).map_or(0, |v| v.len())
    }
}

// ───────── Port Tarama Eşik Yapılandırması ─────────
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortScanThreshold {
    pub threshold: usize, // kaç farklı port = alarm
    pub window: Duration, // kaç saniye içinde
}

#[allow(dead_code)]
pub type PortScanConfig = PortScanThreshold;

impl Default for PortScanThreshold {
    fn default() -> Self {
        Self {
            threshold: 10,
            window: Duration::from_secs(10),
        }
    }
}

impl PortScanThreshold {
    pub fn new(threshold: usize, window_secs: u64) -> Self {
        Self {
            threshold,
            window: Duration::from_secs(window_secs),
        }
    }
}

// ───────── Port Tarama Takipçisi ─────────
#[derive(Debug)]
struct PortScanTracker {
    /// IP → (hedef portlar listesi, zaman damgaları)
    scans: HashMap<Ipv4Addr, Vec<(u16, Instant)>>,
    threshold: PortScanThreshold,
}

impl PortScanTracker {
    fn new(threshold: usize, window_secs: u64) -> Self {
        Self {
            scans: HashMap::new(),
            threshold: PortScanThreshold::new(threshold, window_secs),
        }
    }

    fn from_threshold(threshold: PortScanThreshold) -> Self {
        Self {
            scans: HashMap::new(),
            threshold,
        }
    }

    /// Bir IP'nin hedef portunu kaydet, eşik aşıldıysa true dön
    fn record(&mut self, src_ip: Ipv4Addr, dst_port: u16) -> bool {
        let now = Instant::now();
        let entries = self.scans.entry(src_ip).or_insert_with(Vec::new);

        // Zaman penceresi dışındakileri temizle
        entries.retain(|(_, t)| now.duration_since(*t) < self.threshold.window);

        // Aynı portu tekrar ekleme
        if !entries.iter().any(|(p, _)| *p == dst_port) {
            entries.push((dst_port, now));
        }

        entries.len() >= self.threshold.threshold
    }

    fn unique_ports(&self, ip: &Ipv4Addr) -> usize {
        self.scans.get(ip).map_or(0, |v| v.len())
    }
}

// ───────── Kural Motoru ─────────
#[derive(Debug)]
pub struct RuleEngine {
    icmp_tracker: FloodTracker,
    port_scan_tracker: PortScanTracker,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleEngine {
    /// Varsayılan eşiklerle yeni kural motoru oluştur
    /// - ICMP flood: 10 saniyede 50 ping → alert
    /// - Port scan: 10 saniyede 10 farklı port → alert
    pub fn new() -> Self {
        Self {
            icmp_tracker: FloodTracker::new(50, 10),
            port_scan_tracker: PortScanTracker::from_threshold(PortScanThreshold::default()),
        }
    }

    /// Özel port tarama eşiği ile kural motoru oluştur
    #[allow(dead_code)]
    pub fn with_port_scan_threshold(threshold: PortScanThreshold) -> Self {
        Self {
            icmp_tracker: FloodTracker::new(50, 10),
            port_scan_tracker: PortScanTracker::from_threshold(threshold),
        }
    }

    /// Özel eşiklerle oluştur (test için kullanışlı)
    #[allow(dead_code)]
    pub fn with_thresholds(
        icmp_threshold: usize,
        icmp_window: u64,
        scan_threshold: usize,
        scan_window: u64,
    ) -> Self {
        Self {
            icmp_tracker: FloodTracker::new(icmp_threshold, icmp_window),
            port_scan_tracker: PortScanTracker::new(scan_threshold, scan_window),
        }
    }

    /// Paketi tüm kurallara karşı değerlendir
    /// İlk eşleşen kuralı döndürür (öncelik: zararlı port > port scan > ICMP flood)
    pub fn evaluate(&mut self, packet: &Packet) -> Option<RuleMatch> {
        // Kural 1: Zararlı port kontrolü
        if let Some(m) = self.check_dangerous_port(packet) {
            return Some(m);
        }

        // Kural 2: Port tarama tespiti (TCP)
        if let Some(m) = self.check_port_scan(packet) {
            return Some(m);
        }

        // Kural 3: ICMP flood tespiti
        if let Some(m) = self.check_icmp_flood(packet) {
            return Some(m);
        }

        None
    }

    // ─── Kural 1: Zararlı Port ───
    fn check_dangerous_port(&self, packet: &Packet) -> Option<RuleMatch> {
        let dst_port = packet.dst_port?;

        for &(port, description) in DANGEROUS_PORTS {
            if dst_port == port {
                return Some(RuleMatch {
                    rule_name: format!("ZARARLI_PORT: {} (port {})", description, port),
                    severity: Severity::Alert,
                    packet: packet.clone(),
                });
            }
        }
        None
    }

    // ─── Kural 2: Port Tarama ───
    fn check_port_scan(&mut self, packet: &Packet) -> Option<RuleMatch> {
        if packet.protocol != Protocol::TCP {
            return None;
        }

        let dst_port = packet.dst_port?;

        if self.port_scan_tracker.record(packet.src_ip, dst_port) {
            let count = self.port_scan_tracker.unique_ports(&packet.src_ip);
            return Some(RuleMatch {
                rule_name: format!(
                    "PORT_SCAN: {} farkli port tarandi (esik asildi)",
                    count
                ),
                severity: Severity::Warn,
                packet: packet.clone(),
            });
        }
        None
    }

    // ─── Kural 3: ICMP Flood ───
    fn check_icmp_flood(&mut self, packet: &Packet) -> Option<RuleMatch> {
        if packet.protocol != Protocol::ICMP {
            return None;
        }

        if self.icmp_tracker.record(packet.src_ip) {
            let count = self.icmp_tracker.count(&packet.src_ip);
            return Some(RuleMatch {
                rule_name: format!("ICMP_FLOOD: {} ping (esik asildi)", count),
                severity: Severity::Alert,
                packet: packet.clone(),
            });
        }
        None
    }
}

// ───────── Birim Testleri ─────────
#[cfg(test)]
mod tests {
    use super::*;

    fn make_tcp_packet(src_ip: [u8; 4], dst_port: u16) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]),
            dst_ip: Ipv4Addr::new(10, 0, 0, 1),
            protocol: Protocol::TCP,
            src_port: Some(54321),
            dst_port: Some(dst_port),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
        }
    }

    fn make_icmp_packet(src_ip: [u8; 4]) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]),
            dst_ip: Ipv4Addr::new(10, 0, 0, 1),
            protocol: Protocol::ICMP,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 64,
        }
    }

    #[test]
    fn test_dangerous_port_detected() {
        let mut engine = RuleEngine::new();
        let pkt = make_tcp_packet([192, 168, 1, 50], 4444); // Metasploit portu
        let result = engine.evaluate(&pkt);
        assert!(result.is_some());
        let m = result.unwrap();
        assert_eq!(m.severity, Severity::Alert);
        assert!(m.rule_name.contains("Metasploit"));
    }

    #[test]
    fn test_safe_port_no_match() {
        let mut engine = RuleEngine::new();
        let pkt = make_tcp_packet([192, 168, 1, 50], 80); // Normal HTTP portu
        let result = engine.evaluate(&pkt);
        assert!(result.is_none());
    }

    #[test]
    fn test_port_scan_detection() {
        // Eşik: 5 farklı port = alarm (test için düşük)
        let mut engine = RuleEngine::with_thresholds(50, 10, 5, 10);
        let src = [192, 168, 1, 99];

        // 4 farklı port → henüz alarm yok
        for port in [22, 80, 443, 8080] {
            let pkt = make_tcp_packet(src, port);
            assert!(engine.evaluate(&pkt).is_none());
        }

        // 5. farklı port → alarm!
        let pkt = make_tcp_packet(src, 3389);
        let result = engine.evaluate(&pkt);
        assert!(result.is_some());
        let m = result.unwrap();
        assert_eq!(m.severity, Severity::Warn);
        assert!(m.rule_name.contains("PORT_SCAN"));
    }

    #[test]
    fn test_icmp_flood_detection() {
        // Eşik: 5 ping = alarm (test için düşük)
        let mut engine = RuleEngine::with_thresholds(5, 10, 10, 10);
        let src = [10, 0, 0, 55];

        // 4 ping → henüz alarm yok
        for _ in 0..4 {
            let pkt = make_icmp_packet(src);
            assert!(engine.evaluate(&pkt).is_none());
        }

        // 5. ping → alarm!
        let pkt = make_icmp_packet(src);
        let result = engine.evaluate(&pkt);
        assert!(result.is_some());
        let m = result.unwrap();
        assert_eq!(m.severity, Severity::Alert);
        assert!(m.rule_name.contains("ICMP_FLOOD"));
    }

    #[test]
    fn test_normal_traffic_no_alarm() {
        let mut engine = RuleEngine::new();
        // Normal HTTP trafiği
        let pkt = make_tcp_packet([192, 168, 1, 10], 443);
        assert!(engine.evaluate(&pkt).is_none());
    }

    #[test]
    fn test_all_dangerous_ports() {
        let mut engine = RuleEngine::new();
        for &(port, _) in DANGEROUS_PORTS {
            let pkt = make_tcp_packet([172, 16, 0, 1], port);
            let result = engine.evaluate(&pkt);
            assert!(result.is_some(), "Port {} tespiti basarisiz!", port);
        }
    }
}

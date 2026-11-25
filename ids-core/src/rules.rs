use std::collections::{HashMap, HashSet};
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
            "{} | {}",
            self.rule_name, self.packet
        )
    }
}

// ───────── Kural Değerlendirme Sonucu ─────────
#[derive(Debug, Clone)]
pub enum EvaluationResult {
    Alarm(RuleMatch),
    Suppressed,
    Clean,
}

#[allow(dead_code)]
pub type RuleResult = EvaluationResult;

impl PartialEq for EvaluationResult {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (EvaluationResult::Suppressed, EvaluationResult::Suppressed) => true,
            (EvaluationResult::Clean, EvaluationResult::Clean) => true,
            (EvaluationResult::Alarm(a), EvaluationResult::Alarm(b)) => {
                a.rule_name == b.rule_name && a.severity == b.severity
            }
            _ => false,
        }
    }
}

impl EvaluationResult {
    #[allow(dead_code)]
    pub fn is_alarm(&self) -> bool {
        matches!(self, EvaluationResult::Alarm(_))
    }

    #[allow(dead_code)]
    pub fn is_suppressed(&self) -> bool {
        matches!(self, EvaluationResult::Suppressed)
    }

    #[allow(dead_code)]
    pub fn is_clean(&self) -> bool {
        matches!(self, EvaluationResult::Clean)
    }

    pub fn alarm(self) -> Option<RuleMatch> {
        match self {
            EvaluationResult::Alarm(m) => Some(m),
            _ => None,
        }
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

    /// Süresi dolmuş eski kayıtları temizle
    fn cleanup(&mut self, now: Instant) {
        let window = self.window;
        self.counts.retain(|_, timestamps| {
            timestamps.retain(|t| now.duration_since(*t) < window);
            !timestamps.is_empty()
        });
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
    /// (Kaynak IP, Hedef IP) → (hedef portlar listesi, zaman damgaları)
    scans: HashMap<(Ipv4Addr, Ipv4Addr), Vec<(u16, Instant)>>,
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

    /// Bir IP çiftinin hedef portunu kaydet, eşik aşıldıysa true dön
    fn record(&mut self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, dst_port: u16) -> bool {
        let now = Instant::now();
        let entries = self.scans.entry((src_ip, dst_ip)).or_insert_with(Vec::new);

        // Zaman penceresi dışındakileri temizle
        entries.retain(|(_, t)| now.duration_since(*t) < self.threshold.window);

        // Aynı portu tekrar ekleme
        if !entries.iter().any(|(p, _)| *p == dst_port) {
            entries.push((dst_port, now));
        }

        entries.len() >= self.threshold.threshold
    }

    fn unique_ports(&self, src_ip: &Ipv4Addr, dst_ip: &Ipv4Addr) -> usize {
        self.scans.get(&(*src_ip, *dst_ip)).map_or(0, |v| v.len())
    }

    /// Süresi dolmuş eski kayıtları temizle
    fn cleanup(&mut self, now: Instant) {
        let window = self.threshold.window;
        self.scans.retain(|_, entries| {
            entries.retain(|(_, t)| now.duration_since(*t) < window);
            !entries.is_empty()
        });
    }
}

// ───────── Varsayılan IP Beyaz Listesi ─────────
fn default_whitelist() -> HashSet<Ipv4Addr> {
    [
        Ipv4Addr::new(127, 0, 0, 1),       // Loopback
        Ipv4Addr::new(8, 8, 8, 8),         // Google DNS
        Ipv4Addr::new(8, 8, 4, 4),         // Google DNS ikincil
        Ipv4Addr::new(1, 1, 1, 1),         // Cloudflare DNS
        Ipv4Addr::new(1, 0, 0, 1),         // Cloudflare DNS ikincil
        Ipv4Addr::new(255, 255, 255, 255), // Broadcast
    ]
    .into_iter()
    .collect()
}

// ───────── Kural Motoru ─────────
#[derive(Debug)]
pub struct RuleEngine {
    icmp_tracker: FloodTracker,
    syn_flood_tracker: FloodTracker,
    port_scan_tracker: PortScanTracker,
    cooldowns: HashMap<(Ipv4Addr, String), Instant>,
    whitelist: HashSet<Ipv4Addr>,
    last_cleanup: Instant,
    pub cooldown_duration: Duration,
    cleanup_interval: Duration,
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
            syn_flood_tracker: FloodTracker::new(100, 10),
            port_scan_tracker: PortScanTracker::from_threshold(PortScanThreshold::default()),
            cooldowns: HashMap::new(),
            whitelist: default_whitelist(),
            last_cleanup: Instant::now(),
            cooldown_duration: Duration::from_secs(30),
            cleanup_interval: Duration::from_secs(10),
        }
    }

    /// Cooldown süresi özelleştirilmiş kural motoru
    #[allow(dead_code)]
    pub fn with_cooldown(mut self, duration: Duration) -> Self {
        self.cooldown_duration = duration;
        self
    }

    /// Cooldown süresini değiştir
    #[allow(dead_code)]
    pub fn set_cooldown_duration(&mut self, duration: Duration) {
        self.cooldown_duration = duration;
    }

    /// Özel port tarama eşiği ile kural motoru oluştur
    #[allow(dead_code)]
    pub fn with_port_scan_threshold(threshold: PortScanThreshold) -> Self {
        Self {
            icmp_tracker: FloodTracker::new(50, 10),
            syn_flood_tracker: FloodTracker::new(100, 10),
            port_scan_tracker: PortScanTracker::from_threshold(threshold),
            cooldowns: HashMap::new(),
            whitelist: default_whitelist(),
            last_cleanup: Instant::now(),
            cooldown_duration: Duration::from_secs(30),
            cleanup_interval: Duration::from_secs(10),
        }
    }

    /// Özel eşiklerle oluştur (test için kullanışlı)
    #[allow(dead_code)]
    pub fn with_thresholds(
        icmp_threshold: usize,
        icmp_window: u64,
        scan_threshold: usize,
        scan_window: u64,
        syn_threshold: usize,
        syn_window: u64,
    ) -> Self {
        Self {
            icmp_tracker: FloodTracker::new(icmp_threshold, icmp_window),
            syn_flood_tracker: FloodTracker::new(syn_threshold, syn_window),
            port_scan_tracker: PortScanTracker::new(scan_threshold, scan_window),
            cooldowns: HashMap::new(),
            whitelist: default_whitelist(),
            last_cleanup: Instant::now(),
            cooldown_duration: Duration::from_secs(30),
            cleanup_interval: Duration::from_secs(10),
        }
    }

    /// Beyaz listeye IP ekle
    #[allow(dead_code)]
    pub fn add_whitelist(&mut self, ip: Ipv4Addr) {
        self.whitelist.insert(ip);
    }

    /// Beyaz listeden IP çıkar
    #[allow(dead_code)]
    pub fn remove_whitelist(&mut self, ip: &Ipv4Addr) -> bool {
        self.whitelist.remove(ip)
    }

    /// IP beyaz listede mi kontrol et
    #[allow(dead_code)]
    pub fn is_whitelisted(&self, ip: &Ipv4Addr) -> bool {
        self.whitelist.contains(ip)
    }

    /// Süresi dolmuş kayıtları temizle (bellek şişmesini önlemek için)
    fn cleanup_expired(&mut self, now: Instant) {
        self.icmp_tracker.cleanup(now);
        self.syn_flood_tracker.cleanup(now);
        self.port_scan_tracker.cleanup(now);
        let cooldown_dur = self.cooldown_duration;
        self.cooldowns.retain(|_, last_time| {
            now.duration_since(*last_time) < cooldown_dur
        });
    }

    /// Paketi tüm kurallara karşı değerlendir
    /// Sonuç: Alarm(RuleMatch), Suppressed (cooldown bastırdı) veya Clean (temiz)
    pub fn evaluate(&mut self, packet: &Packet) -> EvaluationResult {
        let now = Instant::now();

        // Periyodik temizlik
        if now.duration_since(self.last_cleanup) >= self.cleanup_interval {
            self.cleanup_expired(now);
            self.last_cleanup = now;
        }

        // Kaynak IP beyaz listedeyse kural kontrolü yapma
        if self.whitelist.contains(&packet.src_ip) {
            return EvaluationResult::Clean;
        }

        // Kural eşleşmelerini kontrol et (kural anahtarı, RuleMatch)
        let (rule_key, rule_match) = if let Some(m) = self.check_dangerous_port(packet) {
            let port = packet.dst_port.unwrap_or(0);
            (format!("ZARARLI_PORT:{}", port), m)
        } else if let Some(m) = self.check_syn_flood(packet) {
            ("SYN_FLOOD".to_string(), m)
        } else if let Some(m) = self.check_port_scan(packet) {
            ("PORT_SCAN".to_string(), m)
        } else if let Some(m) = self.check_icmp_flood(packet) {
            ("ICMP_FLOOD".to_string(), m)
        } else {
            return EvaluationResult::Clean;
        };

        // Cooldown kontrolü: aynı kaynak IP ve aynı kural için
        let cooldown_key = (packet.src_ip, rule_key);
        if let Some(&last_time) = self.cooldowns.get(&cooldown_key) {
            if now.duration_since(last_time) < self.cooldown_duration {
                return EvaluationResult::Suppressed;
            }
        }

        self.cooldowns.insert(cooldown_key, now);
        EvaluationResult::Alarm(rule_match)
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

        if self.port_scan_tracker.record(packet.src_ip, packet.dst_ip, dst_port) {
            let count = self.port_scan_tracker.unique_ports(&packet.src_ip, &packet.dst_ip);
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

        // Sadece Echo Request (Type 8) paketlerini say
        if let Some(icmp_type) = packet.icmp_type {
            if icmp_type != 8 {
                return None;
            }
        }

        if self.icmp_tracker.record(packet.src_ip) {
            let count = self.icmp_tracker.count(&packet.src_ip);
            let icmp_code = packet.icmp_code.unwrap_or(0);
            return Some(RuleMatch {
                rule_name: format!("ICMP_FLOOD: {} ping (esik asildi, code={})", count, icmp_code),
                severity: Severity::Alert,
                packet: packet.clone(),
            });
        }
        None
    }

    // ─── Kural 4: SYN Flood ───
    fn check_syn_flood(&mut self, packet: &Packet) -> Option<RuleMatch> {
        if packet.protocol != Protocol::TCP {
            return None;
        }

        // Sadece saf SYN paketleri (SYN=1, ACK=0)
        let flags = packet.tcp_flags.as_ref()?;
        if !flags.syn || flags.ack {
            return None;
        }

        if self.syn_flood_tracker.record(packet.src_ip) {
            let count = self.syn_flood_tracker.count(&packet.src_ip);
            return Some(RuleMatch {
                rule_name: format!("SYN_FLOOD: {} SYN paketi (esik asildi)", count),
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
    use crate::parser::TcpFlags;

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

    fn make_tcp_packet_to_dst(src_ip: [u8; 4], dst_ip: [u8; 4], dst_port: u16) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]),
            dst_ip: Ipv4Addr::new(dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3]),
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
            icmp_type: Some(8),  // Echo Request
            icmp_code: Some(0),
            payload_len: 64,
        }
    }

    #[test]
    fn test_dangerous_port_detected() {
        let mut engine = RuleEngine::new();
        let pkt = make_tcp_packet([192, 168, 1, 50], 4444); // Metasploit portu
        let result = engine.evaluate(&pkt);
        assert!(result.is_alarm());
        if let EvaluationResult::Alarm(m) = result {
            assert_eq!(m.severity, Severity::Alert);
            assert!(m.rule_name.contains("Metasploit"));
        }
    }

    #[test]
    fn test_safe_port_no_match() {
        let mut engine = RuleEngine::new();
        let pkt = make_tcp_packet([192, 168, 1, 50], 80); // Normal HTTP portu
        assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
    }

    #[test]
    fn test_port_scan_detection() {
        // Eşik: 5 farklı port = alarm (test için düşük)
        let mut engine = RuleEngine::with_thresholds(50, 10, 5, 10, 100, 10);
        let src = [192, 168, 1, 99];

        // 4 farklı port → henüz alarm yok (temiz)
        for port in [22, 80, 443, 8080] {
            let pkt = make_tcp_packet(src, port);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        // 5. farklı port → alarm!
        let pkt = make_tcp_packet(src, 3389);
        let result = engine.evaluate(&pkt);
        assert!(result.is_alarm());
        if let EvaluationResult::Alarm(m) = result {
            assert_eq!(m.severity, Severity::Warn);
            assert!(m.rule_name.contains("PORT_SCAN"));
        }
    }

    #[test]
    fn test_icmp_flood_detection() {
        // Eşik: 5 ping = alarm (test için düşük)
        let mut engine = RuleEngine::with_thresholds(5, 10, 10, 10, 100, 10);
        let src = [10, 0, 0, 55];

        // 4 ping → henüz alarm yok (temiz)
        for _ in 0..4 {
            let pkt = make_icmp_packet(src);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        // 5. ping → alarm!
        let pkt = make_icmp_packet(src);
        let result = engine.evaluate(&pkt);
        assert!(result.is_alarm());
        if let EvaluationResult::Alarm(m) = result {
            assert_eq!(m.severity, Severity::Alert);
            assert!(m.rule_name.contains("ICMP_FLOOD"));
        }
    }

    #[test]
    fn test_normal_traffic_no_alarm() {
        let mut engine = RuleEngine::new();
        // Normal HTTP trafiği
        let pkt = make_tcp_packet([192, 168, 1, 10], 443);
        assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
    }

    #[test]
    fn test_all_dangerous_ports() {
        let mut engine = RuleEngine::new();
        for &(port, _) in DANGEROUS_PORTS {
            let pkt = make_tcp_packet([172, 16, 0, 1], port);
            let result = engine.evaluate(&pkt);
            assert!(result.is_alarm(), "Port {} tespiti basarisiz!", port);
        }
    }

    #[test]
    fn test_cooldown_same_rule_and_ip() {
        let mut engine = RuleEngine::new();
        let pkt = make_tcp_packet([192, 168, 1, 50], 4444);
        assert!(engine.evaluate(&pkt).is_alarm());
        // Aynı IP ve aynı kural için cooldown devrede olmalı
        assert_eq!(engine.evaluate(&pkt), EvaluationResult::Suppressed);
    }

    #[test]
    fn test_cooldown_expiration() {
        let mut engine = RuleEngine::new();
        let pkt = make_tcp_packet([192, 168, 1, 50], 4444);

        // 1. paket: Varsayılan 30s cooldown ile Alarm verilmeli
        assert!(engine.evaluate(&pkt).is_alarm());

        // Hemen ardından gelen 2. paket: Cooldown devrede, bastırılmalı
        assert_eq!(engine.evaluate(&pkt), EvaluationResult::Suppressed);

        // Cooldown süresini 0 milisaniyeye indiriyoruz (beklemeden süresi dolsun)
        engine.cooldown_duration = Duration::from_millis(0);

        // 3. paket: Cooldown süresi dolduğu için tekrar Alarm verilmeli
        assert!(engine.evaluate(&pkt).is_alarm());
    }

    #[test]
    fn test_port_scan_dst_ip_isolation() {
        let mut engine = RuleEngine::with_thresholds(50, 10, 5, 10, 100, 10);
        let src = [192, 168, 1, 99];
        let dst_a = [10, 0, 0, 1];
        let dst_b = [10, 0, 0, 2];

        // Hedef A'ya 4 port tara
        for port in [21, 22, 23, 25] {
            let pkt = make_tcp_packet_to_dst(src, dst_a, port);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        // Hedef B'ye 4 port tara (farklı hedef, eşik 5 aşılmamalı)
        for port in [80, 443, 8080, 8000] {
            let pkt = make_tcp_packet_to_dst(src, dst_b, port);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        // Hedef A'ya 5. portu tara -> Şimdi alarm verilmeli!
        let pkt = make_tcp_packet_to_dst(src, dst_a, 3389);
        assert!(engine.evaluate(&pkt).is_alarm());
    }

    #[test]
    fn test_cleanup_expired_records() {
        let mut tracker = FloodTracker::new(5, 0); // 0 saniye pencere = anında süresi dolar
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        tracker.record(ip);
        assert_eq!(tracker.count(&ip), 1);

        tracker.cleanup(Instant::now());
        assert_eq!(tracker.count(&ip), 0);
    }

    // ─── SYN Flood Test Yardımcıları ───

    fn make_syn_packet(src_ip: [u8; 4], dst_port: u16) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]),
            dst_ip: Ipv4Addr::new(10, 0, 0, 1),
            protocol: Protocol::TCP,
            src_port: Some(54321),
            dst_port: Some(dst_port),
            tcp_flags: Some(TcpFlags { syn: true, ack: false, fin: false, rst: false, psh: false, urg: false }),
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
        }
    }

    fn make_syn_ack_packet(src_ip: [u8; 4], dst_port: u16) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]),
            dst_ip: Ipv4Addr::new(10, 0, 0, 1),
            protocol: Protocol::TCP,
            src_port: Some(54321),
            dst_port: Some(dst_port),
            tcp_flags: Some(TcpFlags { syn: true, ack: true, fin: false, rst: false, psh: false, urg: false }),
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
        }
    }

    #[test]
    fn test_syn_flood_detection() {
        // Eşik: 5 SYN paketi = alarm (test için düşük)
        let mut engine = RuleEngine::with_thresholds(50, 10, 10, 10, 5, 10);
        let src = [10, 0, 0, 77];

        // 4 SYN paketi → henüz alarm yok
        for _ in 0..4 {
            let pkt = make_syn_packet(src, 80);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        // 5. SYN paketi → alarm!
        let pkt = make_syn_packet(src, 80);
        let result = engine.evaluate(&pkt);
        assert!(result.is_alarm());
        if let EvaluationResult::Alarm(m) = result {
            assert_eq!(m.severity, Severity::Alert);
            assert!(m.rule_name.contains("SYN_FLOOD"));
        }
    }

    #[test]
    fn test_syn_ack_not_flood() {
        // SYN+ACK paketleri SYN flood olarak sayılmamalı
        let mut engine = RuleEngine::with_thresholds(50, 10, 10, 10, 3, 10);
        let src = [10, 0, 0, 77];

        for _ in 0..10 {
            let pkt = make_syn_ack_packet(src, 80);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }
    }

    // ─── Beyaz Liste Testleri ───

    #[test]
    fn test_default_whitelist_no_alarm() {
        let mut engine = RuleEngine::with_thresholds(5, 10, 5, 10, 5, 10);

        // 127.0.0.1 ve 8.8.8.8 varsayılan beyaz listede olmalı
        assert!(engine.is_whitelisted(&Ipv4Addr::new(127, 0, 0, 1)));
        assert!(engine.is_whitelisted(&Ipv4Addr::new(8, 8, 8, 8)));

        // Zararlı port (4444) bile beyaz listedeki IP için alarm vermemeli
        let loopback_pkt = make_tcp_packet([127, 0, 0, 1], 4444);
        assert_eq!(engine.evaluate(&loopback_pkt), EvaluationResult::Clean);

        // Yoğun SYN paketleri de 8.8.8.8 için alarm vermemeli
        for _ in 0..10 {
            let dns_syn = make_syn_packet([8, 8, 8, 8], 53);
            assert_eq!(engine.evaluate(&dns_syn), EvaluationResult::Clean);
        }
    }

    #[test]
    fn test_whitelist_add_and_remove() {
        let mut engine = RuleEngine::new();
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        let evil_pkt = make_tcp_packet([192, 168, 1, 50], 4444);

        // Başlangıçta beyaz listede değil → Alarm
        assert!(!engine.is_whitelisted(&ip));
        assert!(engine.evaluate(&evil_pkt).is_alarm());

        // Beyaz listeye ekle → Clean
        engine.add_whitelist(ip);
        assert!(engine.is_whitelisted(&ip));
        assert_eq!(engine.evaluate(&evil_pkt), EvaluationResult::Clean);

        // Beyaz listeden çıkar (cooldown süresi geçmiş gibi sıfırla) → tekrar Alarm
        assert!(engine.remove_whitelist(&ip));
        assert!(!engine.is_whitelisted(&ip));
        engine.cooldown_duration = Duration::from_millis(0);
        assert!(engine.evaluate(&evil_pkt).is_alarm());
    }
}

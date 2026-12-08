use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::cidr::{AsIpAddr, IpMatcher};
use crate::config::{IdsConfig, PortSeverity};
use crate::parser::{MacAddr, Packet, Protocol};

// ───────── Önem Seviyesi ─────────
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

/// Yapılandırmadaki port önem derecesini kural motoruna çevir.
pub(crate) fn severity_from_config(severity: PortSeverity) -> Severity {
    match severity {
        PortSeverity::Alert => Severity::Alert,
        PortSeverity::Warn => Severity::Warn,
        PortSeverity::Info => Severity::Info,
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

// ───────── IP Bazlı Sayaç (Flood Tespiti) ─────────
/// Spoof edilen kaynak IP'lerle bellek sisirmesini sinirlamak icin
/// takip edilecek en fazla benzersiz kayit sayisi.
const MAX_TRACKED_ENTRIES: usize = 100_000;

#[derive(Debug)]
struct FloodTracker {
    counts: HashMap<IpAddr, Vec<Instant>>,
    threshold: usize,       // kaç paket = alarm
    window: Duration,       // kaç saniye içinde
    max_entries: usize,     // en fazla takip edilen IP
}

impl FloodTracker {
    fn new(threshold: usize, window_secs: u64) -> Self {
        Self {
            counts: HashMap::new(),
            threshold,
            window: Duration::from_secs(window_secs),
            max_entries: MAX_TRACKED_ENTRIES,
        }
    }

    /// Bir IP'den gelen olayı kaydet, eşik aşıldıysa true dön
    fn record<A: AsIpAddr>(&mut self, ip: A) -> bool {
        let ip = ip.as_ip_addr();

        // Yeni IP ve kapasite doluysa kaydetme (bellek DoS korumasi).
        if !self.counts.contains_key(&ip) && self.counts.len() >= self.max_entries {
            return false;
        }

        let now = Instant::now();
        let timestamps = self.counts.entry(ip).or_default();

        // Zaman penceresi dışındaki kayıtları temizle
        timestamps.retain(|t| now.duration_since(*t) < self.window);

        // Yeni kaydı ekle
        timestamps.push(now);

        timestamps.len() >= self.threshold
    }

    /// Test için: anında sayaç değerini kontrol et
    fn count<A: AsIpAddr + ?Sized>(&self, ip: &A) -> usize {
        self.counts
            .get(&ip.as_ip_addr())
            .map_or(0, |v| v.len())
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
    scans: HashMap<(IpAddr, IpAddr), Vec<(u16, Instant)>>,
    threshold: PortScanThreshold,
    max_entries: usize,
}

impl PortScanTracker {
    fn new(threshold: usize, window_secs: u64) -> Self {
        Self {
            scans: HashMap::new(),
            threshold: PortScanThreshold::new(threshold, window_secs),
            max_entries: MAX_TRACKED_ENTRIES,
        }
    }

    fn from_threshold(threshold: PortScanThreshold) -> Self {
        Self {
            scans: HashMap::new(),
            threshold,
            max_entries: MAX_TRACKED_ENTRIES,
        }
    }

    /// Bir IP çiftinin hedef portunu kaydet, eşik aşıldıysa true dön
    fn record<S: AsIpAddr, D: AsIpAddr>(
        &mut self,
        src_ip: S,
        dst_ip: D,
        dst_port: u16,
    ) -> bool {
        let key = (src_ip.as_ip_addr(), dst_ip.as_ip_addr());

        // Yeni IP cifti ve kapasite doluysa kaydetme (bellek DoS korumasi).
        if !self.scans.contains_key(&key) && self.scans.len() >= self.max_entries {
            return false;
        }

        let now = Instant::now();
        let entries = self.scans.entry(key).or_default();

        // Zaman penceresi dışındakileri temizle
        entries.retain(|(_, t)| now.duration_since(*t) < self.threshold.window);

        // Aynı portu tekrar ekleme
        if !entries.iter().any(|(p, _)| *p == dst_port) {
            entries.push((dst_port, now));
        }

        entries.len() >= self.threshold.threshold
    }

    fn unique_ports<S: AsIpAddr + ?Sized, D: AsIpAddr + ?Sized>(
        &self,
        src_ip: &S,
        dst_ip: &D,
    ) -> usize {
        self.scans
            .get(&(src_ip.as_ip_addr(), dst_ip.as_ip_addr()))
            .map_or(0, |v| v.len())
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

// ───────── ARP Sahteleme (Spoofing) Takipçisi ─────────
/// Ayni IP adresini birden fazla MAC adresiyle gormeyi tespit eder.
#[derive(Debug)]
struct ArpTracker {
    /// IP → (MAC → ilk gorulme zamani)
    seen: HashMap<IpAddr, HashMap<MacAddr, Instant>>,
    window: Duration,
    max_entries: usize,
}

impl ArpTracker {
    fn new(window_secs: u64) -> Self {
        Self {
            seen: HashMap::new(),
            window: Duration::from_secs(window_secs),
            max_entries: MAX_TRACKED_ENTRIES,
        }
    }

    /// ARP gonderimini kaydet. Ayni IP farkli bir MAC ile gorulduyse true don.
    fn record(&mut self, ip: IpAddr, mac: MacAddr) -> bool {
        if !self.seen.contains_key(&ip) && self.seen.len() >= self.max_entries {
            return false;
        }

        let now = Instant::now();
        let macs = self.seen.entry(ip).or_default();
        macs.retain(|_, t| now.duration_since(*t) < self.window);
        macs.insert(mac, now);

        macs.len() > 1
    }

    fn cleanup(&mut self, now: Instant) {
        let window = self.window;
        self.seen.retain(|_, macs| {
            macs.retain(|_, t| now.duration_since(*t) < window);
            !macs.is_empty()
        });
    }
}

// ───────── IPv6 Neighbor Discovery (ND) Sahteleme Takipçisi ─────────
/// Ayni IPv6 adresini birden fazla MAC adresiyle gormeyi tespit eder (NA/NS).
#[derive(Debug)]
struct NdTracker {
    /// IP → (MAC → ilk gorulme zamani)
    seen: HashMap<IpAddr, HashMap<MacAddr, Instant>>,
    window: Duration,
    max_entries: usize,
}

impl NdTracker {
    fn new(window_secs: u64) -> Self {
        Self {
            seen: HashMap::new(),
            window: Duration::from_secs(window_secs),
            max_entries: MAX_TRACKED_ENTRIES,
        }
    }

    /// ND gonderimini kaydet (sender_mac varsa). Ayni IP farkli bir MAC ile gorulduyse true don.
    fn record(&mut self, ip: IpAddr, mac: Option<MacAddr>) -> bool {
        let Some(mac) = mac else {
            return false;
        };
        if !self.seen.contains_key(&ip) && self.seen.len() >= self.max_entries {
            return false;
        }

        let now = Instant::now();
        let macs = self.seen.entry(ip).or_default();
        macs.retain(|_, t| now.duration_since(*t) < self.window);
        macs.insert(mac, now);

        macs.len() > 1
    }

    fn cleanup(&mut self, now: Instant) {
        let window = self.window;
        self.seen.retain(|_, macs| {
            macs.retain(|_, t| now.duration_since(*t) < window);
            !macs.is_empty()
        });
    }
}

/// IPv6 Router Advertisement (RA) gonderen router IP'lerini takip eder.
/// Kisa pencerede birden fazla router RA yayinlarsa sahte router uyarisi uretir.
#[derive(Debug)]
struct RaTracker {
    routers: HashMap<IpAddr, Instant>,
    window: Duration,
    max_entries: usize,
}

impl RaTracker {
    fn new(window_secs: u64) -> Self {
        Self {
            routers: HashMap::new(),
            window: Duration::from_secs(window_secs),
            max_entries: MAX_TRACKED_ENTRIES,
        }
    }

    /// Router IP'sini kaydet. Pencerede 1'den fazla farkli router varsa true don.
    fn record(&mut self, router_ip: IpAddr) -> bool {
        if !self.routers.contains_key(&router_ip) && self.routers.len() >= self.max_entries {
            return false;
        }
        let now = Instant::now();
        let window = self.window;
        self.routers.retain(|_, t| now.duration_since(*t) < window);
        self.routers.insert(router_ip, now);
        self.routers.len() > 1
    }

    fn cleanup(&mut self, now: Instant) {
        let window = self.window;
        self.routers.retain(|_, t| now.duration_since(*t) < window);
    }
}

// ───────── TTL Tabanlı IP Sahteleme Takipçisi ─────────
/// Ayni kaynak IP icin kisa pencerede buyuk TTL/HopLimit degisimini tespit eder.
#[derive(Debug)]
struct TtlTracker {
    /// IP → (min_ttl, max_ttl, son_gorulme)
    seen: HashMap<IpAddr, (u8, u8, Instant)>,
    window: Duration,
    min_delta: u8,
    max_entries: usize,
}

impl TtlTracker {
    fn new(window_secs: u64, min_delta: u8) -> Self {
        Self {
            seen: HashMap::new(),
            window: Duration::from_secs(window_secs),
            min_delta,
            max_entries: MAX_TRACKED_ENTRIES,
        }
    }

    fn record(&mut self, ip: IpAddr, ttl: u8) -> Option<(u8, u8)> {
        if ttl == 0 || ip.is_unspecified() || ip.is_loopback() {
            return None;
        }
        if !self.seen.contains_key(&ip) && self.seen.len() >= self.max_entries {
            return None;
        }

        let now = Instant::now();
        let entry = self
            .seen
            .entry(ip)
            .and_modify(|(min_t, max_t, ts)| {
                if now.duration_since(*ts) >= self.window {
                    *min_t = ttl;
                    *max_t = ttl;
                } else {
                    *min_t = (*min_t).min(ttl);
                    *max_t = (*max_t).max(ttl);
                }
                *ts = now;
            })
            .or_insert((ttl, ttl, now));

        if entry.1.saturating_sub(entry.0) >= self.min_delta {
            Some((entry.0, entry.1))
        } else {
            None
        }
    }

    fn cleanup(&mut self, now: Instant) {
        let window = self.window;
        self.seen
            .retain(|_, (_, _, ts)| now.duration_since(*ts) < window);
    }
}

// ───────── Kural Motoru ─────────
#[derive(Debug)]
pub struct RuleEngine {
    icmp_tracker: FloodTracker,
    syn_flood_tracker: FloodTracker,
    port_scan_tracker: PortScanTracker,
    arp_tracker: ArpTracker,
    nd_tracker: NdTracker,
    ra_tracker: RaTracker,
    ttl_tracker: TtlTracker,
    cooldowns: HashMap<(IpAddr, String), Instant>,
    whitelist: IpMatcher,
    dangerous_ports: Vec<(u16, String, Severity)>,
    last_cleanup: Instant,
    pub cooldown_duration: Duration,
    cleanup_interval: Duration,
    /// Saniyede max alarm sayisi (0 = sinirsiz)
    alarm_rate_limit: usize,
    /// Alarm rate limiting icin zaman damgalari
    alarm_timestamps: Vec<Instant>,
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
        Self::from_config(&IdsConfig::default())
    }

    /// Yapılandırma nesnesinden kural motoru oluştur
    pub fn from_config(config: &IdsConfig) -> Self {
        Self {
            icmp_tracker: FloodTracker::new(
                config.icmp_flood.threshold,
                config.icmp_flood.window_secs,
            ),
            syn_flood_tracker: FloodTracker::new(
                config.syn_flood.threshold,
                config.syn_flood.window_secs,
            ),
            port_scan_tracker: PortScanTracker::new(
                config.port_scan.threshold,
                config.port_scan.window_secs,
            ),
            arp_tracker: ArpTracker::new(60),
            nd_tracker: NdTracker::new(60),
            ra_tracker: RaTracker::new(60),
            ttl_tracker: TtlTracker::new(60, 10),
            cooldowns: HashMap::new(),
            whitelist: config.parse_whitelist(),
            dangerous_ports: config
                .dangerous_port_rules()
                .into_iter()
                .map(|(port, description, severity)| {
                    (port, description, severity_from_config(severity))
                })
                .collect(),
            last_cleanup: Instant::now(),
            cooldown_duration: Duration::from_secs(config.cooldown_secs),
            cleanup_interval: Duration::from_secs(10),
            alarm_rate_limit: config.alarm_rate_limit,
            alarm_timestamps: Vec::new(),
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
        let mut engine = Self::new();
        engine.port_scan_tracker = PortScanTracker::from_threshold(threshold);
        engine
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
        let mut engine = Self::new();
        engine.icmp_tracker = FloodTracker::new(icmp_threshold, icmp_window);
        engine.syn_flood_tracker = FloodTracker::new(syn_threshold, syn_window);
        engine.port_scan_tracker = PortScanTracker::new(scan_threshold, scan_window);
        engine
    }

    /// Beyaz listeye IP ekle
    #[allow(dead_code)]
    pub fn add_whitelist<A: AsIpAddr>(&mut self, ip: A) {
        self.whitelist.insert(ip);
    }

    /// Beyaz listeden tam IP çıkar (CIDR blokları etkilenmez)
    #[allow(dead_code)]
    pub fn remove_whitelist<A: AsIpAddr>(&mut self, ip: &A) -> bool {
        self.whitelist.remove(ip)
    }

    /// IP beyaz listede mi kontrol et (tam IP veya CIDR)
    #[allow(dead_code)]
    pub fn is_whitelisted<A: AsIpAddr + ?Sized>(&self, ip: &A) -> bool {
        self.whitelist.contains(ip)
    }

    /// Süresi dolmuş kayıtları temizle (bellek şişmesini önlemek için)
    fn cleanup_expired(&mut self, now: Instant) {
        self.icmp_tracker.cleanup(now);
        self.syn_flood_tracker.cleanup(now);
        self.port_scan_tracker.cleanup(now);
        self.arp_tracker.cleanup(now);
        self.nd_tracker.cleanup(now);
        self.ra_tracker.cleanup(now);
        self.ttl_tracker.cleanup(now);
        let cooldown_dur = self.cooldown_duration;
        self.cooldowns.retain(|_, last_time| {
            now.duration_since(*last_time) < cooldown_dur
        });
    }

    /// Paketi tüm kurallara karşı değerlendir
    /// Sonuç: Alarm(RuleMatch), Suppressed (cooldown bastirdi) veya Clean (temiz)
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

        // Tüm kuralları değerlendir ki zararlı port eşleşmesi sayaçları gölgelemesin
        let dangerous = self
            .check_dangerous_port(packet)
            .map(|m| (format!("ZARARLI_PORT:{}", packet.dst_port.unwrap_or(0)), m));
        let syn = self.check_syn_flood(packet).map(|m| ("SYN_FLOOD".to_string(), m));
        let scan = self.check_port_scan(packet).map(|m| ("PORT_SCAN".to_string(), m));
        let icmp = self.check_icmp_flood(packet).map(|m| ("ICMP_FLOOD".to_string(), m));
        let arp = self.check_arp_spoof(packet).map(|m| ("ARP_SPOOF".to_string(), m));
        let nd = self.check_nd_spoof(packet).map(|m| {
            let key = m
                .rule_name
                .split(':')
                .next()
                .unwrap_or("ND_SPOOF")
                .to_string();
            (key, m)
        });
        let ttl = self.check_ttl_spoof(packet).map(|m| ("IP_SPOOF".to_string(), m));

        let matches: Vec<(String, RuleMatch)> = [dangerous, syn, scan, icmp, arp, nd, ttl]
            .into_iter()
            .flatten()
            .collect();

        if matches.is_empty() {
            return EvaluationResult::Clean;
        }

        // Cooldown'da olmayan ilk eşleşmeyi alarm olarak döndür; hepsi cooldown'daysa bastır
        for (rule_key, rule_match) in matches {
            let cooldown_key = (packet.src_ip, rule_key);
            if let Some(&last_time) = self.cooldowns.get(&cooldown_key)
                && now.duration_since(last_time) < self.cooldown_duration
            {
                continue;
            }

            // Alarm rate limiting: son 1 saniyedeki alarm sayisini kontrol et
            if self.alarm_rate_limit > 0 {
                self.alarm_timestamps
                    .retain(|t| now.duration_since(*t) < Duration::from_secs(1));
                if self.alarm_timestamps.len() >= self.alarm_rate_limit {
                    return EvaluationResult::Suppressed;
                }
                self.alarm_timestamps.push(now);
            }

            // Cooldown tablosunu da sinirla; spoof edilen benzersiz IP'ler
            // bellegi sinirsiz buyutmesin.
            if self.cooldowns.len() < MAX_TRACKED_ENTRIES
                || self.cooldowns.contains_key(&cooldown_key)
            {
                self.cooldowns.insert(cooldown_key, now);
            }

            return EvaluationResult::Alarm(rule_match);
        }

        EvaluationResult::Suppressed
    }

    // ─── Kural 1: Zararlı Port ───
    fn check_dangerous_port(&self, packet: &Packet) -> Option<RuleMatch> {
        let dst_port = packet.dst_port?;

        for (port, description, severity) in &self.dangerous_ports {
            if dst_port == *port {
                return Some(RuleMatch {
                    rule_name: format!("ZARARLI_PORT: {} (port {})", description, port),
                    severity: *severity,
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

        // Yalnizca ACK'siz paketler (SYN/NULL/FIN gibi baglanti denemeleri)
        // sayilir. Kurulu bir baglantinin veri paketleri port tarama sayilmaz.
        let flags = packet.tcp_flags?;
        if flags.ack {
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
        if !matches!(packet.protocol, Protocol::ICMP | Protocol::ICMPv6) {
            return None;
        }

        // Sadece Echo Request (IPv4 tip 8, ICMPv6 tip 128) paketlerini say;
        // tipi okunamayan (kesik) ICMP paketleri flood sayacina eklenmez.
        if !matches!(packet.icmp_type, Some(8) | Some(128)) {
            return None;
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

    // ─── Kural 5: ARP Sahteleme (Spoofing) ───
    fn check_arp_spoof(&mut self, packet: &Packet) -> Option<RuleMatch> {
        let arp = packet.arp?;
        if packet.protocol != Protocol::ARP {
            return None;
        }

        // 0.0.0.0 kaynakli ARP probe paketleri sahteleme sayilmaz.
        if packet.src_ip.is_unspecified() {
            return None;
        }

        if self.arp_tracker.record(packet.src_ip, arp.sender_mac) {
            return Some(RuleMatch {
                rule_name: format!(
                    "ARP_SPOOF: {} adresi birden fazla MAC ile goruldu (son MAC {})",
                    packet.src_ip, arp.sender_mac
                ),
                severity: Severity::Warn,
                packet: packet.clone(),
            });
        }
        None
    }

    // ─── Kural 6: IPv6 ND Sahteleme (NS/NA/RA/Redirect) ───
    fn check_nd_spoof(&mut self, packet: &Packet) -> Option<RuleMatch> {
        let nd = packet.nd?;
        if packet.protocol != Protocol::ICMPv6 {
            return None;
        }

        // Router Advertisement (134): birden fazla router IP veya ayni router icin farkli MAC
        if nd.icmp_type == 134 && !packet.src_ip.is_unspecified() {
            let rogue_router = self.ra_tracker.record(packet.src_ip);
            let mac_spoof = self.nd_tracker.record(packet.src_ip, nd.sender_mac);
            if rogue_router || mac_spoof {
                return Some(RuleMatch {
                    rule_name: format!(
                        "ND_RA_SPOOF: Supheli IPv6 Router Advertisement (kaynak {})",
                        packet.src_ip
                    ),
                    severity: Severity::Warn,
                    packet: packet.clone(),
                });
            }
            return None;
        }

        let (label, tracked_ip, mac) = match nd.icmp_type {
            // Neighbor Solicitation: kaynak IP -> sender_mac
            135 if !packet.src_ip.is_unspecified() => ("ND_SPOOF", packet.src_ip, nd.sender_mac?),
            // Neighbor Advertisement: target_ip -> target_mac
            136 => {
                let target_ip = IpAddr::V6(nd.target_ip?);
                if target_ip.is_unspecified() {
                    return None;
                }
                ("ND_SPOOF", target_ip, nd.target_mac?)
            }
            // Redirect (137): target_ip -> target_mac (veya sender_mac)
            137 => {
                let target_ip = IpAddr::V6(nd.target_ip?);
                if target_ip.is_unspecified() {
                    return None;
                }
                let mac = nd.target_mac.or(nd.sender_mac)?;
                ("ND_REDIRECT_SPOOF", target_ip, mac)
            }
            _ => return None,
        };

        if self.nd_tracker.record(tracked_ip, Some(mac)) {
            return Some(RuleMatch {
                rule_name: format!(
                    "{}: {} adresi birden fazla MAC ile goruldu (son MAC {})",
                    label, tracked_ip, mac
                ),
                severity: Severity::Warn,
                packet: packet.clone(),
            });
        }
        None
    }

    // ─── Kural 7: TTL Tabanlı IP Sahteleme ───
    fn check_ttl_spoof(&mut self, packet: &Packet) -> Option<RuleMatch> {
        let ttl = packet.ttl?;
        let (min_ttl, max_ttl) = self.ttl_tracker.record(packet.src_ip, ttl)?;
        Some(RuleMatch {
            rule_name: format!(
                "IP_SPOOF: {} icin supheli TTL degisimi (min={}, max={})",
                packet.src_ip, min_ttl, max_ttl
            ),
            severity: Severity::Warn,
            packet: packet.clone(),
        })
    }
}

// ───────── Birim Testleri ─────────
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_DANGEROUS_PORTS;
    use crate::parser::TcpFlags;
    use std::net::Ipv4Addr;

    fn make_tcp_packet(src_ip: [u8; 4], dst_port: u16) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]).into(),
            dst_ip: Ipv4Addr::new(10, 0, 0, 1).into(),
            protocol: Protocol::TCP,
            src_port: Some(54321),
            dst_port: Some(dst_port),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
            arp: None,
            nd: None,
            ttl: None,
        }
    }

    fn make_tcp_packet_to_dst(src_ip: [u8; 4], dst_ip: [u8; 4], dst_port: u16) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]).into(),
            dst_ip: Ipv4Addr::new(dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3]).into(),
            protocol: Protocol::TCP,
            src_port: Some(54321),
            dst_port: Some(dst_port),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
            arp: None,
            nd: None,
            ttl: None,
        }
    }

    fn make_syn_packet_to_dst(src_ip: [u8; 4], dst_ip: [u8; 4], dst_port: u16) -> Packet {
        Packet {
            tcp_flags: Some(TcpFlags {
                syn: true,
                ack: false,
                fin: false,
                rst: false,
                psh: false,
                urg: false,
            }),
            ..make_tcp_packet_to_dst(src_ip, dst_ip, dst_port)
        }
    }

    fn make_icmp_packet(src_ip: [u8; 4]) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]).into(),
            dst_ip: Ipv4Addr::new(10, 0, 0, 1).into(),
            protocol: Protocol::ICMP,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: Some(8),  // Echo Request
            icmp_code: Some(0),
            payload_len: 64,
            arp: None,
            nd: None,
            ttl: None,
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
            let pkt = make_syn_packet(src, port);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        // 5. farklı port → alarm!
        let pkt = make_syn_packet(src, 3389);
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
        for &(port, _, _) in DEFAULT_DANGEROUS_PORTS {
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
            let pkt = make_syn_packet_to_dst(src, dst_a, port);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        // Hedef B'ye 4 port tara (farklı hedef, eşik 5 aşılmamalı)
        for port in [80, 443, 8080, 8000] {
            let pkt = make_syn_packet_to_dst(src, dst_b, port);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        // Hedef A'ya 5. portu tara -> Şimdi alarm verilmeli!
        let pkt = make_syn_packet_to_dst(src, dst_a, 3389);
        assert!(engine.evaluate(&pkt).is_alarm());
    }

    #[test]
    fn test_suspicious_ports_are_warn_not_alert() {
        let mut engine = RuleEngine::new();

        for port in [5555, 8443] {
            let pkt = make_tcp_packet([192, 168, 1, 60], port);
            match engine.evaluate(&pkt) {
                EvaluationResult::Alarm(m) => {
                    assert_eq!(m.severity, Severity::Warn, "port {}", port)
                }
                other => panic!("port {} icin alarm bekleniyordu: {:?}", port, other),
            }
        }
    }

    #[test]
    fn test_high_risk_port_still_alert() {
        let mut engine = RuleEngine::new();
        let pkt = make_tcp_packet([192, 168, 1, 61], 4444);

        match engine.evaluate(&pkt) {
            EvaluationResult::Alarm(m) => assert_eq!(m.severity, Severity::Alert),
            other => panic!("4444 icin alarm bekleniyordu: {:?}", other),
        }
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
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]).into(),
            dst_ip: Ipv4Addr::new(10, 0, 0, 1).into(),
            protocol: Protocol::TCP,
            src_port: Some(54321),
            dst_port: Some(dst_port),
            tcp_flags: Some(TcpFlags { syn: true, ack: false, fin: false, rst: false, psh: false, urg: false }),
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
            arp: None,
            nd: None,
            ttl: None,
        }
    }

    fn make_syn_ack_packet(src_ip: [u8; 4], dst_port: u16) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src_ip[0], src_ip[1], src_ip[2], src_ip[3]).into(),
            dst_ip: Ipv4Addr::new(10, 0, 0, 1).into(),
            protocol: Protocol::TCP,
            src_port: Some(54321),
            dst_port: Some(dst_port),
            tcp_flags: Some(TcpFlags { syn: true, ack: true, fin: false, rst: false, psh: false, urg: false }),
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
            arp: None,
            nd: None,
            ttl: None,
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

    #[test]
    fn test_rule_engine_from_config() {
        let toml_str = r#"
            cooldown_secs = 60
            whitelist = ["10.10.10.10"]

            [syn_flood]
            threshold = 3
            window_secs = 10

            [[dangerous_ports]]
            port = 7777
            description = "Ozel test zararli portu"
        "#;

        let cfg = IdsConfig::from_toml_str(toml_str).expect("Config parse hatasi");
        let mut engine = RuleEngine::from_config(&cfg);

        // Özel zararlı port 7777 tespit edilmeli
        let custom_evil = make_tcp_packet([192, 168, 1, 50], 7777);
        assert!(engine.evaluate(&custom_evil).is_alarm());

        // Özel beyaz liste IP'si 10.10.10.10 filtrelenmeli
        let wl_pkt = make_tcp_packet([10, 10, 10, 10], 7777);
        assert_eq!(engine.evaluate(&wl_pkt), EvaluationResult::Clean);

        // Özel SYN eşiği (3) çalışmalı
        for _ in 0..2 {
            assert_eq!(
                engine.evaluate(&make_syn_packet([192, 168, 1, 88], 80)),
                EvaluationResult::Clean
            );
        }
        assert!(engine
            .evaluate(&make_syn_packet([192, 168, 1, 88], 80))
            .is_alarm());
    }

    #[test]
    fn test_dangerous_port_still_tracks_syn_and_scan() {
        let mut engine = RuleEngine::with_thresholds(50, 10, 10, 10, 3, 10);
        let src = [10, 0, 0, 42];

        // Port 4444'e gelen ilk SYN paketi zararlı port alarmı verir (cooldown'a girer),
        // ancak SYN sayacı yine de güncellenmelidir.
        assert!(engine.evaluate(&make_syn_packet(src, 4444)).is_alarm());
        assert_eq!(engine.evaluate(&make_syn_packet(src, 4444)), EvaluationResult::Suppressed);

        // 3. SYN paketiyle eşik aşılmalı ve SYN_FLOOD alarmı üretilmeli
        let result = engine.evaluate(&make_syn_packet(src, 4444));
        assert!(result.is_alarm());
        if let EvaluationResult::Alarm(m) = result {
            assert!(m.rule_name.contains("SYN_FLOOD"));
        }
    }

    #[test]
    fn test_port_scan_ignores_acked_traffic() {
        // Kurulu bağlantı verisi (ACK'li) farklı portlara gitse de tarama sayılmaz.
        let mut engine = RuleEngine::with_thresholds(50, 10, 3, 10, 100, 10);
        let src = [192, 168, 1, 77];

        for port in [1000, 1001, 1002, 1003, 1004] {
            let pkt = make_syn_ack_packet(src, port);
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }
    }

    #[test]
    fn test_icmp_flood_ignores_non_echo() {
        // Echo Reply (type 0) ve tipi okunamayan ICMP flood sayılmamalı.
        let mut engine = RuleEngine::with_thresholds(3, 10, 10, 10, 100, 10);
        let src = [10, 0, 0, 88];

        for _ in 0..10 {
            let mut pkt = make_icmp_packet(src);
            pkt.icmp_type = Some(0); // Echo Reply
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);

            let mut unknown = make_icmp_packet(src);
            unknown.icmp_type = None;
            assert_eq!(engine.evaluate(&unknown), EvaluationResult::Clean);
        }
    }

    #[test]
    fn test_flood_tracker_entry_cap() {
        // Spoof edilen benzersiz IP'ler kapasiteyi aşınca yeni kayıt eklenmemeli.
        let mut tracker = FloodTracker {
            counts: HashMap::new(),
            threshold: 1,
            window: Duration::from_secs(10),
            max_entries: 2,
        };

        assert!(tracker.record(Ipv4Addr::new(203, 0, 113, 1)));
        assert!(tracker.record(Ipv4Addr::new(203, 0, 113, 2)));
        assert!(!tracker.record(Ipv4Addr::new(203, 0, 113, 3)));
        assert_eq!(tracker.count(&Ipv4Addr::new(203, 0, 113, 3)), 0);
        assert_eq!(tracker.counts.len(), 2);
    }

    #[test]
    fn test_port_scan_tracker_entry_cap() {
        let mut tracker = PortScanTracker {
            scans: HashMap::new(),
            threshold: PortScanThreshold::new(1, 10),
            max_entries: 1,
        };

        assert!(tracker.record(
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            80
        ));
        assert!(!tracker.record(
            Ipv4Addr::new(203, 0, 113, 2),
            Ipv4Addr::new(10, 0, 0, 2),
            80
        ));
        assert_eq!(tracker.scans.len(), 1);
    }

    // ─── ARP ve IPv6 Testleri ───

    fn make_arp_packet(sender_mac: [u8; 6], sender_ip: [u8; 4]) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(sender_ip[0], sender_ip[1], sender_ip[2], sender_ip[3]).into(),
            dst_ip: Ipv4Addr::new(192, 168, 1, 1).into(),
            protocol: Protocol::ARP,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
            arp: Some(crate::parser::ArpInfo {
                sender_mac: MacAddr(sender_mac),
                target_mac: MacAddr([0x00; 6]),
                operation: 2,
            }),
            nd: None,
            ttl: None,
        }
    }

    #[test]
    fn test_arp_spoof_detected() {
        let mut engine = RuleEngine::new();
        let ip = [192, 168, 1, 50];

        // Ilk MAC: temiz
        assert_eq!(
            engine.evaluate(&make_arp_packet([0xAA; 6], ip)),
            EvaluationResult::Clean
        );

        // Ayni IP, farkli MAC: ARP spoof alarmi
        let result = engine.evaluate(&make_arp_packet([0xBB; 6], ip));
        assert!(result.is_alarm());
        if let EvaluationResult::Alarm(m) = result {
            assert!(m.rule_name.contains("ARP_SPOOF"));
            assert_eq!(m.severity, Severity::Warn);
        }
    }

    #[test]
    fn test_arp_same_mac_not_alarm() {
        let mut engine = RuleEngine::new();
        for _ in 0..10 {
            assert_eq!(
                engine.evaluate(&make_arp_packet([0xAA; 6], [192, 168, 1, 51])),
                EvaluationResult::Clean
            );
        }
    }

    #[test]
    fn test_icmpv6_echo_flood_detected() {
        let mut engine = RuleEngine::with_thresholds(3, 10, 10, 10, 100, 10);

        for _ in 0..2 {
            let mut pkt = make_icmp_packet([10, 0, 0, 9]);
            pkt.protocol = Protocol::ICMPv6;
            pkt.icmp_type = Some(128); // ICMPv6 Echo Request
            assert_eq!(engine.evaluate(&pkt), EvaluationResult::Clean);
        }

        let mut pkt = make_icmp_packet([10, 0, 0, 9]);
        pkt.protocol = Protocol::ICMPv6;
        pkt.icmp_type = Some(128);
        let result = engine.evaluate(&pkt);
        assert!(result.is_alarm());
        if let EvaluationResult::Alarm(m) = result {
            assert!(m.rule_name.contains("ICMP_FLOOD"));
        }
    }

    #[test]
    fn test_nd_spoof_detected() {
        use std::net::Ipv6Addr;
        let mut engine = RuleEngine::new();
        let target_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

        let make_na = |mac: [u8; 6]| Packet {
            src_ip: IpAddr::V6(target_v6),
            dst_ip: IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
            protocol: Protocol::ICMPv6,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: Some(136),
            icmp_code: Some(0),
            payload_len: 24,
            arp: None,
            nd: Some(crate::parser::NdInfo {
                icmp_type: 136,
                target_ip: Some(target_v6),
                sender_mac: None,
                target_mac: Some(MacAddr(mac)),
                flags: 0x60,
            }),
            ttl: None,
        };

        assert_eq!(engine.evaluate(&make_na([0x11; 6])), EvaluationResult::Clean);

        let result = engine.evaluate(&make_na([0x22; 6]));
        assert!(result.is_alarm());
        if let EvaluationResult::Alarm(m) = result {
            assert!(m.rule_name.contains("ND_SPOOF"));
            assert_eq!(m.severity, Severity::Warn);
        }
    }

    #[test]
    fn test_alarm_rate_limit_only_limits_alarms() {
        let cfg = IdsConfig {
            alarm_rate_limit: 1,
            ..IdsConfig::default()
        };
        let mut engine = RuleEngine::from_config(&cfg);

        let evil1 = make_tcp_packet([10, 0, 0, 1], 4444);
        let evil2 = make_tcp_packet([10, 0, 0, 2], 4444);
        let clean = make_tcp_packet([10, 0, 0, 3], 80);

        assert!(engine.evaluate(&evil1).is_alarm());
        assert_eq!(engine.evaluate(&evil2), EvaluationResult::Suppressed);
        // Temiz paketler rate limit nedeniyle bastirilmamali
        assert_eq!(engine.evaluate(&clean), EvaluationResult::Clean);
    }

    #[test]
    fn test_nd_ra_rogue_router_detected() {
        use std::net::Ipv6Addr;
        let mut engine = RuleEngine::new();
        let make_ra = |last_octet: u16, mac: [u8; 6]| Packet {
            src_ip: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last_octet)),
            dst_ip: IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
            protocol: Protocol::ICMPv6,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: Some(134),
            icmp_code: Some(0),
            payload_len: 16,
            arp: None,
            nd: Some(crate::parser::NdInfo {
                icmp_type: 134,
                target_ip: None,
                sender_mac: Some(MacAddr(mac)),
                target_mac: None,
                flags: 0,
            }),
            ttl: None,
        };

        assert_eq!(engine.evaluate(&make_ra(1, [0xaa; 6])), EvaluationResult::Clean);
        let res = engine.evaluate(&make_ra(2, [0xbb; 6]));
        assert!(res.is_alarm());
        if let EvaluationResult::Alarm(m) = res {
            assert!(m.rule_name.contains("ND_RA_SPOOF"));
            assert_eq!(m.severity, Severity::Warn);
        }
    }

    #[test]
    fn test_nd_redirect_spoof_detected() {
        use std::net::Ipv6Addr;
        let mut engine = RuleEngine::new();
        let target_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 55);
        let make_redir = |mac: [u8; 6]| Packet {
            src_ip: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            dst_ip: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)),
            protocol: Protocol::ICMPv6,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: Some(137),
            icmp_code: Some(0),
            payload_len: 40,
            arp: None,
            nd: Some(crate::parser::NdInfo {
                icmp_type: 137,
                target_ip: Some(target_v6),
                sender_mac: None,
                target_mac: Some(MacAddr(mac)),
                flags: 0,
            }),
            ttl: None,
        };

        assert_eq!(engine.evaluate(&make_redir([0x11; 6])), EvaluationResult::Clean);
        let res = engine.evaluate(&make_redir([0x22; 6]));
        assert!(res.is_alarm());
        if let EvaluationResult::Alarm(m) = res {
            assert!(m.rule_name.contains("ND_REDIRECT_SPOOF"));
            assert_eq!(m.severity, Severity::Warn);
        }
    }

    #[test]
    fn test_ttl_spoof_detected_on_large_delta() {
        let mut engine = RuleEngine::new();
        let mut pkt1 = make_tcp_packet([10, 0, 0, 50], 80);
        pkt1.ttl = Some(64);
        let mut pkt2 = make_tcp_packet([10, 0, 0, 50], 80);
        pkt2.ttl = Some(128);

        assert_eq!(engine.evaluate(&pkt1), EvaluationResult::Clean);
        let res = engine.evaluate(&pkt2);
        assert!(res.is_alarm());
        if let EvaluationResult::Alarm(m) = res {
            assert!(m.rule_name.contains("IP_SPOOF"));
            assert_eq!(m.severity, Severity::Warn);
        }
    }

    #[test]
    fn test_ttl_small_jitter_ignored() {
        let mut engine = RuleEngine::new();
        let mut pkt1 = make_tcp_packet([10, 0, 0, 51], 80);
        pkt1.ttl = Some(64);
        let mut pkt2 = make_tcp_packet([10, 0, 0, 51], 80);
        pkt2.ttl = Some(62);

        assert_eq!(engine.evaluate(&pkt1), EvaluationResult::Clean);
        assert_eq!(engine.evaluate(&pkt2), EvaluationResult::Clean);
    }
}

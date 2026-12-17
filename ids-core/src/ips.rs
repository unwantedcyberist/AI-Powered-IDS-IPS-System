use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::cidr::{AsIpAddr, IpMatcher};
use crate::config::IdsConfig;
use crate::firewall::{DryRunFirewall, Firewall};
use crate::logs;
use crate::parser::{Packet, Protocol};
use crate::rules::{severity_from_config, Severity};

// NOT: Kaynak IP sahteleme (spoofing) riski vardir; saldirgan kendi IP'si
// yerine mesru bir adresi kaynak gibi gosterebilir. Bu yuzden bir IP'yi
// engellemek tek basina guvenilir bir savunma degildir; ileride TTL, TCP
// parmak izi veya akis dogrulamasi gibi ek kontroller dusunulmelidir.
//
// Gercek engelleme `Firewall` trait'i uzerinden yapilir. Varsayilan olarak
// `DryRunFirewall` kullanilir; gercek Windows Firewall kurallari yalnizca
// `--enforce` bayragi ve `ips.dry_run = false` ile devreye girer.

/// Engellenen tek bir IP'nin kaydi.
#[derive(Debug, Clone)]
pub struct BlockRecord {
    pub ip: IpAddr,
    pub reason: String,
    pub expires_at: Instant,
    pub dry_run: bool,
}

impl BlockRecord {
    /// Engel suresinin bitmesine kalan saniye (yukari yuvarlanir).
    pub fn remaining_secs(&self, now: Instant) -> u64 {
        let remaining = self.expires_at.saturating_duration_since(now);
        let secs = remaining.as_secs();
        if remaining.subsec_nanos() > 0 {
            secs + 1
        } else {
            secs
        }
    }
}

impl fmt::Display for BlockRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} - {} - kalan {} sn",
            self.ip,
            self.reason,
            self.remaining_secs(Instant::now())
        )
    }
}

/// IPS motoru: alarm ureten kaynak IP'leri sinirli sure boyunca takip eder.
#[derive(Debug)]
pub struct IpsEngine {
    enabled: bool,
    dry_run: bool,
    block_duration: Duration,
    max_blocked: usize,
    min_block_severity: Severity,
    blocked: HashMap<IpAddr, BlockRecord>,
    protected: IpMatcher,
    firewall: Box<dyn Firewall>,
}

impl IpsEngine {
    /// Yapilandirmadan dry-run IPS motoru olustur.
    pub fn from_config(config: &IdsConfig) -> Self {
        Self::with_firewall(config, Box::new(DryRunFirewall))
    }

    /// Verilen firewall katmaniyla IPS motoru olustur.
    pub fn with_firewall(config: &IdsConfig, firewall: Box<dyn Firewall>) -> Self {
        Self {
            enabled: config.ips.enabled,
            dry_run: !firewall.is_real(),
            block_duration: Duration::from_secs(config.ips.block_duration_secs),
            max_blocked: config.ips.max_blocked_ips.max(1),
            min_block_severity: severity_from_config(config.ips.min_block_severity),
            blocked: HashMap::new(),
            protected: config.protected_ips(),
            firewall,
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn dry_run(&self) -> bool {
        self.dry_run
    }

    /// Bu onem ve uzerindeki alarmlar engellenir.
    pub fn min_block_severity(&self) -> Severity {
        self.min_block_severity
    }

    /// Su an takip edilen (engelli) IP sayisi.
    pub fn blocked_count(&self) -> usize {
        self.blocked.len()
    }

    /// IP su an engelli mi?
    pub fn is_blocked<A: AsIpAddr + ?Sized>(&self, ip: &A) -> bool {
        self.blocked.contains_key(&ip.as_ip_addr())
    }

    /// IP korumali mi (beyaz liste/CIDR, kendi IP, gateway, DNS, ozel adresler)?
    pub fn is_protected<A: AsIpAddr + ?Sized>(&self, ip: &A) -> bool {
        let ip = ip.as_ip_addr();
        if self.protected.contains(&ip) || ip.is_loopback() || ip.is_multicast() || ip.is_unspecified()
        {
            return true;
        }

        // IPv4 broadcast adresi; IPv6'da broadcast kavrami yok.
        match ip {
            IpAddr::V4(v4) => v4.is_broadcast(),
            IpAddr::V6(_) => false,
        }
    }

    /// Bir alarm icin kaynak IP'yi engelle.
    ///
    /// - `severity`, `min_block_severity` esiginin altindaysa atlanir.
    /// - Korunan IP'ler atlanir.
    /// - Ayni IP zaten engelliyse tekrar loglanmaz.
    /// - Engel listesi `max_blocked` sinirina ulastiysa yeni kayit eklenmez,
    ///   yalnizca WARN loglanir.
    pub fn handle_alarm(
        &mut self,
        packet: &Packet,
        reason: &str,
        severity: Severity,
    ) -> Option<BlockRecord> {
        if !self.enabled {
            return None;
        }

        // ARP sahtelemesi L2 katmanindadir; IP tabanli firewall kurali ise yaramaz.
        // Yalnizca alarm loglanir, engel uygulanmaz.
        if packet.protocol == Protocol::ARP {
            return None;
        }

        // Yalnizca min_block_severity ve uzerindeki alarmlar engellenir.
        if severity < self.min_block_severity {
            return None;
        }

        let ip = packet.src_ip;
        if self.is_protected(&ip) {
            return None;
        }

        let now = Instant::now();

        // Zaten engelli ve suresi dolmamissa tekrar kaydetme.
        if let Some(existing) = self.blocked.get(&ip) {
            if now < existing.expires_at {
                return None;
            }
            // Suresi dolmus kaydi temizle, yeniden engellemeye izin ver.
            self.blocked.remove(&ip);
        }

        // Kapasite siniri: doluysa yeni engel ekleme, sadece uyar.
        if self.blocked.len() >= self.max_blocked {
            logs::warn(&format!(
                "Engel listesi dolu ({} kayit). Yeni engel eklenmedi: {}",
                self.max_blocked, ip
            ));
            return None;
        }

        let record = BlockRecord {
            ip,
            reason: reason.to_string(),
            expires_at: now + self.block_duration,
            dry_run: self.dry_run,
        };

        if let Err(e) = self.firewall.block(ip, reason) {
            logs::warn(&format!("Engel uygulanamadi ({}): {}", ip, e));
            return None;
        }

        self.blocked.insert(ip, record.clone());
        Some(record)
    }

    /// Mail/uzaktan aksiyon uzerinden gelen engel veya sureli delay komutunu uygula.
    pub fn apply_remote_block(
        &mut self,
        ip: IpAddr,
        duration: Duration,
        reason: &str,
    ) -> Result<BlockRecord, String> {
        if !self.enabled {
            return Err("IPS motoru kapali.".to_string());
        }
        if self.is_protected(&ip) {
            return Err(format!("{} korumali IP, engellenemez.", ip));
        }

        let now = Instant::now();
        if let Some(existing) = self.blocked.get_mut(&ip) {
            existing.expires_at = now + duration;
            existing.reason = reason.to_string();
            return Ok(existing.clone());
        }

        if self.blocked.len() >= self.max_blocked {
            return Err(format!(
                "Engel listesi dolu ({} kayit).",
                self.max_blocked
            ));
        }

        self.firewall.block(ip, reason)?;
        let record = BlockRecord {
            ip,
            reason: reason.to_string(),
            expires_at: now + duration,
            dry_run: self.dry_run,
        };
        self.blocked.insert(ip, record.clone());
        Ok(record)
    }

    /// Suresi dolan engelleri kaldir; kaldirilan IP'leri dondur.
    /// Sniffer dongusunde periyodik olarak cagrilmalidir.
    pub fn tick(&mut self) -> Vec<IpAddr> {
        let now = Instant::now();
        let expired: Vec<IpAddr> = self
            .blocked
            .iter()
            .filter(|(_, record)| now >= record.expires_at)
            .map(|(ip, _)| *ip)
            .collect();

        for ip in &expired {
            if let Some(record) = self.blocked.remove(ip) {
                if let Err(e) = self.firewall.unblock(*ip) {
                    logs::warn(&format!("Engel kaldirilamadi ({}): {}", ip, e));
                }
                logs::info(&format!(
                    "Engel suresi doldu (dry-run={}): {}",
                    record.dry_run, record
                ));
            }
        }

        expired
    }

    /// Kapanista tum engelleri kaldir (firewall kurallarini temizle).
    pub fn shutdown(&mut self) {
        if self.blocked.is_empty() {
            return;
        }

        if let Err(e) = self.firewall.unblock_all() {
            logs::warn(&format!("Engeller temizlenemedi: {}", e));
        }
        self.blocked.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Protocol;
    use std::net::Ipv4Addr;

    fn packet(src: [u8; 4]) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src[0], src[1], src[2], src[3]).into(),
            dst_ip: Ipv4Addr::new(192, 168, 1, 1).into(),
            protocol: Protocol::TCP,
            src_port: Some(40000),
            dst_port: Some(80),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
            arp: None,
            nd: None,
            ttl: None,
        }
    }

    fn engine_with(configure: impl FnOnce(&mut IdsConfig)) -> IpsEngine {
        let mut cfg = IdsConfig::default();
        configure(&mut cfg);
        IpsEngine::from_config(&cfg)
    }

    #[test]
    fn test_dry_run_blocks_non_protected_ip() {
        let mut engine = engine_with(|_| {});
        let pkt = packet([203, 0, 113, 5]);

        let record = engine
            .handle_alarm(&pkt, "TEST", Severity::Alert)
            .expect("engel kaydi bekleniyordu");
        assert!(record.dry_run);
        assert!(engine.is_blocked(&Ipv4Addr::new(203, 0, 113, 5)));
        assert_eq!(engine.blocked_count(), 1);
    }

    #[test]
    fn test_duplicate_alarm_not_reblocked() {
        let mut engine = engine_with(|_| {});
        let pkt = packet([203, 0, 113, 6]);

        assert!(engine.handle_alarm(&pkt, "TEST", Severity::Alert).is_some());
        assert!(engine.handle_alarm(&pkt, "TEST", Severity::Alert).is_none());
        assert_eq!(engine.blocked_count(), 1);
    }

    #[test]
    fn test_protected_ips_skipped() {
        let mut engine = engine_with(|cfg| {
            cfg.ips.local_ips = vec!["192.168.1.10".to_string()];
            cfg.ips.gateway = Some("192.168.1.1".to_string());
            cfg.ips.dns_servers = vec!["8.8.8.8".to_string()];
        });

        for ip in [
            [192, 168, 1, 10],
            [192, 168, 1, 1],
            [8, 8, 8, 8],
            [127, 0, 0, 1],
        ] {
            assert!(
                engine
                    .handle_alarm(&packet(ip), "TEST", Severity::Alert)
                    .is_none(),
                "{:?} engellenmemeli",
                ip
            );
        }
        assert_eq!(engine.blocked_count(), 0);
    }

    #[test]
    fn test_block_limit_skips_new_ip() {
        let mut engine = engine_with(|cfg| {
            cfg.ips.max_blocked_ips = 2;
        });

        assert!(engine
            .handle_alarm(&packet([203, 0, 113, 1]), "TEST", Severity::Alert)
            .is_some());
        assert!(engine
            .handle_alarm(&packet([203, 0, 113, 2]), "TEST", Severity::Alert)
            .is_some());
        assert!(engine
            .handle_alarm(&packet([203, 0, 113, 3]), "TEST", Severity::Alert)
            .is_none());
        assert_eq!(engine.blocked_count(), 2);
    }

    #[test]
    fn test_tick_expires_blocked_ip() {
        let mut engine = engine_with(|cfg| {
            cfg.ips.block_duration_secs = 0;
        });

        let ip: IpAddr = Ipv4Addr::new(203, 0, 113, 9).into();
        assert!(engine
            .handle_alarm(&packet([203, 0, 113, 9]), "TEST", Severity::Alert)
            .is_some());

        let expired = engine.tick();
        assert!(expired.contains(&ip));
        assert_eq!(engine.blocked_count(), 0);
    }

    #[test]
    fn test_disabled_engine_ignores_alarms() {
        let mut engine = engine_with(|cfg| {
            cfg.ips.enabled = false;
        });

        assert!(engine
            .handle_alarm(&packet([203, 0, 113, 5]), "TEST", Severity::Alert)
            .is_none());
        assert_eq!(engine.blocked_count(), 0);
    }

    #[test]
    fn test_default_min_severity_blocks_only_alert() {
        let mut engine = engine_with(|_| {});
        let pkt = packet([203, 0, 113, 20]);

        // Varsayilan esik ALERT: WARN engellenmemeli
        assert!(engine
            .handle_alarm(&pkt, "TEST WARN", Severity::Warn)
            .is_none());
        assert_eq!(engine.blocked_count(), 0);

        // ALERT engellenmeli
        assert!(engine
            .handle_alarm(&pkt, "TEST ALERT", Severity::Alert)
            .is_some());
        assert_eq!(engine.blocked_count(), 1);
    }

    #[test]
    fn test_min_severity_warn_blocks_warn() {
        let mut engine = engine_with(|cfg| {
            cfg.ips.min_block_severity = crate::config::PortSeverity::Warn;
        });
        assert_eq!(engine.min_block_severity(), Severity::Warn);

        assert!(engine
            .handle_alarm(&packet([203, 0, 113, 21]), "TEST WARN", Severity::Warn)
            .is_some());
        // INFO hala engellenmemeli
        assert!(engine
            .handle_alarm(&packet([203, 0, 113, 22]), "TEST INFO", Severity::Info)
            .is_none());
        assert_eq!(engine.blocked_count(), 1);
    }

    #[derive(Debug)]
    struct FailingFirewall;

    impl Firewall for FailingFirewall {
        fn block(&mut self, _ip: IpAddr, _reason: &str) -> Result<(), String> {
            Err("test hatasi".to_string())
        }

        fn unblock(&mut self, _ip: IpAddr) -> Result<(), String> {
            Ok(())
        }

        fn unblock_all(&mut self) -> Result<(), String> {
            Ok(())
        }

        fn cleanup_stale(&mut self) -> Result<usize, String> {
            Ok(0)
        }

        fn is_real(&self) -> bool {
            true
        }
    }

    #[test]
    fn test_firewall_error_does_not_add_record() {
        let cfg = IdsConfig::default();
        let mut engine = IpsEngine::with_firewall(&cfg, Box::new(FailingFirewall));
        assert!(!engine.dry_run());

        assert!(engine
            .handle_alarm(&packet([203, 0, 113, 30]), "TEST", Severity::Alert)
            .is_none());
        assert_eq!(engine.blocked_count(), 0);
    }
}

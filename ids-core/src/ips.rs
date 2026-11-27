use std::collections::HashMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::cidr::IpMatcher;
use crate::config::IdsConfig;
use crate::logs;
use crate::parser::Packet;

// NOT: Kaynak IP sahteleme (spoofing) riski vardir; saldirgan kendi IP'si
// yerine mesru bir adresi kaynak gibi gosterebilir. Bu yuzden bir IP'yi
// engellemek tek basina guvenilir bir savunma degildir; ileride TTL, TCP
// parmak izi veya akis dogrulamasi gibi ek kontroller dusunulmelidir.
//
// Bu modul su an yalnizca "dry-run" (kuru calisma) yapar: gercek Windows
// Firewall kurali eklemez, sadece engellenecek IP'yi bellekte tutup loglar.
// Gercek engelleme ileride bu katmanin arkasina eklenmelidir.

/// Engellenen tek bir IP'nin kaydi.
#[derive(Debug, Clone)]
pub struct BlockRecord {
    pub ip: Ipv4Addr,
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
    blocked: HashMap<Ipv4Addr, BlockRecord>,
    protected: IpMatcher,
}

impl IpsEngine {
    /// Yapilandirmadan IPS motoru olustur.
    pub fn from_config(config: &IdsConfig) -> Self {
        Self {
            enabled: config.ips.enabled,
            dry_run: config.ips.dry_run,
            block_duration: Duration::from_secs(config.ips.block_duration_secs),
            max_blocked: config.ips.max_blocked_ips.max(1),
            blocked: HashMap::new(),
            protected: config.protected_ips(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn dry_run(&self) -> bool {
        self.dry_run
    }

    /// Su an takip edilen (engelli) IP sayisi.
    pub fn blocked_count(&self) -> usize {
        self.blocked.len()
    }

    /// IP su an engelli mi?
    pub fn is_blocked(&self, ip: &Ipv4Addr) -> bool {
        self.blocked.contains_key(ip)
    }

    /// IP korumali mi (beyaz liste/CIDR, kendi IP, gateway, DNS, ozel adresler)?
    pub fn is_protected(&self, ip: &Ipv4Addr) -> bool {
        self.protected.contains(ip)
            || ip.is_loopback()
            || ip.is_broadcast()
            || ip.is_multicast()
            || ip.is_unspecified()
    }

    /// Bir alarm icin kaynak IP'yi engelle (dry-run ise sadece logla).
    ///
    /// - Korunan IP'ler atlanir.
    /// - Ayni IP zaten engelliyse tekrar loglanmaz.
    /// - Engel listesi `max_blocked` sinirina ulastiysa yeni kayit eklenmez,
    ///   yalnizca WARN loglanir.
    pub fn handle_alarm(&mut self, packet: &Packet, reason: &str) -> Option<BlockRecord> {
        if !self.enabled {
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

        if self.dry_run {
            logs::warn(&format!("ENGEL (dry-run): {}", record));
        } else {
            logs::warn(&format!("ENGEL: {}", record));
        }

        self.blocked.insert(ip, record.clone());
        Some(record)
    }

    /// Suresi dolan engelleri kaldir; kaldirilan IP'leri dondur.
    /// Sniffer dongusunde periyodik olarak cagrilmalidir.
    pub fn tick(&mut self) -> Vec<Ipv4Addr> {
        let now = Instant::now();
        let expired: Vec<Ipv4Addr> = self
            .blocked
            .iter()
            .filter(|(_, record)| now >= record.expires_at)
            .map(|(ip, _)| *ip)
            .collect();

        for ip in &expired {
            if let Some(record) = self.blocked.remove(ip) {
                logs::info(&format!(
                    "Engel suresi doldu (dry-run={}): {}",
                    record.dry_run, record
                ));
            }
        }

        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Protocol;

    fn packet(src: [u8; 4]) -> Packet {
        Packet {
            src_ip: Ipv4Addr::new(src[0], src[1], src[2], src[3]),
            dst_ip: Ipv4Addr::new(192, 168, 1, 1),
            protocol: Protocol::TCP,
            src_port: Some(40000),
            dst_port: Some(80),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            payload_len: 0,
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
            .handle_alarm(&pkt, "TEST")
            .expect("engel kaydi bekleniyordu");
        assert!(record.dry_run);
        assert!(engine.is_blocked(&Ipv4Addr::new(203, 0, 113, 5)));
        assert_eq!(engine.blocked_count(), 1);
    }

    #[test]
    fn test_duplicate_alarm_not_reblocked() {
        let mut engine = engine_with(|_| {});
        let pkt = packet([203, 0, 113, 6]);

        assert!(engine.handle_alarm(&pkt, "TEST").is_some());
        assert!(engine.handle_alarm(&pkt, "TEST").is_none());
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
                engine.handle_alarm(&packet(ip), "TEST").is_none(),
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

        assert!(engine.handle_alarm(&packet([203, 0, 113, 1]), "TEST").is_some());
        assert!(engine.handle_alarm(&packet([203, 0, 113, 2]), "TEST").is_some());
        assert!(engine.handle_alarm(&packet([203, 0, 113, 3]), "TEST").is_none());
        assert_eq!(engine.blocked_count(), 2);
    }

    #[test]
    fn test_tick_expires_blocked_ip() {
        let mut engine = engine_with(|cfg| {
            cfg.ips.block_duration_secs = 0;
        });

        let ip = Ipv4Addr::new(203, 0, 113, 9);
        assert!(engine.handle_alarm(&packet([203, 0, 113, 9]), "TEST").is_some());

        let expired = engine.tick();
        assert!(expired.contains(&ip));
        assert_eq!(engine.blocked_count(), 0);
    }

    #[test]
    fn test_disabled_engine_ignores_alarms() {
        let mut engine = engine_with(|cfg| {
            cfg.ips.enabled = false;
        });

        assert!(engine.handle_alarm(&packet([203, 0, 113, 5]), "TEST").is_none());
        assert_eq!(engine.blocked_count(), 0);
    }
}

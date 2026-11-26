use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::logs;

// ───────── Varsayılan Sabitler (Tek Kaynak) ─────────
pub const DEFAULT_WHITELIST: &[&str] = &[
    "127.0.0.1",       // Loopback
    "8.8.8.8",         // Google DNS
    "8.8.4.4",         // Google DNS ikincil
    "1.1.1.1",         // Cloudflare DNS
    "1.0.0.1",         // Cloudflare DNS ikincil
    "255.255.255.255", // Broadcast
];

pub const DEFAULT_DANGEROUS_PORTS: &[(u16, &str)] = &[
    (4444, "Metasploit varsayilan port"),
    (31337, "Back Orifice trojan"),
    (5555, "Android ADB uzaktan erisim"),
    (1337, "Yaygin hackleme portu"),
    (12345, "NetBus trojan"),
    (6667, "IRC botnet C2 kanali"),
    (8443, "Supheli HTTPS alternatif"),
];

pub const DEFAULT_MAX_BLOCKED_IPS: usize = 10_000;

// ───────── IPS (Engelleme) Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct IpsConfig {
    pub enabled: bool,
    pub dry_run: bool,
    pub block_duration_secs: u64,
    pub max_blocked_ips: usize,
    /// Kendi makinenizin IP adresleri (asla engellenmez).
    pub local_ips: Vec<String>,
    /// Varsayilan ag gecidi (asla engellenmez).
    pub gateway: Option<String>,
    /// DNS sunuculari (asla engellenmez).
    pub dns_servers: Vec<String>,
}

impl Default for IpsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dry_run: true,
            block_duration_secs: 600,
            max_blocked_ips: DEFAULT_MAX_BLOCKED_IPS,
            local_ips: Vec::new(),
            gateway: None,
            dns_servers: Vec::new(),
        }
    }
}

// ───────── Eşik Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ThresholdConfig {
    pub threshold: usize,
    pub window_secs: u64,
}

// ───────── Zararlı Port Tanımı ─────────
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct DangerousPortConfig {
    pub port: u16,
    pub description: String,
}

// ───────── Ana IDS Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct IdsConfig {
    pub cooldown_secs: u64,
    pub icmp_flood: ThresholdConfig,
    pub syn_flood: ThresholdConfig,
    pub port_scan: ThresholdConfig,
    pub whitelist: Vec<String>,
    pub dangerous_ports: Vec<DangerousPortConfig>,
    pub ips: IpsConfig,
}

impl Default for IdsConfig {
    fn default() -> Self {
        Self {
            cooldown_secs: 30,
            icmp_flood: ThresholdConfig {
                threshold: 50,
                window_secs: 10,
            },
            syn_flood: ThresholdConfig {
                threshold: 100,
                window_secs: 10,
            },
            port_scan: ThresholdConfig {
                threshold: 10,
                window_secs: 10,
            },
            whitelist: DEFAULT_WHITELIST.iter().map(|s| (*s).to_string()).collect(),
            dangerous_ports: DEFAULT_DANGEROUS_PORTS
                .iter()
                .map(|&(port, desc)| DangerousPortConfig {
                    port,
                    description: desc.to_string(),
                })
                .collect(),
            ips: IpsConfig::default(),
        }
    }
}

impl IdsConfig {
    /// Yapılandırma dosyası yolunu çöz (açık yol -> çalışma dizini -> exe yanı)
    pub fn resolve_path(explicit: Option<&str>) -> PathBuf {
        if let Some(p) = explicit {
            return PathBuf::from(p);
        }

        let candidates = [
            PathBuf::from("config.toml"),
            PathBuf::from("ids-core/config.toml"),
        ];
        for candidate in candidates {
            if candidate.exists() {
                return candidate;
            }
        }

        if let Ok(exe_path) = env::current_exe()
            && let Some(exe_dir) = exe_path.parent()
        {
            let beside_exe = exe_dir.join("config.toml");
            if beside_exe.exists() {
                return beside_exe;
            }
        }

        PathBuf::from("config.toml")
    }

    /// TOML metninden yapılandırma oluştur (eksik alanlar varsayılanla doldurulur)
    pub fn from_toml_str(content: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(content)
    }

    /// Belirtilen dosyadan yapılandırmayı oku; dosya yoksa veya bozuksa varsayılana dön
    pub fn load_or_default<P: AsRef<Path>>(path: P) -> Self {
        let path_ref = path.as_ref();
        if !path_ref.exists() {
            logs::info(&format!(
                "Yapilandirma dosyasi ({}) bulunamadi, varsayilan ayarlar kullaniliyor.",
                path_ref.display()
            ));
            return Self::default();
        }

        match fs::read_to_string(path_ref) {
            Ok(content) => match Self::from_toml_str(&content) {
                Ok(cfg) => {
                    logs::info(&format!(
                        "Yapilandirma yuklendi: {}",
                        path_ref.display()
                    ));
                    cfg
                }
                Err(e) => {
                    logs::warn(&format!(
                        "Yapilandirma parse hatasi ({}): {}. Varsayilan ayarlar kullaniliyor.",
                        path_ref.display(),
                        e
                    ));
                    Self::default()
                }
            },
            Err(e) => {
                logs::warn(&format!(
                    "Yapilandirma okunamadi ({}): {}. Varsayilan ayarlar kullaniliyor.",
                    path_ref.display(),
                    e
                ));
                Self::default()
            }
        }
    }

    /// Metin IP listesini `Ipv4Addr` kümesine çevir; geçersizleri uyarıyla atla
    fn parse_ip_list(list: &[String], label: &str) -> HashSet<Ipv4Addr> {
        let mut set = HashSet::new();
        for ip_str in list {
            match ip_str.trim().parse::<Ipv4Addr>() {
                Ok(ip) => {
                    set.insert(ip);
                }
                Err(_) => {
                    logs::warn(&format!("Gecersiz {} IP'si atlandi: {}", label, ip_str));
                }
            }
        }
        set
    }

    /// Beyaz listedeki metin IP'leri `Ipv4Addr` kümesine çevir
    pub fn parse_whitelist(&self) -> HashSet<Ipv4Addr> {
        Self::parse_ip_list(&self.whitelist, "beyaz liste")
    }

    /// IPS'in asla engellememesi gereken IP'ler:
    /// beyaz liste + kendi IP'ler + gateway + DNS sunuculari
    pub fn protected_ips(&self) -> HashSet<Ipv4Addr> {
        let mut set = self.parse_whitelist();
        set.extend(Self::parse_ip_list(&self.ips.local_ips, "yerel"));
        if let Some(gateway) = &self.ips.gateway {
            set.extend(Self::parse_ip_list(std::slice::from_ref(gateway), "gateway"));
        }
        set.extend(Self::parse_ip_list(&self.ips.dns_servers, "DNS"));
        set
    }

    /// Zararlı portları `(u16, String)` listesi olarak döndür
    pub fn dangerous_port_pairs(&self) -> Vec<(u16, String)> {
        self.dangerous_ports
            .iter()
            .map(|p| (p.port, p.description.clone()))
            .collect()
    }
}

// ───────── Birim Testleri ─────────
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_values() {
        let cfg = IdsConfig::default();
        assert_eq!(cfg.cooldown_secs, 30);
        assert_eq!(cfg.icmp_flood.threshold, 50);
        assert_eq!(cfg.syn_flood.threshold, 100);
        assert_eq!(cfg.port_scan.threshold, 10);
        assert!(!cfg.whitelist.is_empty());
        assert_eq!(cfg.dangerous_ports.len(), 7);
    }

    #[test]
    fn test_parse_partial_toml_uses_defaults() {
        let toml_str = r#"
            cooldown_secs = 15

            [syn_flood]
            threshold = 200
            window_secs = 5
        "#;

        let cfg = IdsConfig::from_toml_str(toml_str).expect("TOML parse basarisiz");
        assert_eq!(cfg.cooldown_secs, 15);
        assert_eq!(cfg.syn_flood.threshold, 200);
        assert_eq!(cfg.syn_flood.window_secs, 5);
        // Belirtilmeyen alanlar varsayılan değerde kalmalı
        assert_eq!(cfg.icmp_flood.threshold, 50);
        assert_eq!(cfg.port_scan.threshold, 10);
        assert_eq!(cfg.dangerous_ports.len(), 7);
    }

    #[test]
    fn test_parse_custom_ports_and_whitelist() {
        let toml_str = r#"
            whitelist = ["192.168.1.1", "gecersiz_ip", "10.0.0.1"]

            [[dangerous_ports]]
            port = 9999
            description = "Ozel test portu"
        "#;

        let cfg = IdsConfig::from_toml_str(toml_str).expect("TOML parse basarisiz");
        let wl = cfg.parse_whitelist();
        assert_eq!(wl.len(), 2);
        assert!(wl.contains(&Ipv4Addr::new(192, 168, 1, 1)));
        assert!(wl.contains(&Ipv4Addr::new(10, 0, 0, 1)));

        let ports = cfg.dangerous_port_pairs();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0], (9999, "Ozel test portu".to_string()));
    }

    #[test]
    fn test_missing_file_returns_default() {
        let cfg = IdsConfig::load_or_default("olmayan_dosya_12345.toml");
        assert_eq!(cfg.cooldown_secs, 30);
    }

    #[test]
    fn test_default_ips_config() {
        let cfg = IdsConfig::default();
        assert!(cfg.ips.enabled);
        assert!(cfg.ips.dry_run);
        assert_eq!(cfg.ips.block_duration_secs, 600);
        assert_eq!(cfg.ips.max_blocked_ips, DEFAULT_MAX_BLOCKED_IPS);
    }

    #[test]
    fn test_partial_ips_uses_defaults() {
        let toml_str = r#"
            [ips]
            dry_run = true
        "#;

        let cfg = IdsConfig::from_toml_str(toml_str).expect("TOML parse basarisiz");
        assert!(cfg.ips.dry_run);
        assert_eq!(cfg.ips.block_duration_secs, 600);
        assert_eq!(cfg.ips.max_blocked_ips, DEFAULT_MAX_BLOCKED_IPS);
    }

    #[test]
    fn test_protected_ips_includes_local_gateway_dns() {
        let toml_str = r#"
            [ips]
            local_ips = ["192.168.1.10", "gecersiz"]
            gateway = "192.168.1.1"
            dns_servers = ["8.8.8.8", "1.1.1.1"]
        "#;

        let cfg = IdsConfig::from_toml_str(toml_str).expect("TOML parse basarisiz");
        let protected = cfg.protected_ips();
        assert!(protected.contains(&Ipv4Addr::new(192, 168, 1, 10)));
        assert!(protected.contains(&Ipv4Addr::new(192, 168, 1, 1)));
        assert!(protected.contains(&Ipv4Addr::new(8, 8, 8, 8)));
        assert!(protected.contains(&Ipv4Addr::new(1, 1, 1, 1)));
        // Varsayilan beyaz liste de korunmali
        assert!(protected.contains(&Ipv4Addr::new(127, 0, 0, 1)));
    }
}

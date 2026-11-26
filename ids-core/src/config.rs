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

    /// Beyaz listedeki metin IP'leri `Ipv4Addr` kümesine çevir
    pub fn parse_whitelist(&self) -> HashSet<Ipv4Addr> {
        let mut set = HashSet::new();
        for ip_str in &self.whitelist {
            match ip_str.trim().parse::<Ipv4Addr>() {
                Ok(ip) => {
                    set.insert(ip);
                }
                Err(_) => {
                    logs::warn(&format!("Gecersiz beyaz liste IP'si atlandi: {}", ip_str));
                }
            }
        }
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
}

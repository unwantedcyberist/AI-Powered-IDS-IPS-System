use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cidr::{IpCidr, IpMatcher};
use crate::logs;

// ───────── Varsayılan Sabitler (Tek Kaynak) ─────────
pub const DEFAULT_WHITELIST: &[&str] = &[
    "127.0.0.1",       // IPv4 Loopback
    "::1",             // IPv6 Loopback
    "8.8.8.8",         // Google DNS
    "8.8.4.4",         // Google DNS ikincil
    "1.1.1.1",         // Cloudflare DNS
    "1.0.0.1",         // Cloudflare DNS ikincil
    "255.255.255.255", // Broadcast
];

pub const DEFAULT_DANGEROUS_PORTS: &[(u16, &str, PortSeverity)] = &[
    (4444, "Metasploit varsayilan port", PortSeverity::Alert),
    (31337, "Back Orifice trojan", PortSeverity::Alert),
    (
        5555,
        "Android ADB uzaktan erisim",
        PortSeverity::Warn,
    ),
    (1337, "Yaygin hackleme portu", PortSeverity::Alert),
    (12345, "NetBus trojan", PortSeverity::Alert),
    (6667, "IRC botnet C2 kanali", PortSeverity::Alert),
    (
        8443,
        "Supheli HTTPS alternatif",
        PortSeverity::Warn,
    ),
];

pub const DEFAULT_MAX_BLOCKED_IPS: usize = 10_000;

// ───────── IPS (Engelleme) Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct IpsConfig {
    pub enabled: bool,
    pub dry_run: bool,
    pub block_duration_secs: u64,
    pub max_blocked_ips: usize,
    /// Yalnizca bu onem ve uzerindeki alarmlar engellenir (varsayilan: alert).
    /// `alert` -> sadece ALERT, `warn` -> WARN + ALERT, `info` -> hepsi.
    pub min_block_severity: PortSeverity,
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
            min_block_severity: PortSeverity::Alert,
            local_ips: Vec::new(),
            gateway: None,
            dns_servers: Vec::new(),
        }
    }
}

// ───────── Eşik Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ThresholdConfig {
    pub threshold: usize,
    pub window_secs: u64,
}

impl ThresholdConfig {
    /// Eşik ve pencere sıfırdan büyük olmalı; aksi halde tespit çalışmaz.
    pub fn is_valid(&self) -> bool {
        self.threshold > 0 && self.window_secs > 0
    }
}

// ───────── Zararlı Port Tanımı ─────────
/// Zararlı port eşleşmesinin önem derecesi (TOML'de "alert"/"warn"/"info").
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PortSeverity {
    #[default]
    Alert,
    Warn,
    Info,
}

impl PortSeverity {
    /// Karsilastirma sirasi: info < warn < alert.
    #[allow(dead_code)]
    pub fn rank(self) -> u8 {
        match self {
            PortSeverity::Info => 0,
            PortSeverity::Warn => 1,
            PortSeverity::Alert => 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DangerousPortConfig {
    pub port: u16,
    pub description: String,
    /// Belirtilmezse `Alert` kullanılır (geriye dönük uyumlu).
    #[serde(default)]
    pub severity: PortSeverity,
}

// ───────── E-posta Bildirim Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    pub enabled: bool,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    /// SMTP sifresinin okunacagi ortam degiskeni adi.
    pub smtp_pass_env: String,
    pub from: String,
    pub to: String,
    /// En az bu seviyedeki alarmlarda mail atilir (varsayilan: alert).
    pub min_severity: PortSeverity,
    /// Ayni IP ve kural icin tekrar mail atmadan once beklenecek sure (sn).
    pub cooldown_secs: u64,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            smtp_host: "smtp.gmail.com".to_string(),
            smtp_port: 587,
            smtp_user: String::new(),
            smtp_pass_env: "IDS_SMTP_PASS".to_string(),
            from: String::new(),
            to: String::new(),
            min_severity: PortSeverity::Alert,
            cooldown_secs: 120,
        }
    }
}

// ───────── AI Saldırı Yorumlayıcı Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AiAnalystConfig {
    pub enabled: bool,
    /// "fallback" (yerel kural tabanli), "ollama" veya "openai"
    pub provider: String,
    pub endpoint: String,
    pub model: String,
    /// LLM API anahtarinin okunacagi ortam degiskeni adi (OpenAI/Gemini uyumlu).
    pub api_key_env: String,
    pub timeout_secs: u64,
}

impl Default for AiAnalystConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: "fallback".to_string(),
            endpoint: "http://127.0.0.1:11434/api/generate".to_string(),
            model: "llama3.2".to_string(),
            api_key_env: "IDS_AI_API_KEY".to_string(),
            timeout_secs: 8,
        }
    }
}

// ───────── Uzaktan IPS Aksiyon Sunucusu Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ActionServerConfig {
    pub enabled: bool,
    pub listen_addr: String,
    /// Maildeki butonlarin yonlendirecegi adres (or. Tailscale IP: "http://100.x.y.z:8080")
    pub public_url: String,
    /// HMAC-SHA256 imza anahtarinin okunacagi ortam degiskeni adi.
    pub secret_env: String,
    /// Maildeki aksiyon linklerinin gecerlilik suresi (sn, varsayilan: 24 saat).
    pub token_ttl_secs: u64,
    /// "IP'yi Engelle" butonu icin engel suresi (sn, varsayilan: 30 gun).
    pub permanent_block_secs: u64,
}

impl Default for ActionServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: "0.0.0.0:8080".to_string(),
            public_url: "http://127.0.0.1:8080".to_string(),
            secret_env: "IDS_ACTION_SECRET".to_string(),
            token_ttl_secs: 86_400,
            permanent_block_secs: 2_592_000,
        }
    }
}

// ───────── Ana IDS Yapılandırması ─────────
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdsConfig {
    pub cooldown_secs: u64,
    pub icmp_flood: ThresholdConfig,
    pub syn_flood: ThresholdConfig,
    pub port_scan: ThresholdConfig,
    pub whitelist: Vec<String>,
    pub dangerous_ports: Vec<DangerousPortConfig>,
    pub ips: IpsConfig,
    pub notify: NotifyConfig,
    pub ai_analyst: AiAnalystConfig,
    pub action_server: ActionServerConfig,
    /// Log dosyasi yolu (varsayilan: "ids.log")
    pub log_path: String,
    /// Saniyede max alarm sayisi (0 = sinirsiz)
    pub alarm_rate_limit: usize,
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
                .map(|&(port, desc, severity)| DangerousPortConfig {
                    port,
                    description: desc.to_string(),
                    severity,
                })
                .collect(),
            ips: IpsConfig::default(),
            notify: NotifyConfig::default(),
            ai_analyst: AiAnalystConfig::default(),
            action_server: ActionServerConfig::default(),
            log_path: "ids.log".to_string(),
            alarm_rate_limit: 0,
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
                Ok(mut cfg) => {
                    for warning in cfg.validate() {
                        logs::warn(&warning);
                    }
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

    /// Eşik değerlerini doğrula; sıfır olanları varsayılanla değiştir.
    /// Dönen liste kullanıcıya gösterilecek uyarılardır.
    pub fn validate(&mut self) -> Vec<String> {
        let defaults = IdsConfig::default();
        let mut warnings = Vec::new();

        if self.cooldown_secs == 0 {
            warnings.push(
                "cooldown_secs 0; ayni IP ve kural icin alarm her pakette tekrarlanir".to_string(),
            );
        }

        Self::fix_threshold(
            &mut self.icmp_flood,
            &defaults.icmp_flood,
            "icmp_flood",
            &mut warnings,
        );
        Self::fix_threshold(
            &mut self.syn_flood,
            &defaults.syn_flood,
            "syn_flood",
            &mut warnings,
        );
        Self::fix_threshold(
            &mut self.port_scan,
            &defaults.port_scan,
            "port_scan",
            &mut warnings,
        );

        // IP / CIDR listelerini tek noktadan dogrula (motorlar sessizce atlar)
        Self::check_ip_entries(&self.whitelist, "beyaz liste", &mut warnings);
        Self::check_ip_entries(&self.ips.local_ips, "yerel", &mut warnings);
        if let Some(gateway) = &self.ips.gateway {
            Self::check_ip_entries(std::slice::from_ref(gateway), "gateway", &mut warnings);
        }
        Self::check_ip_entries(&self.ips.dns_servers, "DNS", &mut warnings);

        // IPS degerleri
        if self.ips.max_blocked_ips == 0 {
            self.ips.max_blocked_ips = DEFAULT_MAX_BLOCKED_IPS;
            warnings.push(format!(
                "ips: max_blocked_ips 0 olamaz; varsayilan {} kullanildi",
                DEFAULT_MAX_BLOCKED_IPS
            ));
        }
        if self.ips.enabled && self.ips.block_duration_secs == 0 {
            warnings.push(
                "ips: block_duration_secs 0; engeller aninda duser (dry-run olsa bile)".to_string(),
            );
        }

        if self.log_path.trim().is_empty() {
            self.log_path = "ids.log".to_string();
            warnings.push("log_path bos olamaz; varsayilan 'ids.log' kullanildi".to_string());
        }

        if self.notify.enabled {
            if self.notify.smtp_host.trim().is_empty()
                || self.notify.from.trim().is_empty()
                || self.notify.to.trim().is_empty()
            {
                warnings.push(
                    "notify: enabled=true ancak smtp_host, from veya to bos; mail gonderilemez"
                        .to_string(),
                );
            }
            if env::var(&self.notify.smtp_pass_env).unwrap_or_default().is_empty() {
                warnings.push(format!(
                    "notify: {} ortam degiskeni bos; SMTP kimlik dogrulamasi basarisiz olabilir",
                    self.notify.smtp_pass_env
                ));
            }
        }

        if self.action_server.enabled {
            if self.action_server.token_ttl_secs == 0 {
                self.action_server.token_ttl_secs = 86_400;
                warnings.push(
                    "action_server: token_ttl_secs 0 olamaz; varsayilan 86400 kullanildi"
                        .to_string(),
                );
            }
            if self.action_server.permanent_block_secs == 0 {
                self.action_server.permanent_block_secs = 2_592_000;
                warnings.push(
                    "action_server: permanent_block_secs 0 olamaz; varsayilan 2592000 kullanildi"
                        .to_string(),
                );
            }
            if env::var(&self.action_server.secret_env).unwrap_or_default().is_empty() {
                warnings.push(format!(
                    "action_server: {} ortam degiskeni tanimli degil; oturuma ozel gecici anahtar uretilecek",
                    self.action_server.secret_env
                ));
            }
        }

        warnings
    }

    /// IP/CIDR listesindeki gecersiz girdileri uyari olarak topla.
    fn check_ip_entries(entries: &[String], label: &str, warnings: &mut Vec<String>) {
        for entry in entries {
            let entry = entry.trim();

            if entry.contains('/') {
                match IpCidr::parse(entry) {
                    Ok(cidr) if cidr.covers_all() => warnings.push(format!(
                        "{}: /0 tum trafigi kapsar ({})",
                        label, cidr
                    )),
                    Ok(_) => {}
                    Err(e) => warnings.push(format!(
                        "{}: gecersiz girdi atlandi: {}",
                        label, e
                    )),
                }
            } else if entry.parse::<IpAddr>().is_err() {
                warnings.push(format!("{}: gecersiz IP atlandi: {}", label, entry));
            }
        }
    }

    /// Sıfır olan alanları tek tek varsayılana çek (geçerli alanlar korunur).
    fn fix_threshold(
        current: &mut ThresholdConfig,
        default: &ThresholdConfig,
        name: &str,
        warnings: &mut Vec<String>,
    ) {
        if current.is_valid() {
            return;
        }

        let mut fixed = Vec::new();

        if current.threshold == 0 {
            current.threshold = default.threshold;
            fixed.push("threshold");
        }
        if current.window_secs == 0 {
            current.window_secs = default.window_secs;
            fixed.push("window_secs");
        }

        if !fixed.is_empty() {
            warnings.push(format!(
                "{}: {} sifir olamaz; varsayilan deger kullanildi (threshold={}, window_secs={})",
                name,
                fixed.join(", "),
                current.threshold,
                current.window_secs
            ));
        }
    }

    /// Beyaz listedeki metin girdilerini (IP ve CIDR) eşleştiriciye çevir
    pub fn parse_whitelist(&self) -> IpMatcher {
        IpMatcher::parse_all(&self.whitelist)
    }

    /// IPS'in asla engellememesi gereken IP'ler:
    /// beyaz liste + kendi IP'ler + gateway + DNS sunucuları (CIDR destekli)
    pub fn protected_ips(&self) -> IpMatcher {
        let mut matcher = self.parse_whitelist();
        matcher.merge(&IpMatcher::parse_all(&self.ips.local_ips));
        if let Some(gateway) = &self.ips.gateway {
            matcher.merge(&IpMatcher::parse_all(std::slice::from_ref(gateway)));
        }
        matcher.merge(&IpMatcher::parse_all(&self.ips.dns_servers));
        matcher
    }

    /// Zararlı portları `(port, açıklama, önem)` listesi olarak döndür
    pub fn dangerous_port_rules(&self) -> Vec<(u16, String, PortSeverity)> {
        self.dangerous_ports
            .iter()
            .map(|p| (p.port, p.description.clone(), p.severity))
            .collect()
    }
}

// ───────── Birim Testleri ─────────
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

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

        let ports = cfg.dangerous_port_rules();
        assert_eq!(ports.len(), 1);
        assert_eq!(
            ports[0],
            (9999, "Ozel test portu".to_string(), PortSeverity::Alert)
        );
    }

    #[test]
    fn test_default_suspicious_ports_are_warn() {
        let cfg = IdsConfig::default();
        let warn_ports: Vec<u16> = cfg
            .dangerous_ports
            .iter()
            .filter(|p| p.severity == PortSeverity::Warn)
            .map(|p| p.port)
            .collect();

        assert_eq!(warn_ports, vec![5555, 8443]);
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
        assert_eq!(cfg.ips.min_block_severity, PortSeverity::Alert);
    }

    #[test]
    fn test_min_block_severity_parsed() {
        let cfg = IdsConfig::from_toml_str(
            r#"
                [ips]
                min_block_severity = "warn"
            "#,
        )
        .expect("TOML parse basarisiz");
        assert_eq!(cfg.ips.min_block_severity, PortSeverity::Warn);
        assert!(PortSeverity::Info.rank() < PortSeverity::Warn.rank());
        assert!(PortSeverity::Warn.rank() < PortSeverity::Alert.rank());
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

    #[test]
    fn test_validate_fixes_zero_thresholds() {
        let mut cfg = IdsConfig::from_toml_str(
            r#"
                [icmp_flood]
                threshold = 0
                window_secs = 0

                [syn_flood]
                threshold = 120
                window_secs = 0
            "#,
        )
        .expect("TOML parse basarisiz");

        let warnings = cfg.validate();

        // Birer uyari: icmp_flood (iki alan), syn_flood (window)
        assert_eq!(warnings.len(), 2);
        assert_eq!(cfg.icmp_flood, IdsConfig::default().icmp_flood);
        // Gecerli alan korunmali
        assert_eq!(cfg.syn_flood.threshold, 120);
        assert_eq!(cfg.syn_flood.window_secs, 10);
        assert!(cfg.syn_flood.is_valid());
    }

    #[test]
    fn test_cidr_whitelist_matches_subnet() {
        let mut cfg = IdsConfig::from_toml_str(
            r#"whitelist = ["192.168.1.0/24", "10.0.0.5", "bozuk/40"]"#,
        )
        .expect("TOML parse basarisiz");

        // Gecersiz girdi tek uyari olarak raporlanmali
        let warnings = cfg.validate();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("bozuk/40"));

        let wl = cfg.parse_whitelist();
        assert_eq!(wl.len(), 2);
        assert!(wl.contains(&Ipv4Addr::new(192, 168, 1, 77)));
        assert!(wl.contains(&Ipv4Addr::new(10, 0, 0, 5)));
        assert!(!wl.contains(&Ipv4Addr::new(192, 168, 2, 1)));
    }

    #[test]
    fn test_validate_fixes_ips_values() {
        let mut cfg = IdsConfig::from_toml_str(
            r#"
                [ips]
                max_blocked_ips = 0
                block_duration_secs = 0
            "#,
        )
        .expect("TOML parse basarisiz");

        let warnings = cfg.validate();

        assert_eq!(cfg.ips.max_blocked_ips, DEFAULT_MAX_BLOCKED_IPS);
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w.contains("max_blocked_ips")));
        assert!(warnings.iter().any(|w| w.contains("block_duration_secs")));
    }

    #[test]
    fn test_unknown_keys_rejected() {
        // Yazim hatasi sessizce yutulmamali.
        assert!(IdsConfig::from_toml_str("bilinmeyen_anahtar = 1").is_err());

        assert!(
            IdsConfig::from_toml_str(
                r#"
                    [ips]
                    dry_run = true
                    yanlis_alan = 5
                "#,
            )
            .is_err()
        );

        assert!(
            IdsConfig::from_toml_str(
                r#"
                    [[dangerous_ports]]
                    port = 4444
                    description = "x"
                    yanlis = true
                "#,
            )
            .is_err()
        );
    }

    #[test]
    fn test_zero_cooldown_warns() {
        let mut cfg = IdsConfig::from_toml_str("cooldown_secs = 0").expect("TOML parse basarisiz");
        let warnings = cfg.validate();
        assert!(warnings.iter().any(|w| w.contains("cooldown_secs")));
    }

    #[test]
    fn test_shipped_config_parses_without_warnings() {
        let mut cfg = IdsConfig::from_toml_str(include_str!("../config.toml"))
            .expect("config.toml parse edilemedi");
        let warnings = cfg.validate();
        assert!(warnings.is_empty(), "config.toml uyarilari: {:?}", warnings);
    }
}

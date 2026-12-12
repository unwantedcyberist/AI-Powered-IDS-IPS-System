use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::process::Command;
use std::sync::mpsc;
use std::thread;

use crate::logs;

// NOT: Bu katman yalnizca --enforce bayragi verildiginde ve config'te
// `ips.dry_run = false` oldugunda gercek kural yazar. Aksi halde
// `DryRunFirewall` kullanilir ve hicbir sistem komutu calistirilmaz.
//
// Her IP icin iki kural yazilir: gelen (`dir=in`) ve giden (`dir=out`).
// Boylece hem saldirinin geldigi yon hem de makinenin o IP'ye cevap
// gonderebildigi yon kapatilir.

/// Windows Firewall kural adlarinin zorunlu oneki.
pub const RULE_PREFIX: &str = "IDS_BLOCK_";

/// Gelen trafik kural adi (ornek: `IDS_BLOCK_203.0.113.5`).
pub fn rule_name(ip: &IpAddr) -> String {
    format!("{}{}", RULE_PREFIX, ip)
}

/// Giden trafik kural adi (ornek: `IDS_BLOCK_203.0.113.5_out`).
pub fn rule_name_out(ip: &IpAddr) -> String {
    format!("{}{}_out", RULE_PREFIX, ip)
}

/// `netsh ... show rule name=all` ciktisindan `IDS_BLOCK_*` kural adlarini
/// topla. Cikti dili (Turkce/Ingilizce) onemli degil; onek aranir.
fn parse_stale_rule_names(output: &str) -> Vec<String> {
    let mut seen = HashSet::new();

    output
        .lines()
        .filter_map(|line| {
            let start = line.find(RULE_PREFIX)?;
            let token = line[start..].split_whitespace().next()?;

            if token.len() <= RULE_PREFIX.len() {
                return None;
            }
            // Komut enjeksiyonunu onlemek icin yalnizca guvenli karakterler.
            // IPv6 adreslerindeki ':' karakteri de guvenlidir.
            if !token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
            {
                return None;
            }

            Some(token.to_string())
        })
        .filter(|name| seen.insert(name.clone()))
        .collect()
}

/// Engel katmani soyutlamasi. Gercek uygulama (netsh) ve dry-run ayni arayuzu kullanir.
pub trait Firewall: fmt::Debug + Send {
    /// IP'yi iki yonde de engelle. Ayni IP icin tekrar cagrilmasi guvenli olmalidir.
    fn block(&mut self, ip: IpAddr, reason: &str) -> Result<(), String>;
    /// Tek IP'nin iki yondeki engelini kaldir.
    fn unblock(&mut self, ip: IpAddr) -> Result<(), String>;
    /// Bu katmanin actigi tum engelleri kaldir (kapanis temizligi).
    fn unblock_all(&mut self) -> Result<(), String>;
    /// Onceki oturumlardan kalan kendi kurallarini sil; silinen sayisini dondur.
    fn cleanup_stale(&mut self) -> Result<usize, String>;
    /// Gercek kural yaziyor mu? (dry-run ise false)
    fn is_real(&self) -> bool;
}

/// Hicbir sistem komutu calistirmayan, sadece loglayan uygulama.
#[derive(Debug, Default)]
pub struct DryRunFirewall;

impl Firewall for DryRunFirewall {
    fn block(&mut self, ip: IpAddr, reason: &str) -> Result<(), String> {
        logs::warn(&format!(
            "ENGEL (dry-run, in+out): {} - kural={} - {}",
            ip,
            rule_name(&ip),
            reason
        ));
        Ok(())
    }

    fn unblock(&mut self, ip: IpAddr) -> Result<(), String> {
        logs::info(&format!("ENGEL KALDIRILDI (dry-run, in+out): {}", ip));
        Ok(())
    }

    fn unblock_all(&mut self) -> Result<(), String> {
        logs::info("Tum engeller kaldirildi (dry-run).");
        Ok(())
    }

    fn cleanup_stale(&mut self) -> Result<usize, String> {
        Ok(0)
    }

    fn is_real(&self) -> bool {
        false
    }
}

/// Windows Firewall'a `netsh advfirewall` ile kural yazan uygulama.
#[derive(Debug, Default)]
pub struct NetshFirewall {
    active: HashSet<IpAddr>,
}

impl NetshFirewall {
    pub fn new() -> Self {
        Self::default()
    }

    fn add_rule_args(ip: IpAddr, dir: &str, name: String) -> Vec<String> {
        vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            format!("name={}", name),
            format!("dir={}", dir),
            "action=block".to_string(),
            format!("remoteip={}", ip),
            "enable=yes".to_string(),
            "profile=any".to_string(),
        ]
    }

    fn delete_rule_args(name: String) -> Vec<String> {
        vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "delete".to_string(),
            "rule".to_string(),
            format!("name={}", name),
        ]
    }

    /// Gelen trafik kurali argumanlari (saf fonksiyon; test edilebilir).
    pub fn add_args(ip: IpAddr) -> Vec<String> {
        Self::add_rule_args(ip, "in", rule_name(&ip))
    }

    /// Giden trafik kurali argumanlari (saf fonksiyon).
    pub fn add_args_out(ip: IpAddr) -> Vec<String> {
        Self::add_rule_args(ip, "out", rule_name_out(&ip))
    }

    /// Gelen trafik kurali silme argumanlari (saf fonksiyon).
    pub fn delete_args(ip: IpAddr) -> Vec<String> {
        Self::delete_rule_args(rule_name(&ip))
    }

    /// Giden trafik kurali silme argumanlari (saf fonksiyon).
    pub fn delete_args_out(ip: IpAddr) -> Vec<String> {
        Self::delete_rule_args(rule_name_out(&ip))
    }

    fn run(args: &[String]) -> Result<(), String> {
        let output = Command::new("netsh")
            .args(args)
            .output()
            .map_err(|e| format!("netsh calistirilamadi: {}", e))?;

        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        Err(format!(
            "netsh basarisiz (kod {:?}): {} {}",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        ))
    }

    /// Bu katmanin actigi kural sayisi.
    #[allow(dead_code)]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    fn block_with<F>(&mut self, ip: IpAddr, reason: &str, mut runner: F) -> Result<(), String>
    where
        F: FnMut(&[String]) -> Result<(), String>,
    {
        if self.active.contains(&ip) {
            return Ok(());
        }

        // Gelen kural
        runner(&Self::add_args(ip))?;

        // Giden kural; basarisiz olursa gelen kurali geri al.
        if let Err(e) = runner(&Self::add_args_out(ip)) {
            if let Err(rollback_err) = runner(&Self::delete_args(ip)) {
                logs::warn(&format!(
                    "Firewall rollback basarisiz (gelen kural silinemedi): {} - {}",
                    rule_name(&ip),
                    rollback_err
                ));
            }
            return Err(e);
        }

        self.active.insert(ip);
        logs::warn(&format!(
            "ENGEL (firewall, in+out): {} - kural={} - {}",
            ip,
            rule_name(&ip),
            reason
        ));
        Ok(())
    }

    fn unblock_with<F>(&mut self, ip: IpAddr, mut runner: F) -> Result<(), String>
    where
        F: FnMut(&[String]) -> Result<(), String>,
    {
        if !self.active.contains(&ip) {
            return Ok(());
        }

        let mut errors = Vec::new();
        for args in [Self::delete_args(ip), Self::delete_args_out(ip)] {
            if let Err(e) = runner(&args)
                && !is_rule_not_found_error(&e)
            {
                errors.push(e);
            }
        }

        if !errors.is_empty() {
            return Err(errors.join("; "));
        }

        self.active.remove(&ip);
        logs::info(&format!(
            "ENGEL KALDIRILDI (firewall, in+out): {} - kural={}",
            ip,
            rule_name(&ip)
        ));
        Ok(())
    }
}

fn is_rule_not_found_error(err: &str) -> bool {
    let lower = err.to_lowercase();
    [
        "no rules match",
        "eşleşen kural yok",
        "eslesen kural yok",
        "kural yok",
        "not found",
        "bulunamadi",
        "bulunamadı",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern))
}

/// Surecin yonetici (Administrator) yetkisiyle calisip calismadigini kontrol eder.
pub fn is_admin() -> bool {
    Command::new("net")
        .arg("session")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

impl Firewall for NetshFirewall {
    fn block(&mut self, ip: IpAddr, reason: &str) -> Result<(), String> {
        self.block_with(ip, reason, Self::run)
    }

    fn unblock(&mut self, ip: IpAddr) -> Result<(), String> {
        self.unblock_with(ip, Self::run)
    }

    fn unblock_all(&mut self) -> Result<(), String> {
        let ips: Vec<IpAddr> = self.active.iter().copied().collect();
        let mut errors = Vec::new();

        for ip in ips {
            if let Err(e) = self.unblock(ip) {
                errors.push(e);
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn cleanup_stale(&mut self) -> Result<usize, String> {
        let output = Command::new("netsh")
            .args(["advfirewall", "firewall", "show", "rule", "name=all"])
            .output()
            .map_err(|e| format!("netsh calistirilamadi: {}", e))?;

        // Kural yoksa netsh sifir olmayan kod donebilir; yine de stdout'u tara.
        let text = String::from_utf8_lossy(&output.stdout);
        let names = parse_stale_rule_names(&text);

        let mut removed = 0;
        for name in names {
            Self::run(&Self::delete_rule_args(name))?;
            removed += 1;
        }

        Ok(removed)
    }

    fn is_real(&self) -> bool {
        true
    }
}

enum FwCommand {
    Block(IpAddr, String),
    Unblock(IpAddr),
    UnblockAll(mpsc::Sender<Result<(), String>>),
    CleanupStale(mpsc::Sender<Result<usize, String>>),
    Shutdown,
}

/// Paket yakalama dongusunu `netsh` gecikmelerinden izole eden arka plan isleyicisi.
pub struct AsyncFirewall {
    tx: Option<mpsc::SyncSender<FwCommand>>,
    handle: Option<thread::JoinHandle<()>>,
    real: bool,
}

impl fmt::Debug for AsyncFirewall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncFirewall")
            .field("real", &self.real)
            .finish()
    }
}

impl AsyncFirewall {
    pub fn new(mut inner: Box<dyn Firewall>, queue_cap: usize) -> Self {
        let real = inner.is_real();
        let (tx, rx) = mpsc::sync_channel::<FwCommand>(queue_cap.max(1));
        let handle = thread::spawn(move || {
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    FwCommand::Block(ip, reason) => {
                        if let Err(e) = inner.block(ip, &reason) {
                            logs::warn(&format!("Firewall arka plan engelleme hatasi ({}): {}", ip, e));
                        }
                    }
                    FwCommand::Unblock(ip) => {
                        if let Err(e) = inner.unblock(ip) {
                            logs::warn(&format!("Firewall arka plan kaldirma hatasi ({}): {}", ip, e));
                        }
                    }
                    FwCommand::UnblockAll(reply) => {
                        let _ = reply.send(inner.unblock_all());
                    }
                    FwCommand::CleanupStale(reply) => {
                        let _ = reply.send(inner.cleanup_stale());
                    }
                    FwCommand::Shutdown => break,
                }
            }
        });

        Self {
            tx: Some(tx),
            handle: Some(handle),
            real,
        }
    }
}

impl Firewall for AsyncFirewall {
    fn block(&mut self, ip: IpAddr, reason: &str) -> Result<(), String> {
        let Some(tx) = &self.tx else {
            return Err("Firewall worker kapatilmis".to_string());
        };
        tx.try_send(FwCommand::Block(ip, reason.to_string()))
            .map_err(|e| format!("Firewall kuyrugu dolu/kapali: {}", e))
    }

    fn unblock(&mut self, ip: IpAddr) -> Result<(), String> {
        let Some(tx) = &self.tx else {
            return Err("Firewall worker kapatilmis".to_string());
        };
        tx.try_send(FwCommand::Unblock(ip))
            .map_err(|e| format!("Firewall kuyrugu dolu/kapali: {}", e))
    }

    fn unblock_all(&mut self) -> Result<(), String> {
        let Some(tx) = &self.tx else {
            return Ok(());
        };
        let (reply_tx, reply_rx) = mpsc::channel();
        tx.send(FwCommand::UnblockAll(reply_tx))
            .map_err(|e| format!("Firewall worker iletisim hatasi: {}", e))?;
        reply_rx
            .recv()
            .map_err(|e| format!("Firewall yanit hatasi: {}", e))?
    }

    fn cleanup_stale(&mut self) -> Result<usize, String> {
        let Some(tx) = &self.tx else {
            return Ok(0);
        };
        let (reply_tx, reply_rx) = mpsc::channel();
        tx.send(FwCommand::CleanupStale(reply_tx))
            .map_err(|e| format!("Firewall worker iletisim hatasi: {}", e))?;
        reply_rx
            .recv()
            .map_err(|e| format!("Firewall yanit hatasi: {}", e))?
    }

    fn is_real(&self) -> bool {
        self.real
    }
}

impl Drop for AsyncFirewall {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(FwCommand::Shutdown);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn test_rule_name_prefix() {
        let ip = ip4(203, 0, 113, 5);
        assert_eq!(rule_name(&ip), "IDS_BLOCK_203.0.113.5");
        assert_eq!(rule_name_out(&ip), "IDS_BLOCK_203.0.113.5_out");
        assert!(rule_name(&ip).starts_with(RULE_PREFIX));
    }

    #[test]
    fn test_add_args_contains_name_and_remoteip() {
        let ip = ip4(198, 51, 100, 7);
        let args = NetshFirewall::add_args(ip);

        assert!(args.contains(&"add".to_string()));
        assert!(args.contains(&"action=block".to_string()));
        assert!(args.contains(&"dir=in".to_string()));
        assert!(args.contains(&"name=IDS_BLOCK_198.51.100.7".to_string()));
        assert!(args.contains(&"remoteip=198.51.100.7".to_string()));
        // Kural adi her zaman onekli olmali
        let name = args.iter().find(|a| a.starts_with("name=")).unwrap();
        assert!(name.starts_with(&format!("name={}", RULE_PREFIX)));
    }

    #[test]
    fn test_add_args_out_is_bidirectional() {
        let ip = ip4(198, 51, 100, 7);
        let args = NetshFirewall::add_args_out(ip);

        assert!(args.contains(&"dir=out".to_string()));
        assert!(args.contains(&"action=block".to_string()));
        assert!(args.contains(&"name=IDS_BLOCK_198.51.100.7_out".to_string()));
        assert!(args.contains(&"remoteip=198.51.100.7".to_string()));
    }

    #[test]
    fn test_add_args_supports_ipv6() {
        let ip: IpAddr = "2001:db8::5".parse().unwrap();
        let args = NetshFirewall::add_args(ip);
        assert!(args.contains(&"remoteip=2001:db8::5".to_string()));
        assert!(args.contains(&"name=IDS_BLOCK_2001:db8::5".to_string()));
    }

    #[test]
    fn test_delete_args_uses_same_rule_name() {
        let ip = ip4(198, 51, 100, 8);
        let args = NetshFirewall::delete_args(ip);
        assert!(args.contains(&"delete".to_string()));
        assert!(args.contains(&"name=IDS_BLOCK_198.51.100.8".to_string()));

        let out = NetshFirewall::delete_args_out(ip);
        assert!(out.contains(&"name=IDS_BLOCK_198.51.100.8_out".to_string()));
    }

    #[test]
    fn test_dry_run_firewall_never_real() {
        let mut fw = DryRunFirewall;
        assert!(!fw.is_real());
        let ip = ip4(203, 0, 113, 9);
        assert!(fw.block(ip, "TEST").is_ok());
        assert!(fw.unblock(ip).is_ok());
        assert!(fw.unblock_all().is_ok());
        assert_eq!(fw.cleanup_stale().expect("dry-run temizlik"), 0);
    }

    #[test]
    fn test_parse_stale_rule_names_turkish_and_english() {
        let output = r#"
Kural Adi:                            IDS_BLOCK_203.0.113.5
Etkin:                                Evet
Kural Adi:                            IDS_BLOCK_198.51.100.7_out

Rule Name:                            IDS_BLOCK_203.0.113.5
Rule Name:                            BenimKuralim
"#;
        let names = parse_stale_rule_names(output);
        assert_eq!(
            names,
            vec![
                "IDS_BLOCK_203.0.113.5".to_string(),
                "IDS_BLOCK_198.51.100.7_out".to_string(),
            ]
        );
    }

    #[test]
    fn test_parse_stale_rule_names_rejects_unsafe_tokens() {
        let output = "Kural Adi: IDS_BLOCK_1.2.3.4;rm\nKural Adi: IDS_BLOCK_\n";
        assert!(parse_stale_rule_names(output).is_empty());
    }

    #[test]
    fn test_parse_stale_rule_names_accepts_ipv6_colons() {
        let output = "Kural Adi: IDS_BLOCK_2001:db8::5\n";
        assert_eq!(
            parse_stale_rule_names(output),
            vec!["IDS_BLOCK_2001:db8::5".to_string()]
        );
    }

    #[test]
    fn test_netsh_firewall_is_real() {
        let fw = NetshFirewall::new();
        assert!(fw.is_real());
        assert_eq!(fw.active_count(), 0);
    }

    #[test]
    fn test_async_firewall_executes_commands_and_shuts_down() {
        let mut fw = AsyncFirewall::new(Box::new(DryRunFirewall), 16);
        assert!(!fw.is_real());
        assert!(fw.block(ip4(203, 0, 113, 10), "ASYNC_TEST").is_ok());
        assert!(fw.unblock(ip4(203, 0, 113, 10)).is_ok());
        assert_eq!(fw.cleanup_stale().expect("async cleanup"), 0);
        assert!(fw.unblock_all().is_ok());
    }

    #[test]
    fn test_unblock_tries_both_in_and_out_and_collects_errors() {
        let mut fw = NetshFirewall::new();
        let ip = ip4(203, 0, 113, 11);
        fw.active.insert(ip);

        let mut called = Vec::new();
        let res = fw.unblock_with(ip, |args| {
            let name = args.iter().find(|a| a.starts_with("name=")).unwrap().clone();
            called.push(name.clone());
            Err(format!("erisim engellendi: {}", name))
        });

        assert_eq!(
            called,
            vec![
                "name=IDS_BLOCK_203.0.113.11".to_string(),
                "name=IDS_BLOCK_203.0.113.11_out".to_string(),
            ]
        );
        let err = res.expect_err("iki hata da toplanmali");
        assert!(err.contains("IDS_BLOCK_203.0.113.11"));
        assert!(err.contains("IDS_BLOCK_203.0.113.11_out"));
        // Gercek hata varken active kaydi silinmemeli
        assert_eq!(fw.active_count(), 1);
    }

    #[test]
    fn test_unblock_ignores_rule_not_found_and_clears_active() {
        let mut fw = NetshFirewall::new();
        let ip = ip4(203, 0, 113, 12);
        fw.active.insert(ip);

        let res = fw.unblock_with(ip, |args| {
            let name = args.iter().find(|a| a.starts_with("name=")).unwrap();
            if name.ends_with("_out") {
                Err("netsh basarisiz (kod Some(1)): Belirtilen olcutlerle eslesen kural yok.".to_string())
            } else {
                Err("netsh basarisiz (kod Some(1)): No rules match the specified criteria.".to_string())
            }
        });

        assert!(res.is_ok());
        assert_eq!(fw.active_count(), 0);
    }

    #[test]
    fn test_unblock_mixed_not_found_and_real_error_returns_real_error() {
        let mut fw = NetshFirewall::new();
        let ip = ip4(203, 0, 113, 13);
        fw.active.insert(ip);

        let res = fw.unblock_with(ip, |args| {
            let name = args.iter().find(|a| a.starts_with("name=")).unwrap();
            if name.ends_with("_out") {
                Err("netsh basarisiz: erisim reddedildi".to_string())
            } else {
                Err("No rules match the specified criteria.".to_string())
            }
        });

        let err = res.expect_err("gercek hata donmeli");
        assert!(err.contains("erisim reddedildi"));
        assert!(!err.contains("No rules match"));
        assert_eq!(fw.active_count(), 1);
    }

    #[test]
    fn test_block_attempts_rollback_when_out_rule_fails() {
        let mut fw = NetshFirewall::new();
        let ip = ip4(203, 0, 113, 14);
        let mut calls = Vec::new();

        let res = fw.block_with(ip, "TEST", |args| {
            let action = args[2].clone();
            let name = args.iter().find(|a| a.starts_with("name=")).unwrap().clone();
            calls.push((action.clone(), name.clone()));
            if action == "add" && name.ends_with("_out") {
                Err("out kural eklenemedi".to_string())
            } else if action == "delete" {
                Err("rollback silme hatasi".to_string())
            } else {
                Ok(())
            }
        });

        assert_eq!(
            calls,
            vec![
                ("add".to_string(), "name=IDS_BLOCK_203.0.113.14".to_string()),
                ("add".to_string(), "name=IDS_BLOCK_203.0.113.14_out".to_string()),
                ("delete".to_string(), "name=IDS_BLOCK_203.0.113.14".to_string()),
            ]
        );
        assert_eq!(res.expect_err("out hatasi donmeli"), "out kural eklenemedi");
        assert_eq!(fw.active_count(), 0);
    }
}

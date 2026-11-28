use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;
use std::process::Command;

use crate::logs;

// NOT: Bu katman yalnizca --enforce bayragi verildiginde ve config'te
// `ips.dry_run = false` oldugunda gercek kural yazar. Aksi halde
// `DryRunFirewall` kullanilir ve hicbir sistem komutu calistirilmaz.

/// Windows Firewall kural adlarinin zorunlu oneki.
pub const RULE_PREFIX: &str = "IDS_BLOCK_";

/// Bir IP icin firewall kural adi (ornek: `IDS_BLOCK_203.0.113.5`).
pub fn rule_name(ip: &Ipv4Addr) -> String {
    format!("{}{}", RULE_PREFIX, ip)
}

/// Engel katmani soyutlamasi. Gercek uygulama (netsh) ve dry-run ayni arayuzu kullanir.
pub trait Firewall: fmt::Debug {
    /// IP'yi engelle. Ayni IP icin tekrar cagrilmasi guvenli olmalidir.
    fn block(&mut self, ip: Ipv4Addr, reason: &str) -> Result<(), String>;
    /// Tek IP'nin engelini kaldir.
    fn unblock(&mut self, ip: Ipv4Addr) -> Result<(), String>;
    /// Bu katmanin actigi tum engelleri kaldir (kapanis temizligi).
    fn unblock_all(&mut self) -> Result<(), String>;
    /// Gercek kural yaziyor mu? (dry-run ise false)
    fn is_real(&self) -> bool;
}

/// Hicbir sistem komutu calistirmayan, sadece loglayan uygulama.
#[derive(Debug, Default)]
pub struct DryRunFirewall;

impl Firewall for DryRunFirewall {
    fn block(&mut self, ip: Ipv4Addr, reason: &str) -> Result<(), String> {
        logs::warn(&format!(
            "ENGEL (dry-run): {} - kural={} - {}",
            ip,
            rule_name(&ip),
            reason
        ));
        Ok(())
    }

    fn unblock(&mut self, ip: Ipv4Addr) -> Result<(), String> {
        logs::info(&format!("ENGEL KALDIRILDI (dry-run): {}", ip));
        Ok(())
    }

    fn unblock_all(&mut self) -> Result<(), String> {
        logs::info("Tum engeller kaldirildi (dry-run).");
        Ok(())
    }

    fn is_real(&self) -> bool {
        false
    }
}

/// Windows Firewall'a `netsh advfirewall` ile kural yazan uygulama.
#[derive(Debug, Default)]
pub struct NetshFirewall {
    active: HashSet<Ipv4Addr>,
}

impl NetshFirewall {
    pub fn new() -> Self {
        Self::default()
    }

    /// Kural ekleme argumanlari (saf fonksiyon; test edilebilir, komut calistirmaz).
    pub fn add_args(ip: Ipv4Addr) -> Vec<String> {
        vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            format!("name={}", rule_name(&ip)),
            "dir=in".to_string(),
            "action=block".to_string(),
            format!("remoteip={}", ip),
            "enable=yes".to_string(),
            "profile=any".to_string(),
        ]
    }

    /// Kural silme argumanlari (saf fonksiyon).
    pub fn delete_args(ip: Ipv4Addr) -> Vec<String> {
        vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "delete".to_string(),
            "rule".to_string(),
            format!("name={}", rule_name(&ip)),
        ]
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
}

impl Firewall for NetshFirewall {
    fn block(&mut self, ip: Ipv4Addr, reason: &str) -> Result<(), String> {
        if self.active.contains(&ip) {
            return Ok(());
        }

        Self::run(&Self::add_args(ip))?;
        self.active.insert(ip);
        logs::warn(&format!(
            "ENGEL (firewall): {} - kural={} - {}",
            ip,
            rule_name(&ip),
            reason
        ));
        Ok(())
    }

    fn unblock(&mut self, ip: Ipv4Addr) -> Result<(), String> {
        if !self.active.contains(&ip) {
            return Ok(());
        }

        Self::run(&Self::delete_args(ip))?;
        self.active.remove(&ip);
        logs::info(&format!(
            "ENGEL KALDIRILDI (firewall): {} - kural={}",
            ip,
            rule_name(&ip)
        ));
        Ok(())
    }

    fn unblock_all(&mut self) -> Result<(), String> {
        let ips: Vec<Ipv4Addr> = self.active.iter().copied().collect();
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

    fn is_real(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_name_prefix() {
        let ip = Ipv4Addr::new(203, 0, 113, 5);
        assert_eq!(rule_name(&ip), "IDS_BLOCK_203.0.113.5");
        assert!(rule_name(&ip).starts_with(RULE_PREFIX));
    }

    #[test]
    fn test_add_args_contains_name_and_remoteip() {
        let ip = Ipv4Addr::new(198, 51, 100, 7);
        let args = NetshFirewall::add_args(ip);

        assert!(args.contains(&"add".to_string()));
        assert!(args.contains(&"action=block".to_string()));
        assert!(args.contains(&"name=IDS_BLOCK_198.51.100.7".to_string()));
        assert!(args.contains(&"remoteip=198.51.100.7".to_string()));
        // Kural adi her zaman onekli olmali
        let name = args.iter().find(|a| a.starts_with("name=")).unwrap();
        assert!(name.starts_with(&format!("name={}", RULE_PREFIX)));
    }

    #[test]
    fn test_delete_args_uses_same_rule_name() {
        let ip = Ipv4Addr::new(198, 51, 100, 8);
        let args = NetshFirewall::delete_args(ip);
        assert!(args.contains(&"delete".to_string()));
        assert!(args.contains(&"name=IDS_BLOCK_198.51.100.8".to_string()));
    }

    #[test]
    fn test_dry_run_firewall_never_real() {
        let mut fw = DryRunFirewall;
        assert!(!fw.is_real());
        let ip = Ipv4Addr::new(203, 0, 113, 9);
        assert!(fw.block(ip, "TEST").is_ok());
        assert!(fw.unblock(ip).is_ok());
        assert!(fw.unblock_all().is_ok());
    }

    #[test]
    fn test_netsh_firewall_is_real() {
        let fw = NetshFirewall::new();
        assert!(fw.is_real());
        assert_eq!(fw.active_count(), 0);
    }
}

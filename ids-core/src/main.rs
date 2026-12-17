mod action_server;
mod ai_analyst;
mod cidr;
mod config;
mod firewall;
mod ips;
mod logs;
mod notify;
mod parser;
mod rules;
mod sniffer;

use std::env;
use std::process;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// IPv4 adresini `IpAddr` olarak kisa yoldan yaz (test paketleri icin).
fn ip4(a: u8, b: u8, c: u8, d: u8) -> std::net::IpAddr {
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
}

struct CliOptions {
    mode: CliMode,
    config_path: Option<String>,
    /// Gercek firewall kurallarini acan bayrak (varsayilan kapali).
    enforce: bool,
    /// Istege bagli BPF yakalama filtresi (ornek: "tcp or icmp").
    filter: Option<String>,
}

enum CliMode {
    List,
    Interface(String),
    Test,
    CheckConfig,
    Version,
    Help,
}

fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let mut mode: Option<CliMode> = None;
    let mut config_path: Option<String> = None;
    let mut enforce = false;
    let mut filter: Option<String> = None;
    let mut i = 1;

    while i < args.len() {
        match args[i].as_str() {
            "--list" | "-l" => mode = Some(CliMode::List),
            "--test" | "-t" => mode = Some(CliMode::Test),
            "--help" | "-h" => mode = Some(CliMode::Help),
            "--version" | "-V" => mode = Some(CliMode::Version),
            "--check-config" => mode = Some(CliMode::CheckConfig),
            "--enforce" => enforce = true,
            "--interface" | "-i" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Kullanim: ids_core -i <arayuz_no|arayuz_adi>".to_string())?;
                if val.trim().is_empty() {
                    return Err("Arayuz numarasi veya adi bos olamaz.".to_string());
                }
                mode = Some(CliMode::Interface(val.clone()));
                i += 1;
            }
            "--filter" | "-f" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Kullanim: ids_core -i <arayuz> --filter <bpf>".to_string())?;
                if val.trim().is_empty() {
                    return Err("BPF filtresi bos olamaz.".to_string());
                }
                filter = Some(val.clone());
                i += 1;
            }
            "--config" | "-c" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Kullanim: ids_core -c <config_dosyasi>".to_string())?;
                config_path = Some(val.clone());
                i += 1;
            }
            other => {
                return Err(format!("Bilinmeyen arguman: {}", other));
            }
        }
        i += 1;
    }

    Ok(CliOptions {
        mode: mode.unwrap_or(CliMode::Help),
        config_path,
        enforce,
        filter,
    })
}

fn print_help() {
    println!();
    println!("IDS - Ag Saldiri Tespit Sistemi");
    println!("================================");
    println!();
    println!("Kullanim:");
    println!("  cargo run -- --list                    Ag arayuzlerini listele");
    println!("  cargo run -- -i <no|isim>              Arayuzde dinle (dry-run)");
    println!("  cargo run -- -i <no> -c <config.toml>  Ozel yapilandirma ile dinle");
    println!("  cargo run -- -i <no> -f <bpf>          BPF filtresi (or. \"tcp or icmp\")");
    println!("  cargo run -- -i <no> --enforce         Gercek firewall engellemesi (dikkat!)");
    println!("  cargo run -- --test                    Sahte paketlerle test et");
    println!("  cargo run -- --check-config            Yapilandirmayi dogrula");
    println!("  cargo run -- --version                 Surum bilgisini yaz");
    println!();
    println!("Not: --enforce olmadan hicbir firewall kurali yazilmaz.");
    println!("     Ayrica config'te ips.dry_run = false olmalidir.");
    println!();
    println!("Veya dogrudan exe ile:");
    println!("  .\\target\\debug\\ids_core.exe -i 3");
    println!();
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(err) => {
            logs::warn(&err);
            print_help();
            process::exit(1);
        }
    };

    // Surum sorgusu banner ve log dosyasi olmadan yalnizca surumu yazsin.
    if matches!(opts.mode, CliMode::Version) {
        println!("ids_core {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    logs::info("========================================");
    logs::info("   IDS - Ag Saldiri Tespit Sistemi");
    logs::info("========================================");

    let cfg_path = config::IdsConfig::resolve_path(opts.config_path.as_deref());

    if opts.enforce && !matches!(opts.mode, CliMode::Interface(_)) {
        logs::warn("--enforce yalnizca -i <arayuz> ile birlikte anlamlidir; yok sayildi.");
    }

    match opts.mode {
        CliMode::List => sniffer::list_interfaces(),
        CliMode::Interface(spec) => {
            let Some(device) = sniffer::resolve_interface(&spec) else {
                logs::warn(&format!(
                    "Gecersiz arayuz ({}). Once --list ile numara veya adi kontrol et.",
                    spec
                ));
                process::exit(1);
            };

            let cfg = config::IdsConfig::load_or_default(&cfg_path);
            logs::set_log_path(&cfg.log_path);
            if requires_admin_privileges(opts.enforce, cfg.ips.dry_run) && !firewall::is_admin() {
                logs::alert(
                    "--enforce ve ips.dry_run = false icin yonetici yetkisi gerekiyor. \
                     Terminali Yonetici olarak calistirin.",
                );
                process::exit(1);
            }
            let mut engine = rules::RuleEngine::from_config(&cfg);
            let mut firewall = build_firewall(&cfg, opts.enforce);

            // Onceki oturum cokmusse kalan kendi firewall kurallarini temizle.
            if firewall.is_real() {
                match firewall.cleanup_stale() {
                    Ok(0) => logs::info("Onceki oturumdan kalan IDS_BLOCK_ kurali yok."),
                    Ok(n) => logs::warn(&format!(
                        "Onceki oturumdan kalan {} IDS_BLOCK_ kurali silindi.",
                        n
                    )),
                    Err(e) => logs::warn(&format!("Yetim kural temizligi basarisiz: {}", e)),
                }
            }

            let mut ips = ips::IpsEngine::with_firewall(&cfg, firewall);
            logs::info(&format!(
                "IPS: enabled={} dry_run={} min_block_severity={}",
                ips.enabled(),
                ips.dry_run(),
                ips.min_block_severity()
            ));

            let running = Arc::new(AtomicBool::new(true));
            let action_secret = action_server::resolve_secret(&cfg.action_server.secret_env);
            let notify_worker = notify::NotifyWorker::spawn(
                cfg.notify.clone(),
                cfg.ai_analyst.clone(),
                cfg.action_server.clone(),
                action_secret.clone(),
            );
            let action_rx = if cfg.action_server.enabled {
                match action_server::start(&cfg.action_server, action_secret, Arc::clone(&running))
                {
                    Ok(rx) => Some(rx),
                    Err(e) => {
                        logs::warn(&e);
                        None
                    }
                }
            } else {
                None
            };

            if let Err(err) = sniffer::start_capture(
                device,
                &mut engine,
                &mut ips,
                opts.filter.as_deref(),
                &notify_worker,
                action_rx.as_ref(),
                running,
            ) {
                logs::alert(&err);
                process::exit(1);
            }
        }
        CliMode::Test => {
            run_tests(&cfg_path);
        }
        CliMode::CheckConfig => {
            if !check_config(&cfg_path) {
                process::exit(1);
            }
        }
        CliMode::Version => unreachable!("surum main basinda ele alinir"),
        CliMode::Help => print_help(),
    }
}

/// Gercek firewall engellemesi icin yonetici yetkisi gerekip gerekmedigini doner.
fn requires_admin_privileges(enforce: bool, dry_run: bool) -> bool {
    enforce && !dry_run
}

/// Firewall katmanini sec: gercek kural yalnizca --enforce + ips.dry_run=false.
fn build_firewall(cfg: &config::IdsConfig, enforce: bool) -> Box<dyn firewall::Firewall> {
    if !enforce {
        return Box::new(firewall::DryRunFirewall);
    }

    if cfg.ips.dry_run {
        logs::warn(
            "--enforce verildi ancak config'te ips.dry_run = true; \
             gercek engelleme kapali, dry-run kullaniliyor.",
        );
        return Box::new(firewall::DryRunFirewall);
    }

    logs::warn(
        "--enforce aktif: gercek Windows Firewall kurallari yazilacak (IDS_BLOCK_*). \
         Durdurmak icin Ctrl+C.",
    );
    Box::new(firewall::AsyncFirewall::new(
        Box::new(firewall::NetshFirewall::new()),
        256,
    ))
}

/// `--check-config`: dosyayi oku, dogrula ve uyarilari yaz.
/// Parse/okuma hatasinda false doner.
fn check_config(path: &std::path::Path) -> bool {
    if !path.exists() {
        logs::alert(&format!("Yapilandirma bulunamadi: {}", path.display()));
        return false;
    }

    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            logs::alert(&format!(
                "Yapilandirma okunamadi ({}): {}",
                path.display(),
                e
            ));
            return false;
        }
    };

    match config::IdsConfig::from_toml_str(&content) {
        Ok(mut cfg) => {
            let warnings = cfg.validate();
            logs::set_log_path(&cfg.log_path);
            for warning in &warnings {
                logs::warn(warning);
            }

            if warnings.is_empty() {
                logs::info(&format!("Yapilandirma gecerli: {}", path.display()));
            } else {
                logs::warn(&format!(
                    "Yapilandirma {} uyari ile gecerli: {}",
                    path.display(),
                    warnings.len()
                ));
            }
            true
        }
        Err(e) => {
            logs::alert(&format!("Yapilandirma hatasi ({}): {}", path.display(), e));
            false
        }
    }
}

fn run_tests(cfg_path: &std::path::Path) {
    logs::info("Test modu baslatiliyor...");

    let mut engine = rules::RuleEngine::new();

    // Test 1: Normal trafik
    logs::info("--- Test 1: Normal HTTP trafigi ---");
    let normal = parser::Packet {
        src_ip: ip4(192, 168, 1, 10),
        dst_ip: ip4(93, 184, 216, 34),
        protocol: parser::Protocol::TCP,
        src_port: Some(54321),
        dst_port: Some(80),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        arp: None,
        nd: None,
        ttl: None,
        payload_len: 128,
    };
    check_and_log(&mut engine, &normal);

    // Test 2: Zararlı port
    logs::info("--- Test 2: Zararli port (4444) ---");
    let evil = parser::Packet {
        src_ip: ip4(10, 0, 0, 55),
        dst_ip: ip4(192, 168, 1, 1),
        protocol: parser::Protocol::TCP,
        src_port: Some(12345),
        dst_port: Some(4444),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        arp: None,
        nd: None,
        ttl: None,
        payload_len: 64,
    };
    check_and_log(&mut engine, &evil);

    // Test 3: Parser entegrasyonu
    logs::info("--- Test 3: Parser + Rules ---");
    let raw = build_test_packet();
    match parser::parse_ethernet(&raw) {
        Ok(pkt) => {
            logs::info(&format!("Parse OK: {}", pkt));
            check_and_log(&mut engine, &pkt);
        }
        Err(e) => logs::alert(&format!("Parse hatasi: {}", e)),
    }

    // Test 4: Port Tarama (11 farklı porta TCP paketi)
    logs::info("--- Test 4: Sahte Port Tarama (11 farkli port) ---");
    let scan_ip = ip4(192, 168, 1, 150);
    let mut scan_alarm_triggered = false;
    for port in 10001..=10011 {
        let scan_pkt = parser::Packet {
            src_ip: scan_ip,
            dst_ip: ip4(192, 168, 1, 1),
            protocol: parser::Protocol::TCP,
            src_port: Some(45000),
            dst_port: Some(port),
            tcp_flags: Some(parser::TcpFlags {
                syn: true, ack: false, fin: false,
                rst: false, psh: false, urg: false,
            }),
            icmp_type: None,
            icmp_code: None,
            arp: None,
            nd: None,
            ttl: None,
            payload_len: 0,
        };
        if check_and_log(&mut engine, &scan_pkt) {
            scan_alarm_triggered = true;
        }
    }
    if scan_alarm_triggered {
        logs::alert(">> Test 4 Sonucu: Port tarama tespiti basarili (Alarm verildi).");
    } else {
        logs::warn(">> Test 4 Sonucu: Port tarama tespit edilemedi (Alarm verilmedi)!");
    }

    // Test 5: ICMP Flood (60 adet ping paketi)
    logs::info("--- Test 5: Sahte ICMP Flood (60 adet paket) ---");
    let flood_ip = ip4(192, 168, 1, 200);
    let mut flood_alarm_triggered = false;
    for _ in 0..60 {
        let icmp_pkt = parser::Packet {
            src_ip: flood_ip,
            dst_ip: ip4(192, 168, 1, 1),
            protocol: parser::Protocol::ICMP,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: Some(8),  // Echo Request
            icmp_code: Some(0),
            payload_len: 64,
            arp: None,
            nd: None,
            ttl: None,
        };
        if check_and_log(&mut engine, &icmp_pkt) {
            flood_alarm_triggered = true;
        }
    }
    if flood_alarm_triggered {
        logs::alert(">> Test 5 Sonucu: ICMP flood tespiti basarili (Alarm verildi).");
    } else {
        logs::warn(">> Test 5 Sonucu: ICMP flood tespit edilemedi (Alarm verilmedi)!");
    }

    // Test 6: SYN Flood (sadece SYN bayraklı yoğun trafik)
    logs::info("--- Test 6: Sahte SYN Flood (15 adet SYN paketi, esik=10) ---");
    let mut syn_engine = rules::RuleEngine::with_thresholds(50, 10, 10, 10, 10, 10);
    let syn_ip = ip4(192, 168, 1, 250);
    let mut syn_alarm_triggered = false;
    for _ in 0..15 {
        let syn_pkt = parser::Packet {
            src_ip: syn_ip,
            dst_ip: ip4(192, 168, 1, 1),
            protocol: parser::Protocol::TCP,
            src_port: Some(50000),
            dst_port: Some(80),
            tcp_flags: Some(parser::TcpFlags {
                syn: true, ack: false, fin: false,
                rst: false, psh: false, urg: false,
            }),
            icmp_type: None,
            icmp_code: None,
            arp: None,
            nd: None,
            ttl: None,
            payload_len: 0,
        };
        if check_and_log(&mut syn_engine, &syn_pkt) {
            syn_alarm_triggered = true;
        }
    }
    if syn_alarm_triggered {
        logs::alert(">> Test 6 Sonucu: SYN Flood tespiti basarili (Alarm verildi).");
    } else {
        logs::warn(">> Test 6 Sonucu: SYN Flood tespit edilemedi (Alarm verilmedi)!");
    }

    // Test 7: IP Beyaz Liste (Whitelist)
    logs::info("--- Test 7: IP Beyaz Liste (Whitelist) ---");
    let mut wl_engine = rules::RuleEngine::new();
    let dns_pkt = parser::Packet {
        src_ip: ip4(8, 8, 8, 8),
        dst_ip: ip4(192, 168, 1, 10),
        protocol: parser::Protocol::TCP,
        src_port: Some(53),
        dst_port: Some(4444),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        arp: None,
        nd: None,
        ttl: None,
        payload_len: 0,
    };
    let custom_ip = ip4(192, 168, 1, 222);
    wl_engine.add_whitelist(custom_ip);
    let custom_pkt = parser::Packet {
        src_ip: custom_ip,
        dst_ip: ip4(192, 168, 1, 1),
        protocol: parser::Protocol::TCP,
        src_port: Some(40000),
        dst_port: Some(4444),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        arp: None,
        nd: None,
        ttl: None,
        payload_len: 0,
    };
    let dns_alarm = check_and_log(&mut wl_engine, &dns_pkt);
    let custom_alarm = check_and_log(&mut wl_engine, &custom_pkt);
    if !dns_alarm && !custom_alarm {
        logs::info(">> Test 7 Sonucu: Beyaz liste testi basarili (Guvenilir IP'ler filtrelendi).");
    } else {
        logs::warn(">> Test 7 Sonucu: Beyaz listedeki IP yanlislikla alarm uretti!");
    }

    // Test 8: Yapılandırma Dosyası (config.toml / IdsConfig)
    logs::info("--- Test 8: Yapilandirma (config.toml) ---");
    let cfg = config::IdsConfig::load_or_default(cfg_path);
    logs::set_log_path(&cfg.log_path);
    let mut cfg_engine = rules::RuleEngine::from_config(&cfg);
    let cfg_test_pkt = parser::Packet {
        src_ip: ip4(10, 0, 0, 99),
        dst_ip: ip4(192, 168, 1, 1),
        protocol: parser::Protocol::TCP,
        src_port: Some(41234),
        dst_port: Some(31337),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        arp: None,
        nd: None,
        ttl: None,
        payload_len: 0,
    };
    if check_and_log(&mut cfg_engine, &cfg_test_pkt) {
        logs::alert(">> Test 8 Sonucu: config.toml ile yapilandirma basarili (Alarm verildi).");
    } else {
        logs::warn(">> Test 8 Sonucu: config.toml yapilandirmasi beklenen alarmi vermedi!");
    }

    // Test 9: IPS dry-run (alarm -> engel kaydi -> tick) + min_block_severity
    logs::info("--- Test 9: IPS dry-run ve min_block_severity ---");
    let mut ips_engine = ips::IpsEngine::from_config(&cfg);
    if !ips_engine.enabled() {
        logs::warn(">> Test 9 Sonucu: IPS kapali (enabled = false), senaryo atlandi.");
    } else if !ips_engine.dry_run() {
        logs::warn(">> Test 9 Sonucu: dry_run kapali! Bu test yalnizca dry-run icin.");
    } else {
        let attacker_ip = ip4(203, 0, 113, 77);
        let ips_pkt = parser::Packet {
            src_ip: attacker_ip,
            dst_ip: ip4(192, 168, 1, 1),
            protocol: parser::Protocol::TCP,
            src_port: Some(40000),
            dst_port: Some(4444),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            arp: None,
            nd: None,
            ttl: None,
            payload_len: 0,
        };

        // 1) ALERT alarm -> dry-run engel kaydi
        let blocked_ok =
            match ips_engine.handle_alarm(&ips_pkt, "Test: zararli port", rules::Severity::Alert) {
                Some(record) => record.dry_run && ips_engine.is_blocked(&attacker_ip),
                None => false,
            };

        // 2) WARN alarm varsayilan esikte (alert) engellenmemeli
        let warn_ip = ip4(203, 0, 113, 78);
        let warn_pkt = parser::Packet {
            src_ip: warn_ip,
            ..ips_pkt.clone()
        };
        let warn_ok = ips_engine
            .handle_alarm(&warn_pkt, "Test: warn", rules::Severity::Warn)
            .is_none()
            && !ips_engine.is_blocked(&warn_ip);

        // 3) Korumali IP (loopback) engellenmemeli
        let protected_pkt = parser::Packet {
            src_ip: ip4(127, 0, 0, 1),
            ..ips_pkt.clone()
        };
        let protected_ok = ips_engine
            .handle_alarm(&protected_pkt, "Test: korumali IP", rules::Severity::Alert)
            .is_none();

        // 4) Suresi dolan engel tick ile kaldirilmali
        let mut zero_cfg = cfg.clone();
        zero_cfg.ips.block_duration_secs = 0;
        let mut zero_engine = ips::IpsEngine::from_config(&zero_cfg);
        zero_engine.handle_alarm(&ips_pkt, "Test: tick", rules::Severity::Alert);
        let expired_ok =
            zero_engine.tick().contains(&attacker_ip) && zero_engine.blocked_count() == 0;

        if blocked_ok && warn_ok && protected_ok && expired_ok {
            logs::alert(
                ">> Test 9 Sonucu: IPS basarili (alert engellendi, warn atlandi, korumali IP ve tick dogru).",
            );
        } else {
            logs::warn(&format!(
                ">> Test 9 Sonucu: IPS testi basarisiz (engel={}, warn={}, korumali={}, tick={})",
                blocked_ok, warn_ok, protected_ok, expired_ok
            ));
        }
    }

    // Test 10: Yapilandirma dogrulama (threshold/window > 0)
    logs::info("--- Test 10: Yapilandirma dogrulama ---");
    let mut invalid_cfg = config::IdsConfig::from_toml_str(
        r#"
            [icmp_flood]
            threshold = 0
            window_secs = 0

            [syn_flood]
            threshold = 120
            window_secs = 0
        "#,
    )
    .expect("Test TOML parse hatasi");
    let warnings = invalid_cfg.validate();
    let validation_ok = warnings.len() == 2
        && invalid_cfg.icmp_flood == config::IdsConfig::default().icmp_flood
        && invalid_cfg.syn_flood.threshold == 120
        && invalid_cfg.syn_flood.window_secs == 10;
    if validation_ok {
        logs::alert(">> Test 10 Sonucu: Gecersiz esikler varsayilana cekildi (2 uyari).");
    } else {
        logs::warn(&format!(
            ">> Test 10 Sonucu: Dogrulama beklenen sekilde duzeltmedi (uyari={})",
            warnings.len()
        ));
    }

    // Test 11: CIDR beyaz liste
    logs::info("--- Test 11: CIDR beyaz liste ---");
    let mut cidr_cfg = config::IdsConfig::from_toml_str(
        r#"whitelist = ["203.0.113.0/24", "gecersiz/40"]"#,
    )
    .expect("Test TOML parse hatasi");
    // Gecersiz girdi uyarisi tek noktadan raporlanir
    for warning in cidr_cfg.validate() {
        logs::warn(&warning);
    }
    let mut cidr_engine = rules::RuleEngine::from_config(&cidr_cfg);
    let inside_pkt = parser::Packet {
        src_ip: ip4(203, 0, 113, 55),
        dst_ip: ip4(192, 168, 1, 1),
        protocol: parser::Protocol::TCP,
        src_port: Some(41000),
        dst_port: Some(4444),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        arp: None,
        nd: None,
        ttl: None,
        payload_len: 0,
    };
    let outside_pkt = parser::Packet {
        src_ip: ip4(203, 0, 114, 55),
        ..inside_pkt.clone()
    };
    let inside_clean = matches!(
        cidr_engine.evaluate(&inside_pkt),
        rules::EvaluationResult::Clean
    );
    let outside_alarm = cidr_engine.evaluate(&outside_pkt).is_alarm();
    if inside_clean && outside_alarm {
        logs::alert(">> Test 11 Sonucu: CIDR beyaz liste basarili (blok icindeki IP filtrelendi).");
    } else {
        logs::warn(&format!(
            ">> Test 11 Sonucu: CIDR beyaz liste basarisiz (ic_temiz={}, dis_alarm={})",
            inside_clean, outside_alarm
        ));
    }

    // Test 12: Supheli portlar WARN seviyesinde (yanlis pozitif azaltma)
    logs::info("--- Test 12: Supheli port severity (5555/8443 -> WARN) ---");
    let mut sev_engine = rules::RuleEngine::new();
    let mut sev_ok = true;
    for port in [5555u16, 8443u16] {
        let sev_pkt = parser::Packet {
            src_ip: ip4(198, 51, 100, 10),
            dst_ip: ip4(192, 168, 1, 1),
            protocol: parser::Protocol::TCP,
            src_port: Some(42000),
            dst_port: Some(port),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            arp: None,
            nd: None,
            ttl: None,
            payload_len: 0,
        };
        match sev_engine.evaluate(&sev_pkt) {
            rules::EvaluationResult::Alarm(m) if m.severity == rules::Severity::Warn => {}
            _ => sev_ok = false,
        }
    }
    if sev_ok {
        logs::alert(">> Test 12 Sonucu: 5555/8443 WARN olarak siniflandirildi.");
    } else {
        logs::warn(">> Test 12 Sonucu: Supheli port severity beklenen sekilde degil!");
    }

    // Test 13: Firewall kural adi ve --enforce kapisi
    logs::info("--- Test 13: Firewall kural oneki ve --enforce kapisi ---");
    let test_ip = ip4(203, 0, 113, 50);
    let add_args = firewall::NetshFirewall::add_args(test_ip);
    let add_args_out = firewall::NetshFirewall::add_args_out(test_ip);
    let prefix_ok = add_args
        .iter()
        .filter(|a| a.starts_with("name="))
        .all(|a| a.starts_with(&format!("name={}", firewall::RULE_PREFIX)))
        && add_args
            .iter()
            .any(|a| a == "name=IDS_BLOCK_203.0.113.50");
    let remoteip_ok = add_args
        .iter()
        .any(|a| a == "remoteip=203.0.113.50");
    // Cift yonlu engelleme: in + out kurallari ve IPv6 destegi
    let bidir_ok = add_args.contains(&"dir=in".to_string())
        && add_args_out.contains(&"dir=out".to_string())
        && add_args_out.contains(&"name=IDS_BLOCK_203.0.113.50_out".to_string())
        && firewall::NetshFirewall::add_args("2001:db8::5".parse().unwrap())
            .contains(&"remoteip=2001:db8::5".to_string());

    // --enforce yoksa veya dry_run=true ise asla gercek firewall
    let mut gate_cfg = cfg.clone();
    gate_cfg.ips.dry_run = true;
    let gate_ok = !build_firewall(&gate_cfg, false).is_real()
        && !build_firewall(&gate_cfg, true).is_real();

    let mut real_cfg = cfg.clone();
    real_cfg.ips.dry_run = false;
    let real_ok = build_firewall(&real_cfg, true).is_real();

    if prefix_ok && remoteip_ok && bidir_ok && gate_ok && real_ok {
        logs::alert(
            ">> Test 13 Sonucu: Kural adlari IDS_BLOCK_ onekli, in+out ve IPv6; --enforce olmadan gercek engel yok.",
        );
    } else {
        logs::warn(&format!(
            ">> Test 13 Sonucu: Firewall testi basarisiz (onek={}, remoteip={}, cift_yon={}, kapi={}, gercek={})",
            prefix_ok, remoteip_ok, bidir_ok, gate_ok, real_ok
        ));
    }

    // Test 14: IPv6 / ICMPv6 ve ARP sahteleme entegrasyonu
    logs::info("--- Test 14: IPv6 ICMPv6 flood ve ARP sahteleme ---");
    let mut v6_engine = rules::RuleEngine::new();
    let mut v6_parse_ok = false;
    let mut v6_flood_ok = false;

    match parser::parse_packet(&build_test_ipv6_icmpv6()) {
        Ok(pkt) => {
            v6_parse_ok =
                pkt.protocol == parser::Protocol::ICMPv6 && pkt.icmp_type == Some(128);
            for _ in 0..60 {
                if v6_engine.evaluate(&pkt).is_alarm() {
                    v6_flood_ok = true;
                }
            }
        }
        Err(e) => logs::warn(&format!("IPv6/ICMPv6 parse hatasi: {}", e)),
    }

    let mut arp_engine = rules::RuleEngine::new();
    let mut arp_ok = false;
    match (
        parser::parse_packet(&build_test_arp([0xAA; 6])),
        parser::parse_packet(&build_test_arp([0xBB; 6])),
    ) {
        (Ok(first), Ok(second)) => {
            let clean = arp_engine.evaluate(&first) == rules::EvaluationResult::Clean;
            let spoof = match arp_engine.evaluate(&second) {
                rules::EvaluationResult::Alarm(m) => {
                    m.severity == rules::Severity::Warn && m.rule_name.contains("ARP_SPOOF")
                }
                _ => false,
            };
            arp_ok = clean && spoof;
        }
        _ => logs::warn("ARP test paketleri cozulemedi."),
    }

    if v6_parse_ok && v6_flood_ok && arp_ok {
        logs::alert(
            ">> Test 14 Sonucu: IPv6/ICMPv6 flood ve ARP sahteleme (ayni IP, farkli MAC) tespit edildi.",
        );
    } else {
        logs::warn(&format!(
            ">> Test 14 Sonucu: IPv6/ARP testi basarisiz (parse={}, flood={}, arp={})",
            v6_parse_ok, v6_flood_ok, arp_ok
        ));
    }

    // Test 15: IPv6 ND sahteleme (ND_SPOOF) ve alarm_rate_limit
    logs::info("--- Test 15: IPv6 ND sahteleme ve alarm hiz siniri ---");
    let mut nd_engine = rules::RuleEngine::new();
    let nd_first = parser::parse_packet(&build_test_ipv6_na([0x11; 6]));
    let nd_second = parser::parse_packet(&build_test_ipv6_na([0x22; 6]));
    let nd_ok = match (nd_first, nd_second) {
        (Ok(first), Ok(second)) => {
            let clean = nd_engine.evaluate(&first) == rules::EvaluationResult::Clean;
            let spoof = match nd_engine.evaluate(&second) {
                rules::EvaluationResult::Alarm(m) => {
                    m.severity == rules::Severity::Warn && m.rule_name.contains("ND_SPOOF")
                }
                _ => false,
            };
            clean && spoof
        }
        _ => false,
    };

    let rate_cfg = config::IdsConfig {
        alarm_rate_limit: 1,
        ..config::IdsConfig::default()
    };
    let mut rate_engine = rules::RuleEngine::from_config(&rate_cfg);
    let rate_ok = rate_engine.evaluate(&evil).is_alarm()
        && rate_engine.evaluate(&cfg_test_pkt) == rules::EvaluationResult::Suppressed
        && rate_engine.evaluate(&normal) == rules::EvaluationResult::Clean;

    if nd_ok && rate_ok {
        logs::alert(">> Test 15 Sonucu: IPv6 ND_SPOOF ve alarm_rate_limit basarili.");
    } else {
        logs::warn(&format!(
            ">> Test 15 Sonucu: Test basarisiz (nd={}, rate_limit={})",
            nd_ok, rate_ok
        ));
    }

    // Test 16: IPv6 RA sahteleme ve TTL spoofing kontrolu
    logs::info("--- Test 16: IPv6 RA sahteleme ve TTL spoofing ---");
    let mut ttl_engine = rules::RuleEngine::new();
    let mut ttl_p1 = normal.clone();
    ttl_p1.src_ip = ip4(10, 0, 0, 77);
    ttl_p1.ttl = Some(64);
    let mut ttl_p2 = ttl_p1.clone();
    ttl_p2.ttl = Some(128);
    let ttl_ok = ttl_engine.evaluate(&ttl_p1) == rules::EvaluationResult::Clean
        && matches!(
            ttl_engine.evaluate(&ttl_p2),
            rules::EvaluationResult::Alarm(m) if m.rule_name.contains("IP_SPOOF")
        );

    let ra1 = parser::Packet {
        src_ip: std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        dst_ip: std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
        protocol: parser::Protocol::ICMPv6,
        src_port: None,
        dst_port: None,
        tcp_flags: None,
        icmp_type: Some(134),
        icmp_code: Some(0),
        payload_len: 16,
        arp: None,
        nd: Some(parser::NdInfo {
            icmp_type: 134,
            target_ip: None,
            sender_mac: Some(parser::MacAddr([0xaa; 6])),
            target_mac: None,
            flags: 0,
        }),
        ttl: Some(255),
    };
    let mut ra2 = ra1.clone();
    ra2.src_ip = std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
    let ra_ok = ttl_engine.evaluate(&ra1) == rules::EvaluationResult::Clean
        && matches!(
            ttl_engine.evaluate(&ra2),
            rules::EvaluationResult::Alarm(m) if m.rule_name.contains("ND_RA_SPOOF")
        );

    if ttl_ok && ra_ok {
        logs::alert(">> Test 16 Sonucu: IPv6 ND_RA_SPOOF ve TTL spoofing basarili.");
    } else {
        logs::warn(&format!(
            ">> Test 16 Sonucu: Test basarisiz (ttl={}, ra={})",
            ttl_ok, ra_ok
        ));
    }

    logs::info("Testler tamamlandi.");
}

fn check_and_log(engine: &mut rules::RuleEngine, packet: &parser::Packet) -> bool {
    match engine.evaluate(packet) {
        rules::EvaluationResult::Alarm(rule_match) => {
            match rule_match.severity {
                rules::Severity::Alert => logs::alert(&format!("{}", rule_match)),
                rules::Severity::Warn => logs::warn(&format!("{}", rule_match)),
                rules::Severity::Info => logs::info(&format!("{}", rule_match)),
            }
            true
        }
        rules::EvaluationResult::Suppressed => {
            // Cooldown nedeniyle bastırıldı: hiçbir şey loglama
            false
        }
        rules::EvaluationResult::Clean => {
            logs::info(&format!("Temiz trafik: {}", packet));
            false
        }
    }
}

fn build_test_packet() -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0xAA; 6]);
    pkt.extend_from_slice(&[0xBB; 6]);
    pkt.extend_from_slice(&[0x08, 0x00]);
    pkt.push(0x45); pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x28]);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.push(64); pkt.push(6);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&[192, 168, 1, 100]);
    pkt.extend_from_slice(&[10, 0, 0, 1]);
    pkt.extend_from_slice(&[0x1F, 0x90]);
    pkt.extend_from_slice(&[0x00, 0x50]);
    pkt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    pkt
}

/// Ethernet + IPv6 + ICMPv6 Echo Request (tip 128) test cercevesi.
fn build_test_ipv6_icmpv6() -> Vec<u8> {
    let icmp = [128u8, 0, 0, 0, 0, 1, 0, 1];

    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0xAA; 6]);
    pkt.extend_from_slice(&[0xBB; 6]);
    pkt.extend_from_slice(&[0x86, 0xDD]); // IPv6
    pkt.push(0x60); // Version = 6
    pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // Traffic class + flow label
    pkt.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    pkt.push(58); // Next Header = ICMPv6
    pkt.push(64); // Hop limit
    pkt.extend_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    pkt.extend_from_slice(&"2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    pkt.extend_from_slice(&icmp);
    pkt
}

/// Ayni kaynak IP'yi farkli MAC ile duyuran ARP yaniti test cercevesi.
fn build_test_arp(sender_mac: [u8; 6]) -> Vec<u8> {
    let sender_ip = [192, 168, 1, 50];
    let target_ip = [192, 168, 1, 1];

    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0xFF; 6]); // Broadcast hedef MAC
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&[0x08, 0x06]); // ARP
    pkt.extend_from_slice(&1u16.to_be_bytes()); // htype = Ethernet
    pkt.extend_from_slice(&0x0800u16.to_be_bytes()); // ptype = IPv4
    pkt.push(6); // hlen
    pkt.push(4); // plen
    pkt.extend_from_slice(&2u16.to_be_bytes()); // operation = reply
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&sender_ip);
    pkt.extend_from_slice(&[0x00; 6]); // Hedef MAC
    pkt.extend_from_slice(&target_ip);
    pkt
}

/// Ethernet + IPv6 + ICMPv6 Neighbor Advertisement (tip 136) test cercevesi.
fn build_test_ipv6_na(target_mac: [u8; 6]) -> Vec<u8> {
    let mut na = vec![0u8; 32];
    na[0] = 136; // Neighbor Advertisement
    na[4] = 0x60; // Solicited + Override
    na[8] = 0xfe;
    na[9] = 0x80;
    na[23] = 0x01; // Target IP: fe80::1
    na[24] = 2;    // Option: Target Link-Layer Address
    na[25] = 1;    // Length: 8 bayt
    na[26..32].copy_from_slice(&target_mac);

    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(&target_mac);
    pkt.extend_from_slice(&[0x86, 0xDD]); // IPv6
    pkt.push(0x60);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&(na.len() as u16).to_be_bytes());
    pkt.push(58); // Next Header = ICMPv6
    pkt.push(255); // Hop limit (ND standardi)
    pkt.extend_from_slice(&"fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    pkt.extend_from_slice(&"ff02::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    pkt.extend_from_slice(&na);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_requires_admin_privileges() {
        assert!(requires_admin_privileges(true, false));
        assert!(!requires_admin_privileges(true, true));
        assert!(!requires_admin_privileges(false, false));
        assert!(!requires_admin_privileges(false, true));
    }
}

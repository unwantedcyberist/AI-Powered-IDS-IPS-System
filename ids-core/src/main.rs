mod config;
mod ips;
mod logs;
mod parser;
mod rules;
mod sniffer;

use std::env;
use std::process;

struct CliOptions {
    mode: CliMode,
    config_path: Option<String>,
}

enum CliMode {
    List,
    Interface(usize),
    Test,
    Help,
}

fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let mut mode: Option<CliMode> = None;
    let mut config_path: Option<String> = None;
    let mut i = 1;

    while i < args.len() {
        match args[i].as_str() {
            "--list" | "-l" => mode = Some(CliMode::List),
            "--test" | "-t" => mode = Some(CliMode::Test),
            "--help" | "-h" => mode = Some(CliMode::Help),
            "--interface" | "-i" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "Kullanim: ids_core -i <arayuz_numarasi>".to_string())?;
                let idx = val
                    .parse::<usize>()
                    .map_err(|_| format!("Gecersiz arayuz numarasi: {}", val))?;
                mode = Some(CliMode::Interface(idx));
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
    })
}

fn print_help() {
    println!();
    println!("IDS - Ag Saldiri Tespit Sistemi");
    println!("================================");
    println!();
    println!("Kullanim:");
    println!("  cargo run -- --list                    Ag arayuzlerini listele");
    println!("  cargo run -- -i <arayuz_no>            Belirtilen arayuzde dinle");
    println!("  cargo run -- -i <no> -c <config.toml>  Ozel yapilandirma ile dinle");
    println!("  cargo run -- --test                    Sahte paketlerle test et");
    println!();
    println!("Veya dogrudan exe ile:");
    println!("  .\\target\\debug\\ids_core.exe -i 3");
    println!();
}

fn main() {
    logs::info("========================================");
    logs::info("   IDS - Ag Saldiri Tespit Sistemi");
    logs::info("========================================");

    let args: Vec<String> = env::args().collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(err) => {
            logs::warn(&err);
            print_help();
            process::exit(1);
        }
    };

    let cfg_path = config::IdsConfig::resolve_path(opts.config_path.as_deref());

    match opts.mode {
        CliMode::List => sniffer::list_interfaces(),
        CliMode::Interface(index) => {
            let Some(device) = sniffer::get_interface(index) else {
                logs::warn(&format!(
                    "Gecersiz arayuz numarasi ({})! Once --list ile kontrol et.",
                    index
                ));
                process::exit(1);
            };

            let cfg = config::IdsConfig::load_or_default(&cfg_path);
            let mut engine = rules::RuleEngine::from_config(&cfg);
            if let Err(err) = sniffer::start_capture(device, &mut engine) {
                logs::alert(&err);
                process::exit(1);
            }
        }
        CliMode::Test => {
            run_tests(&cfg_path);
        }
        CliMode::Help => print_help(),
    }
}

fn run_tests(cfg_path: &std::path::Path) {
    logs::info("Test modu baslatiliyor...");

    let mut engine = rules::RuleEngine::new();

    // Test 1: Normal trafik
    logs::info("--- Test 1: Normal HTTP trafigi ---");
    let normal = parser::Packet {
        src_ip: std::net::Ipv4Addr::new(192, 168, 1, 10),
        dst_ip: std::net::Ipv4Addr::new(93, 184, 216, 34),
        protocol: parser::Protocol::TCP,
        src_port: Some(54321),
        dst_port: Some(80),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        payload_len: 128,
    };
    check_and_log(&mut engine, &normal);

    // Test 2: Zararlı port
    logs::info("--- Test 2: Zararli port (4444) ---");
    let evil = parser::Packet {
        src_ip: std::net::Ipv4Addr::new(10, 0, 0, 55),
        dst_ip: std::net::Ipv4Addr::new(192, 168, 1, 1),
        protocol: parser::Protocol::TCP,
        src_port: Some(12345),
        dst_port: Some(4444),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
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
    let scan_ip = std::net::Ipv4Addr::new(192, 168, 1, 150);
    let mut scan_alarm_triggered = false;
    for port in 10001..=10011 {
        let scan_pkt = parser::Packet {
            src_ip: scan_ip,
            dst_ip: std::net::Ipv4Addr::new(192, 168, 1, 1),
            protocol: parser::Protocol::TCP,
            src_port: Some(45000),
            dst_port: Some(port),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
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
    let flood_ip = std::net::Ipv4Addr::new(192, 168, 1, 200);
    let mut flood_alarm_triggered = false;
    for _ in 0..60 {
        let icmp_pkt = parser::Packet {
            src_ip: flood_ip,
            dst_ip: std::net::Ipv4Addr::new(192, 168, 1, 1),
            protocol: parser::Protocol::ICMP,
            src_port: None,
            dst_port: None,
            tcp_flags: None,
            icmp_type: Some(8),  // Echo Request
            icmp_code: Some(0),
            payload_len: 64,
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
    let syn_ip = std::net::Ipv4Addr::new(192, 168, 1, 250);
    let mut syn_alarm_triggered = false;
    for _ in 0..15 {
        let syn_pkt = parser::Packet {
            src_ip: syn_ip,
            dst_ip: std::net::Ipv4Addr::new(192, 168, 1, 1),
            protocol: parser::Protocol::TCP,
            src_port: Some(50000),
            dst_port: Some(80),
            tcp_flags: Some(parser::TcpFlags {
                syn: true, ack: false, fin: false,
                rst: false, psh: false, urg: false,
            }),
            icmp_type: None,
            icmp_code: None,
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
        src_ip: std::net::Ipv4Addr::new(8, 8, 8, 8),
        dst_ip: std::net::Ipv4Addr::new(192, 168, 1, 10),
        protocol: parser::Protocol::TCP,
        src_port: Some(53),
        dst_port: Some(4444),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        payload_len: 0,
    };
    let custom_ip = std::net::Ipv4Addr::new(192, 168, 1, 222);
    wl_engine.add_whitelist(custom_ip);
    let custom_pkt = parser::Packet {
        src_ip: custom_ip,
        dst_ip: std::net::Ipv4Addr::new(192, 168, 1, 1),
        protocol: parser::Protocol::TCP,
        src_port: Some(40000),
        dst_port: Some(4444),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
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
    let mut cfg_engine = rules::RuleEngine::from_config(&cfg);
    let cfg_test_pkt = parser::Packet {
        src_ip: std::net::Ipv4Addr::new(10, 0, 0, 99),
        dst_ip: std::net::Ipv4Addr::new(192, 168, 1, 1),
        protocol: parser::Protocol::TCP,
        src_port: Some(41234),
        dst_port: Some(31337),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        payload_len: 0,
    };
    if check_and_log(&mut cfg_engine, &cfg_test_pkt) {
        logs::alert(">> Test 8 Sonucu: config.toml ile yapilandirma basarili (Alarm verildi).");
    } else {
        logs::warn(">> Test 8 Sonucu: config.toml yapilandirmasi beklenen alarmi vermedi!");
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

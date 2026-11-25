mod logs;
mod parser;
mod rules;
mod sniffer;

use std::env;

fn main() {
    logs::info("========================================");
    logs::info("   IDS - Ag Saldiri Tespit Sistemi");
    logs::info("========================================");

    let args: Vec<String> = env::args().collect();

    match args.get(1).map(|s| s.as_str()) {
        // Arayüzleri listele
        Some("--list") | Some("-l") => {
            sniffer::list_interfaces();
        }

        // Belirtilen arayüzde dinleme başlat
        Some("--interface") | Some("-i") => {
            let index: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .expect("Kullanim: ids_core -i <arayuz_numarasi>\nOnce 'ids_core --list' ile arayuzleri listele.");

            let device = sniffer::get_interface(index)
                .expect("Gecersiz arayuz numarasi! Once --list ile kontrol et.");

            let mut engine = rules::RuleEngine::new();
            sniffer::start_capture(device, &mut engine);
        }

        // Test modu (sahte paketlerle)
        Some("--test") | Some("-t") => {
            run_tests();
        }

        // Yardım
        _ => {
            println!();
            println!("IDS - Ag Saldiri Tespit Sistemi");
            println!("================================");
            println!();
            println!("Kullanim:");
            println!("  cargo run -- --list              Ag arayuzlerini listele");
            println!("  cargo run -- -i <arayuz_no>      Belirtilen arayuzde dinle");
            println!("  cargo run -- --test              Sahte paketlerle test et");
            println!();
            println!("Veya doğrudan exe ile:");
            println!("  .\\target\\debug\\ids_core.exe -i 3");
            println!();
        }
    }
}

fn run_tests() {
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

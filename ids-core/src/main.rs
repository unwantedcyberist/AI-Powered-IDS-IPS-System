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
            println!("  ids_core --list              Ag arayuzlerini listele");
            println!("  ids_core --interface <no>     Belirtilen arayuzde dinle");
            println!("  ids_core --test               Sahte paketlerle test et");
            println!();
            println!("Ornekler:");
            println!("  ids_core --list");
            println!("  ids_core -i 0");
            println!("  ids_core --test");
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

    logs::info("Testler tamamlandi.");
}

fn check_and_log(engine: &mut rules::RuleEngine, packet: &parser::Packet) {
    match engine.evaluate(packet) {
        Some(rule_match) => match rule_match.severity {
            rules::Severity::Alert => logs::alert(&format!("{}", rule_match)),
            rules::Severity::Warn => logs::warn(&format!("{}", rule_match)),
            rules::Severity::Info => logs::info(&format!("{}", rule_match)),
        },
        None => logs::info(&format!("Temiz trafik: {}", packet)),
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

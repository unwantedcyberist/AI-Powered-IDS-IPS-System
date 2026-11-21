mod logs;
mod parser;
mod rules;

use parser::{Packet, Protocol};
use rules::RuleEngine;
use std::net::Ipv4Addr;

fn main() {
    logs::info("IDS sistemi baslatiliyor...");
    logs::info("Log modulu hazir.");
    logs::info("Parser modulu hazir.");
    logs::info("Rules modulu yukleniyor...");

    let mut engine = RuleEngine::new();

    // ─── Test 1: Normal trafik (alarm yok) ───
    logs::info("--- Test 1: Normal HTTP trafigi ---");
    let normal_pkt = Packet {
        src_ip: Ipv4Addr::new(192, 168, 1, 10),
        dst_ip: Ipv4Addr::new(93, 184, 216, 34),
        protocol: Protocol::TCP,
        src_port: Some(54321),
        dst_port: Some(80),
        payload_len: 128,
    };
    check_and_log(&mut engine, &normal_pkt);

    // ─── Test 2: Zararlı port (Metasploit 4444) ───
    logs::info("--- Test 2: Zararli port tespiti ---");
    let evil_pkt = Packet {
        src_ip: Ipv4Addr::new(10, 0, 0, 55),
        dst_ip: Ipv4Addr::new(192, 168, 1, 1),
        protocol: Protocol::TCP,
        src_port: Some(12345),
        dst_port: Some(4444),
        payload_len: 64,
    };
    check_and_log(&mut engine, &evil_pkt);

    // ─── Test 3: Parser ile sahte paket ───
    logs::info("--- Test 3: Parser + Rules entegrasyonu ---");
    let raw = build_test_packet();
    match parser::parse_ethernet(&raw) {
        Ok(pkt) => {
            logs::info(&format!("Parse OK: {}", pkt));
            check_and_log(&mut engine, &pkt);
        }
        Err(e) => logs::alert(&format!("Parse hatasi: {}", e)),
    }

    logs::info("Tum moduller hazir. Sniffer modulu bekleniyor...");
}

fn check_and_log(engine: &mut RuleEngine, packet: &Packet) {
    match engine.evaluate(packet) {
        Some(rule_match) => {
            match rule_match.severity {
                rules::Severity::Alert => logs::alert(&format!("{}", rule_match)),
                rules::Severity::Warn => logs::warn(&format!("{}", rule_match)),
                rules::Severity::Info => logs::info(&format!("{}", rule_match)),
            }
        }
        None => {
            logs::info(&format!("Temiz trafik: {}", packet));
        }
    }
}

fn build_test_packet() -> Vec<u8> {
    let mut pkt = Vec::new();

    // Ethernet (14 bayt)
    pkt.extend_from_slice(&[0xAA; 6]);
    pkt.extend_from_slice(&[0xBB; 6]);
    pkt.extend_from_slice(&[0x08, 0x00]);

    // IPv4 (20 bayt)
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x28]);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.push(64);
    pkt.push(6);    // TCP
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&[192, 168, 1, 100]);
    pkt.extend_from_slice(&[10, 0, 0, 1]);

    // TCP portları
    pkt.extend_from_slice(&[0x1F, 0x90]); // 8080
    pkt.extend_from_slice(&[0x00, 0x50]); // 80

    // Payload
    pkt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    pkt
}

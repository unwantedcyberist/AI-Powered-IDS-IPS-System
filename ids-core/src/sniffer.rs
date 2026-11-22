use pcap::{Capture, Device};
use crate::parser;
use crate::rules::RuleEngine;
use crate::logs;

/// Sistemdeki tüm ağ arayüzlerini listele
pub fn list_interfaces() {
    let devices = Device::list().expect("Ag arayuzleri alinamadi (Npcap kurulu mu?)");

    if devices.is_empty() {
        logs::warn("Hic ag arayuzu bulunamadi!");
        return;
    }

    logs::info(&format!("{} adet ag arayuzu bulundu:", devices.len()));
    for (i, dev) in devices.iter().enumerate() {
        let desc = dev.desc.as_deref().unwrap_or("Aciklama yok");
        logs::info(&format!("  [{}] {} - {}", i, dev.name, desc));
    }
}

/// İndeks numarasına göre arayüz seç
pub fn get_interface(index: usize) -> Option<Device> {
    let devices = Device::list().ok()?;
    devices.into_iter().nth(index)
}

/// Seçilen arayüzde paket yakalamaya başla
pub fn start_capture(device: Device, engine: &mut RuleEngine) {
    // Ctrl+C basıldığında temiz ve hatasız kapanması için dinleyici ekle
    let _ = ctrlc::set_handler(|| {
        println!();
        logs::info("Ctrl+C algilandi. Program temiz bir sekilde kapatildi.");
        std::process::exit(0);
    });

    logs::info(&format!(
        "Dinleme baslatiliyor: {} ({})",
        device.name,
        device.desc.as_deref().unwrap_or("?")
    ));

    let mut cap = Capture::from_device(device)
        .expect("Arayuz acilamadi")
        .promisc(true)          // Tüm trafiği yakala (promiscuous mode)
        .snaplen(65535)         // Maksimum paket boyutu
        .timeout(1000)          // 1 saniye okuma timeout'u
        .open()
        .expect("Paket yakalama baslatilamadi (Yonetici olarak calistir!)");

    logs::info("Paket yakalama aktif. Durdurmak icin Ctrl+C bas.");
    logs::info("─────────────────────────────────────────────────");

    let mut packet_count: u64 = 0;
    let mut alert_count: u64 = 0;

    loop {
        match cap.next_packet() {
            Ok(packet) => {
                packet_count += 1;

                // Ham veriyi parser ile çöz
                match parser::parse_ethernet(packet.data) {
                    Ok(parsed) => {
                        // Çözülen paketi kural motoruna gönder
                        if let Some(rule_match) = engine.evaluate(&parsed).alarm() {
                            alert_count += 1;
                            match rule_match.severity {
                                crate::rules::Severity::Alert => {
                                    logs::alert(&format!("{}", rule_match));
                                }
                                crate::rules::Severity::Warn => {
                                    logs::warn(&format!("{}", rule_match));
                                }
                                crate::rules::Severity::Info => {
                                    logs::info(&format!("{}", rule_match));
                                }
                            }
                        }

                        // Her 100 pakette durum bilgisi
                        if packet_count % 100 == 0 {
                            logs::info(&format!(
                                "Durum: {} paket islendi, {} alarm uretildi",
                                packet_count, alert_count
                            ));
                        }
                    }
                    Err(_) => {
                        // IPv4 olmayan paketleri (ARP, IPv6 vb.) sessizce atla
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // Timeout — paket yok, döngüye devam
                continue;
            }
            Err(e) => {
                logs::alert(&format!("Paket okuma hatasi: {}", e));
                break;
            }
        }
    }
}

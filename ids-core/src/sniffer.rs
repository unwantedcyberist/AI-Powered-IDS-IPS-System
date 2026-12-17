use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use pcap::{Capture, Device};
use crate::action_server::RemoteAction;
use crate::ips::IpsEngine;
use crate::logs;
use crate::notify::NotifyWorker;
use crate::parser;
use crate::rules::RuleEngine;

/// Sistemdeki tüm ağ arayüzlerini listele
pub fn list_interfaces() {
    let devices = match Device::list() {
        Ok(d) => d,
        Err(e) => {
            logs::alert(&format!(
                "Ag arayuzleri alinamadi (Npcap kurulu mu?): {}",
                e
            ));
            return;
        }
    };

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

/// İsimle arayüz seç (büyük/küçük harf duyarsız tam eşleşme).
pub fn get_interface_by_name(name: &str) -> Option<Device> {
    let devices = Device::list().ok()?;
    devices
        .into_iter()
        .find(|dev| dev.name.eq_ignore_ascii_case(name))
}

/// İndeks ("3") veya arayüz adı ile seç.
pub fn resolve_interface(spec: &str) -> Option<Device> {
    let spec = spec.trim();
    if let Ok(index) = spec.parse::<usize>() {
        get_interface(index)
    } else {
        get_interface_by_name(spec)
    }
}

/// Seçilen arayüzde paket yakalamaya başla
pub fn start_capture(
    device: Device,
    engine: &mut RuleEngine,
    ips: &mut IpsEngine,
    filter: Option<&str>,
    notify: &NotifyWorker,
    action_rx: Option<&mpsc::Receiver<RemoteAction>>,
    running: Arc<AtomicBool>,
) -> Result<(), String> {
    let r = Arc::clone(&running);

    if let Err(e) = ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
    }) {
        logs::warn(&format!("Ctrl+C dinleyicisi kurulamadi: {}", e));
    }

    logs::info(&format!(
        "Dinleme baslatiliyor: {} ({})",
        device.name,
        device.desc.as_deref().unwrap_or("?")
    ));

    let cap_inactive = Capture::from_device(device)
        .map_err(|e| format!("Arayuz acilamadi: {}", e))?;

    let mut cap = cap_inactive
        .promisc(true)          // Tüm trafiği yakala (promiscuous mode)
        .snaplen(65535)         // Maksimum paket boyutu
        .timeout(1000)          // 1 saniye okuma timeout'u
        .open()
        .map_err(|e| format!("Paket yakalama baslatilamadi (Yonetici olarak calistir!): {}", e))?;

    // İsteğe bağlı BPF filtresi (ör. "tcp or icmp").
    if let Some(expr) = filter {
        cap.filter(expr, true)
            .map_err(|e| format!("BPF filtresi uygulanamadi ({}): {}", expr, e))?;
        logs::info(&format!("BPF filtresi aktif: {}", expr));
    }

    logs::info("Paket yakalama aktif. Durdurmak icin Ctrl+C bas.");
    logs::info("─────────────────────────────────────────────────");

    let mut packet_count: u64 = 0;
    let mut alert_count: u64 = 0;
    let mut parse_error_count: u64 = 0;
    let tick_interval = Duration::from_secs(1);
    let mut last_tick = Instant::now();

    while running.load(Ordering::SeqCst) {
        // Mail/uzaktan aksiyon uzerinden gelen komutlari uygula
        if let Some(rx) = action_rx {
            while let Ok(action) = rx.try_recv() {
                match ips.apply_remote_block(action.ip, action.duration, &action.label) {
                    Ok(rec) => logs::warn(&format!(
                        "Uzaktan IPS aksiyonu uygulandi (dry-run={}): {}",
                        rec.dry_run, rec
                    )),
                    Err(e) => logs::warn(&format!("Uzaktan IPS aksiyonu basarisiz: {}", e)),
                }
            }
        }

        // Süresi dolan engelleri en fazla saniyede bir temizle
        if last_tick.elapsed() >= tick_interval {
            ips.tick();
            last_tick = Instant::now();
        }

        match cap.next_packet() {
            Ok(packet) => {
                packet_count += 1;

                // Ham veriyi parser ile çöz
                match parser::parse_packet(packet.data) {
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

                            // Alarm sonrasi kaynak IP'yi IPS'e bildir; yalnizca
                            // min_block_severity ve uzerindeki alarmlar engellenir.
                            ips.handle_alarm(&parsed, &rule_match.rule_name, rule_match.severity);
                            notify.notify(&rule_match);
                        }
                    }
                    Err(_) => parse_error_count += 1,
                }

                // Her 100 pakette durum bilgisi
                if packet_count.is_multiple_of(100) {
                    logs::info(&format!(
                        "Durum: {} paket islendi, {} alarm, {} cozulemeyen paket",
                        packet_count, alert_count, parse_error_count
                    ));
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

    println!();

    // Yakalama istatistikleri (düşen paketler dahil)
    if let Ok(stats) = cap.stats() {
        logs::info(&format!(
            "pcap istatistik: alinan={} dusen={} arayuz_dusen={}",
            stats.received, stats.dropped, stats.if_dropped
        ));
    }

    // Kapanista gercek firewall kurallarini temizle.
    ips.shutdown();
    logs::info(&format!(
        "Dinleme durduruldu. Ozet: {} paket, {} alarm, {} cozulemeyen paket.",
        packet_count, alert_count, parse_error_count
    ));
    Ok(())
}

# Durum

## Yapılanlar
- **IPS entegrasyonu**: `main.rs` → `IpsEngine::from_config`; `sniffer::start_capture` alarm sonrası `handle_alarm`, döngüde en fazla 1 sn'de bir `tick` (dry-run).
- **Config doğrulaması**: `ThresholdConfig::is_valid` + `IdsConfig::validate`; `threshold`/`window_secs` sıfırsa alan bazında varsayılana çekilir, uyarı loglanır (`load_or_default`).
- **IPS alan doğrulaması**: `max_blocked_ips = 0` → varsayılana çekilir; `enabled` iken `block_duration_secs = 0` uyarı verir.
- **CIDR beyaz liste**: `cidr.rs` (`Ipv4Cidr` + `IpMatcher`); `whitelist`, `local_ips`, `gateway`, `dns_servers` hem tek IP hem `a.b.c.d/prefix` kabul eder.
- **Tek noktadan doğrulama**: IP/CIDR listeleri `validate()` içinde kontrol edilir (geçersiz girdi ve `/0` uyarısı bir kez loglanır; motorlar sessizce atlar).
- **Log/temizlik**: `BlockRecord` için `Display` + yukarı yuvarlanan `remaining_secs`; `ips.rs` dead-code uyarıları kaldırıldı (check temiz).
- **Test modu**: Test 10 (config doğrulama), Test 11 (CIDR beyaz liste).
- **Testler**: 46 birim testi + `--test` Test 1-11 geçiyor; `cargo check` uyarısız.

## Bilinen riskler / sıradaki
- 8443/5555 portları yanlış pozitif üretebilir.
- Gerçek firewall engellemesi henüz yok; `dry_run = true` kalacak.
- Sıradaki: gerçek engelleme katmanı (Windows Firewall) veya yanlış pozitif azaltma.

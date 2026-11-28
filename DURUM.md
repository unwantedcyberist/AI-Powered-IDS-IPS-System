# Durum

## Yapılanlar
- **IPS entegrasyonu**: `main.rs` → `IpsEngine::with_firewall`; `sniffer::start_capture` alarm sonrası `handle_alarm`, döngüde en fazla 1 sn'de bir `tick`, kapanışta `shutdown`.
- **`min_block_severity`**: `[ips]` altında `alert` (varsayılan) / `warn` / `info`. IPS yalnızca bu seviye ve üzerindeki alarmları engeller. Varsayılanda `PORT_SCAN` (WARN) engellenmez; `ICMP_FLOOD`, `SYN_FLOOD` ve zararlı port (ALERT) engellenir.
- **Firewall trait'i**: `firewall.rs` → `Firewall` (`block`, `unblock`, `unblock_all`, `is_real`); `DryRunFirewall` ve `NetshFirewall`.
- **Güvenlik kapısı**: Gerçek kural yalnızca `--enforce` bayrağı **ve** `ips.dry_run = false` iken yazılır; aksi halde dry-run. Kural adları zorunlu `IDS_BLOCK_<ip>` önekli.
- **Temizlik**: Süresi dolan engel `unblock`, Ctrl+C/kapanış `unblock_all` ile kaldırılır.
- **Config doğrulaması**: `ThresholdConfig::is_valid` + `IdsConfig::validate`; `threshold`/`window_secs` sıfırsa alan bazında varsayılana çekilir, uyarı loglanır (`load_or_default`).
- **IPS alan doğrulaması**: `max_blocked_ips = 0` → varsayılana çekilir; `enabled` iken `block_duration_secs = 0` uyarı verir.
- **CIDR beyaz liste**: `cidr.rs` (`Ipv4Cidr` + `IpMatcher`); `whitelist`, `local_ips`, `gateway`, `dns_servers` hem tek IP hem `a.b.c.d/prefix` kabul eder.
- **Tek noktadan doğrulama**: IP/CIDR listeleri `validate()` içinde kontrol edilir (geçersiz girdi ve `/0` uyarısı bir kez loglanır; motorlar sessizce atlar).
- **Log/temizlik**: `BlockRecord` için `Display` + yukarı yuvarlanan `remaining_secs`.
- **Test modu**: Test 9 (IPS + severity), Test 10 (config doğrulama), Test 11 (CIDR beyaz liste), Test 12 (port severity), Test 13 (firewall öneki + `--enforce` kapısı).
- **Yanlış pozitif azaltma**: `dangerous_ports` port bazında `severity` alır (`alert`/`warn`/`info`, varsayılan `alert`); 5555 ve 8443 varsayılan olarak `warn`.
- **Testler**: 58 birim testi + `--test` Test 1-13 geçiyor; `cargo check` uyarısız.

## Bilinen riskler / sıradaki
- Kali'den dry-run saldırı testi dokümanı henüz yazılmadı (Kali IP/arayüzü yer tutucu olacak).
- `NetshFirewall` yönetici yetkisi ister; `--enforce` ile çalıştırılmadan önce test ağında denenmeli.
- Uygulama çökerse `IDS_BLOCK_*` kuralları kalabilir; elle temizlik: `netsh advfirewall firewall delete rule name=IDS_BLOCK_<ip>`.
- Sıradaki: Kali test dokümanı, sonra gerçek `--enforce` denemesi.

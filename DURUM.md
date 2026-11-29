# Durum

## Yapılanlar
- **IPS entegrasyonu**: `main.rs` → `IpsEngine::with_firewall`; `sniffer::start_capture` alarm sonrası `handle_alarm`, döngüde en fazla 1 sn'de bir `tick`, kapanışta `shutdown`.
- **`min_block_severity`**: `[ips]` altında `alert` (varsayılan) / `warn` / `info`. IPS yalnızca bu seviye ve üzerindeki alarmları engeller. Varsayılanda `PORT_SCAN` (WARN) engellenmez; `ICMP_FLOOD`, `SYN_FLOOD` ve zararlı port (ALERT) engellenir.
- **Firewall trait'i**: `firewall.rs` → `Firewall` (`block`, `unblock`, `unblock_all`, `cleanup_stale`, `is_real`); `DryRunFirewall` ve `NetshFirewall`.
- **Güvenlik kapısı**: Gerçek kural yalnızca `--enforce` bayrağı **ve** `ips.dry_run = false` iken yazılır; aksi halde dry-run. Kural adları zorunlu `IDS_BLOCK_<ip>` önekli.
- **Yetim kural temizliği**: Gerçek modda başlangıçta `netsh ... show rule name=all` çıktısından `IDS_BLOCK_*` adları toplanıp silinir; ayrıştırma dilden bağımsızdır ve yalnızca güvenli karakterli adlar kabul edilir.
- **Temizlik**: Süresi dolan engel `unblock`, Ctrl+C/kapanış `unblock_all` ile kaldırılır.
- **Config doğrulaması**: `ThresholdConfig::is_valid` + `IdsConfig::validate`; `threshold`/`window_secs` sıfırsa alan bazında varsayılana çekilir, uyarı loglanır (`load_or_default`).
- **IPS alan doğrulaması**: `max_blocked_ips = 0` → varsayılana çekilir; `enabled` iken `block_duration_secs = 0` uyarı verir.
- **CIDR beyaz liste**: `cidr.rs` (`Ipv4Cidr` + `IpMatcher`); `whitelist`, `local_ips`, `gateway`, `dns_servers` hem tek IP hem `a.b.c.d/prefix` kabul eder.
- **Tek noktadan doğrulama**: IP/CIDR listeleri `validate()` içinde kontrol edilir (geçersiz girdi ve `/0` uyarısı bir kez loglanır; motorlar sessizce atlar).
- **Log/temizlik**: `BlockRecord` için `Display` + yukarı yuvarlanan `remaining_secs`.
- **Test modu**: Test 9 (IPS + severity), Test 10 (config doğrulama), Test 11 (CIDR beyaz liste), Test 12 (port severity), Test 13 (firewall öneki + `--enforce` kapısı).
- **Yanlış pozitif azaltma**: `dangerous_ports` port bazında `severity` alır (`alert`/`warn`/`info`, varsayılan `alert`); 5555 ve 8443 varsayılan olarak `warn`.
- **Parser sertleştirme**: 802.1Q/QinQ VLAN etiketleri, ilk olmayan IPv4 fragmentlerde port/bayrak okumama, IPv4 `total length` ile Ethernet padding'ini dışlama.
- **Kural doğruluğu**: Port tarama yalnızca ACK'siz bağlantı denemelerini sayar; ICMP flood yalnızca Echo Request (tip 8).
- **Dayanıklılık**: `FloodTracker`, `PortScanTracker` ve cooldown tablosu 100.000 kayıtla sınırlı (spoof edilen IP'lerle bellek şişmesi engellenir).
- **Config sertleştirme**: Tüm struct'larda `deny_unknown_fields` (yazım hatası artık hata verir); `cooldown_secs = 0` uyarısı; gönderilen `config.toml` için parse + doğrulama testi.
- **CLI**: `--version`, `--check-config`, `--filter <bpf>`, arayüzü indeks veya isimle seçme; yardım metni güncel.
- **Gözlemlenebilirlik**: Çözülemeyen paket sayacı, `pcap istatistik` (alınan/düşen) satırı, 10 MB üzerinde zaman damgalı log rotation.
- **Dokümantasyon**: `README.md` (kurulum, kullanım, config referansı, sınırlar) ve `docs/kali-test.md` (Kali dry-run + `--enforce` testi, yer tutuculu).
- **Testler**: 73 birim testi + `--test` Test 1-13 geçiyor; `cargo check` uyarısız.

## Bilinen riskler / sıradaki
- Gerçek `--enforce` denemesi henüz yapılmadı; `NetshFirewall` yönetici ister ve test ağında denenmeli.
- Yalnızca IPv4: IPv6 ve ARP tespiti yok. Firewall kuralı yalnızca gelen trafiği engeller (`dir=in`).
- Kaynak IP sahteleme engellemeyi atlatabilir; `max_blocked_ips` yüksekse çok sayıda `netsh` çağrısı yakalamayı yavaşlatır.
- Yakalama tek iş parçacığında; log rotation eski dosyaları silmez (elle temizlik).
- Sıradaki: gerçek `--enforce` denemesi, IPv6/ARP desteği, çift yönlü engelleme, alarm hız sınırı / TTL tabanlı spoofing kontrolü.

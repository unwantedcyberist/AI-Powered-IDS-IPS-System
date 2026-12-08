# Durum

## Yapılanlar
- **IPS entegrasyonu**: `main.rs` → `IpsEngine::with_firewall`; `sniffer::start_capture` alarm sonrası `handle_alarm`, döngüde en fazla 1 sn'de bir `tick`, kapanışta `shutdown`.
- **IPv6 / ARP desteği**: `parser.rs` IPv6 (uzantı başlıkları: hop-by-hop, routing, fragment, dest-options, AH), ICMPv6 (tip 128 echo) ve Ethernet/IPv4 ARP çözümlemesi yapar; `Packet` artık `IpAddr` ve isteğe bağlı `ArpInfo` taşır.
- **ARP sahteleme tespiti**: `rules.rs` → `ArpTracker`; aynı kaynak IP 60 sn içinde farklı MAC ile görülürse `ARP_SPOOF` (WARN) alarmı üretilir. L2 katmanı olduğu için IPS bu alarmda firewall engeli uygulamaz.
- **IPv6 ND çözümleme ve sahteleme tespiti**: `parser.rs` → `NdInfo` / `parse_nd` (RFC 4861 RS/RA/NS/NA/Redirect); `rules.rs` → `NdTracker` ile NS/NA paketlerinde aynı IPv6 adresi 60 sn içinde farklı MAC ile görülürse `ND_SPOOF` (WARN) alarmı üretilir.
- **Log yolu ve alarm hız sınırı**: `config.rs` → `log_path` ve `alarm_rate_limit` (varsayılan `0` = sınırsız); `logs.rs` → `set_log_path` ve güvenli log rotation; hız sınırı yalnızca kural eşleşmelerinde uygulanır.
- **IPv6 CIDR**: `cidr.rs` → `Ipv6Cidr` + `IpCidr`; beyaz liste, `local_ips`, `gateway`, `dns_servers` hem IPv4 hem IPv6 tam IP/CIDR kabul eder.
- **Çift yönlü engelleme**: `firewall.rs` her IP için `dir=in` (`IDS_BLOCK_<ip>`) ve `dir=out` (`IDS_BLOCK_<ip>_out`) kuralı yazar; giden kural başarısız olursa gelen kural geri alınır.
- **`min_block_severity`**: `[ips]` altında `alert` (varsayılan) / `warn` / `info`. IPS yalnızca bu seviye ve üzerindeki alarmları engeller. Varsayılanda `PORT_SCAN` (WARN) engellenmez; `ICMP_FLOOD`, `SYN_FLOOD` ve zararlı port (ALERT) engellenir.
- **Firewall trait'i**: `firewall.rs` → `Firewall` (`block`, `unblock`, `unblock_all`, `cleanup_stale`, `is_real`); `DryRunFirewall` ve `NetshFirewall`.
- **Güvenlik kapısı**: Gerçek kural yalnızca `--enforce` bayrağı **ve** `ips.dry_run = false` iken yazılır; aksi halde dry-run. Kural adları zorunlu `IDS_BLOCK_<ip>` önekli.
- **Yetim kural temizliği**: Gerçek modda başlangıçta `netsh ... show rule name=all` çıktısından `IDS_BLOCK_*` adları toplanıp silinir; ayrıştırma dilden bağımsızdır ve yalnızca güvenli karakterli adlar kabul edilir.
- **Temizlik**: Süresi dolan engel `unblock`, Ctrl+C/kapanış `unblock_all` ile kaldırılır.
- **Config doğrulaması**: `ThresholdConfig::is_valid` + `IdsConfig::validate`; `threshold`/`window_secs` sıfırsa alan bazında varsayılana çekilir, uyarı loglanır (`load_or_default`).
- **IPS alan doğrulaması**: `max_blocked_ips = 0` → varsayılana çekilir; `enabled` iken `block_duration_secs = 0` uyarı verir.
- **CIDR beyaz liste**: `cidr.rs` (`Ipv4Cidr`, `Ipv6Cidr`, `IpCidr`, `IpMatcher`); `whitelist`, `local_ips`, `gateway`, `dns_servers` hem tek IP hem IPv4/IPv6 `adres/önek` kabul eder.
- **Tek noktadan doğrulama**: IP/CIDR listeleri `validate()` içinde kontrol edilir (geçersiz girdi ve `/0` uyarısı bir kez loglanır; motorlar sessizce atlar).
- **Log/temizlik**: `BlockRecord` için `Display` + yukarı yuvarlanan `remaining_secs`.
- **Test modu**: Test 9 (IPS + severity), Test 10 (config doğrulama), Test 11 (CIDR beyaz liste), Test 12 (port severity), Test 13 (firewall öneki + `--enforce` kapısı), Test 14 (IPv6/ICMPv6 flood + ARP spoof), Test 15 (IPv6 `ND_SPOOF` + `alarm_rate_limit`).
- **Yanlış pozitif azaltma**: `dangerous_ports` port bazında `severity` alır (`alert`/`warn`/`info`, varsayılan `alert`); 5555 ve 8443 varsayılan olarak `warn`.
- **Parser sertleştirme**: 802.1Q/QinQ VLAN etiketleri, IPv6 uzantı başlıkları, IPv4/IPv6 ilk olmayan fragmentlerde port/bayrak okumama, IPv4 `total length` ile Ethernet padding'ini dışlama.
- **Kural doğruluğu**: Port tarama yalnızca ACK'siz bağlantı denemelerini sayar; ICMP flood yalnızca Echo Request (IPv4 tip 8, ICMPv6 tip 128) sayar.
- **Dayanıklılık**: `FloodTracker`, `PortScanTracker`, `ArpTracker`, `NdTracker` ve cooldown tablosu 100.000 kayıtla sınırlı (spoof edilen IP'lerle bellek şişmesi engellenir).
- **Config sertleştirme**: Tüm struct'larda `deny_unknown_fields` (yazım hatası artık hata verir); `cooldown_secs = 0` uyarısı; gönderilen `config.toml` için parse + doğrulama testi.
- **CLI**: `--version`, `--check-config`, `--filter <bpf>`, arayüzü indeks veya isimle seçme; yardım metni güncel.
- **Gözlemlenebilirlik**: Çözülemeyen paket sayacı, `pcap istatistik` (alınan/düşen) satırı, 10 MB üzerinde zaman damgalı log rotation.
- **Dokümantasyon**: `README.md` (kurulum, kullanım, config referansı, sınırlar) ve `docs/kali-test.md` (Kali dry-run + `--enforce` testi, yer tutuculu).
- **Testler**: 99 birim testi + `--test` Test 1-16 geçiyor; `cargo check` ve `cargo clippy` uyarısız.
- **Yeni eklenenler**: `logs.rs` log retention (en fazla 5 eski dosya), `rules.rs` IPv6 RA/Redirect (`ND_RA_SPOOF`, `ND_REDIRECT_SPOOF`) ve TTL spoofing (`IP_SPOOF`), `firewall.rs` `AsyncFirewall` arka plan işleyicisi.

## Bilinen riskler / sıradaki
- Gerçek `--enforce` denemesi henüz yapılmadı; `NetshFirewall` yönetici ister ve test ağında denenmeli.
- ARP ve ND sahtelemesi yalnızca alarm üretir; L2 katmanında aktif savunma (statik ARP, port güvenliği) yoktur.
- IPv6 ND tarafında NS/NA sahtelemesi tespit edilir; ancak sahte Router Advertisement (RA) / Redirect koruması henüz yoktur.
- Kaynak IP sahteleme engellemeyi atlatabilir; `max_blocked_ips` yüksekse çok sayıda `netsh` çağrısı yakalamayı yavaşlatır.
- Yakalama tek iş parçacığında; log rotation eski dosyaları silmez (elle temizlik).
- Sıradaki: gerçek `--enforce` denemesi, IPv6 RA/Redirect koruması, TTL tabanlı spoofing kontrolü.

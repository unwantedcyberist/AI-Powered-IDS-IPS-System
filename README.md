# IDS/IPS — Rust Ağ Saldırı Tespit ve Engelleme Sistemi

Windows üzerinde Npcap ile paket yakalayan, kural motoruyla saldırı tespit eden
ve isteğe bağlı olarak Windows Firewall üzerinden engelleme yapan küçük bir
IDS/IPS. Varsayılan olarak **dry-run** çalışır: hiçbir firewall kuralı yazmaz.

## Özellikler

- Ethernet, 802.1Q/QinQ VLAN, loopback ve ham IPv4/IPv6 paket çözümleme
- IPv6 uzantı başlıkları (hop-by-hop, routing, fragment, dest-options, AH)
- ICMPv6 Echo Request (tip 128) flood tespiti
- ARP ve IPv6 ND (NS/NA) çözümleme ile sahteleme (`ARP_SPOOF`, `ND_SPOOF`) tespiti
- IPv4/IPv6 fragment farkındalığı (ilk olmayan fragmentlerde port okunmaz)
- Kurallar: zararlı port, port tarama, ICMP/ICMPv6 flood, SYN flood, ARP/ND spoof
- Alarm hız sınırı (`alarm_rate_limit`) ve yapılandırılabilir log yolu (`log_path`)
- Port bazlı önem seviyesi (`alert` / `warn` / `info`)
- IPv4/IPv6 tam IP ve CIDR beyaz liste; yerel IP, gateway ve DNS koruması
- Cooldown ile alarm tekrarını bastırma
- IPS: süreli engel, kapasite sınırı, dry-run / gerçek firewall seçimi
- Windows Firewall entegrasyonu (`netsh advfirewall`, `IDS_BLOCK_*` öneki)
- **Çift yönlü engelleme**: her IP için `dir=in` + `dir=out` kuralı
- Konsol + `ids.log` kaydı

## Gereksinimler

- Rust (edition 2024, güncel stable toolchain)
- [Npcap](https://npcap.com/) (WinPcap uyumluluk modu önerilir)
- Paket yakalama ve gerçek engelleme için **yönetici** yetkisi

## Derleme ve Çalıştırma

```powershell
cd ids-core
cargo build
cargo run -- --list                 # arayüzleri listele
cargo run -- -i 3                   # 3 numaralı arayüzde dinle (dry-run)
cargo run -- -i 3 -c config.toml    # özel yapılandırma
cargo run -- -i 3 -f "tcp or icmp"  # BPF filtresi ile dinle
cargo run -- -i "\\Device\\NPF_{...}"  # arayüzü adıyla seç
cargo run -- --check-config         # config.toml'u doğrula
cargo run -- --version              # sürüm
cargo run -- --test                 # sahte paketlerle kendi kendini test et
cargo test                          # birim testleri
```

Gerçek engelleme (dikkat, yönetici gerekir):

```powershell
cargo run -- -i 3 --enforce
```

Gerçek kural yalnızca `--enforce` **ve** `ips.dry_run = false` iken yazılır.

## Linux Servis (`systemd`) Kurulumu

Linux üzerinde bilgisayar açılışında otomatik başlayan, `root` yerine `CAP_NET_RAW` ve `CAP_NET_ADMIN` yetkileriyle **dry-run / IDS modunda** çalışan arka plan servisi için [`deploy/linux/`](deploy/linux/) altındaki dosyalar kullanılabilir.

Gerekli paketler (Debian/Ubuntu):

```bash
sudo apt-get update && sudo apt-get install -y libpcap-dev libcap2-bin
```

Kurulum (arayüz adını parametre olarak verin; mevcut arayüzleri görmek için `ids_core --list`):

```bash
cd ids-core && cargo build --release && cd ..
sudo bash deploy/linux/install.sh eth0
```

Servis yolları ve yönetim:
- **Yapılandırma:** `/etc/ids-core/config.toml` (`log_path = "/var/log/ids-core/ids.log"`)
- **Arayüz parametresi:** `/etc/ids-core/ids-core.env` (`IDS_INTERFACE=eth0`)
- **Loglar:** `/var/log/ids-core/ids.log` ve `journalctl -u ids-core -f`
- **Servis kontrolü:** `sudo systemctl status ids-core` / `sudo systemctl restart ids-core`

## Yapılandırma (`ids-core/config.toml`)

| Anahtar | Açıklama | Varsayılan |
|---------|----------|------------|
| `cooldown_secs` | Aynı IP + kural için alarm bekleme süresi | `30` |
| `log_path` | Log dosyası yolu | `"ids.log"` |
| `alarm_rate_limit` | Saniyede en fazla alarm sayısı (`0` = sınırsız) | `0` |
| `whitelist` | Alarm üretmeyecek kaynak IP/CIDR listesi | DNS + loopback |
| `[ips].enabled` | IPS motoru açık/kapalı | `true` |
| `[ips].dry_run` | Yalnızca logla, firewall'a dokunma | `true` |
| `[ips].block_duration_secs` | Engel süresi | `600` |
| `[ips].max_blocked_ips` | Takip edilecek en fazla engel | `10000` |
| `[ips].min_block_severity` | Engellenecek en düşük seviye (`alert`/`warn`/`info`) | `alert` |
| `[ips].local_ips` | Asla engellenmeyecek kendi IP'leriniz | boş |
| `[ips].gateway` | Asla engellenmeyecek gateway | boş |
| `[ips].dns_servers` | Asla engellenmeyecek DNS sunucuları | boş |
| `[icmp_flood]` | `threshold` + `window_secs` | `50 / 10` |
| `[syn_flood]` | `threshold` + `window_secs` | `100 / 10` |
| `[port_scan]` | `threshold` + `window_secs` | `10 / 10` |
| `[[dangerous_ports]]` | `port`, `description`, `severity` | 4444, 31337, ... |

Bilinmeyen anahtarlar artık **hata** verir; yazım hataları sessizce yutulmaz.
Sıfır eşik/pencere değerleri uyarı ile varsayılana çekilir.

## Mimari

| Dosya | Görev |
|-------|-------|
| `src/main.rs` | CLI, mod seçimi, test senaryoları |
| `src/config.rs` | TOML okuma/doğrulama, varsayılanlar |
| `src/cidr.rs` | IPv4/IPv6 CIDR ve IP eşleştirici |
| `src/parser.rs` | Ethernet/VLAN/loopback/IPv4/IPv6/ARP → `Packet` |
| `src/rules.rs` | `RuleEngine`: tespit, cooldown, beyaz liste, ARP spoof |
| `src/ips.rs` | `IpsEngine`: süreli engel takibi |
| `src/firewall.rs` | `Firewall` trait, dry-run ve `netsh` uygulaması |
| `src/sniffer.rs` | Npcap yakalama döngüsü, Ctrl+C, periyodik `tick` |
| `src/logs.rs` | INFO/WARN/ALERT konsol + dosya kaydı |

Akış: `main` → `config` → `RuleEngine` + `IpsEngine` → `sniffer` →
`parser::parse_packet` → `rules::evaluate` → `logs` → `ips.handle_alarm`.

## Test

- `cargo test`: 93 birim testi (parser, CIDR, config, kurallar, IPS, firewall)
- `cargo run -- --test`: Test 1–15 uçtan uca senaryolar
- Kali ile saldırı testi: [`docs/kali-test.md`](docs/kali-test.md)

## Bilinen sınırlar

- ARP ve IPv6 ND (NS/NA) sahtelemesi yalnızca alarm (`ARP_SPOOF`, `ND_SPOOF`)
  üretir; L2 katmanında aktif savunma yoktur. Sahte Router Advertisement (RA) /
  Redirect koruması henüz yoktur.
- Firewall kuralı hem **gelen** (`dir=in`) hem **giden** (`dir=out`) trafiği
  engeller; her IP için iki kural yazılır.
- Engeller kalıcı değildir; uygulama kapanınca temizlenir. Çökme sonrası
  kalan `IDS_BLOCK_*` kuralları bir sonraki gerçek mod başlangıcında otomatik
  silinir, ancak aynı anda tek örnek çalıştırılmalıdır.
- Kaynak IP sahteleme (spoofing) engellemeyi atlatabilir.
- Yakalama tek iş parçacığında çalışır; yüksek trafikte paket kaybı olabilir
  (`pcap istatistik` satırından izlenebilir).
- `max_blocked_ips` çok yüksekse her IP için iki `netsh` çağrısı sistemi yavaşlatır.
- `ids.log` 10 MB'a ulaşınca `ids.log.<zaman>` olarak döndürülür; eski dosyalar
  otomatik silinmez.

## Lisans

Bu proje eğitim amaçlıdır; kendi ağınızda veya izinli test ortamlarında kullanın.

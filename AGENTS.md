# IDS/IPS Projesi

## Amaç
Rust ile hızlı bir ağ saldırı tespit sistemi (IDS). Paket yakalama için pcap kütüphanesi, Windows'ta Npcap kullanılacak.

## Kurallar
- Sadece bu klasörün içinde çalış, dışına dosya yazma
- Dosya silmeden ve ağ komutu çalıştırmadan önce bana sor
- Önce planı kısaca yaz, onayımı al, sonra kodla
- Kodu küçük modüllere böl, her modülü ayrı dosyaya yaz
- Gerçek ağ trafiğini sadece benim kendi test ağımda dinle
- Her modülden sonra git commit at

## Yapı
- `main.rs`: CLI argümanlarını (`--list`, `-i`, `-c`, `-f`, `--test`, `--check-config`, `--version`, `--enforce`) çözer; modu seçer ve motorları kurar.
- `config.rs`: `config.toml`'u okur/doğrular; eşikler, beyaz liste/CIDR, zararlı portlar, `log_path`, `alarm_rate_limit` ve `[ips]` ayarları (`IdsConfig`).
- `cidr.rs`: IPv4/IPv6 tam IP ve CIDR eşleştirici (`IpMatcher`).
- `sniffer.rs`: Npcap ile arayüzleri listeler/yakalar, ham baytları parser'a verir, Ctrl+C ve periyodik `tick` yönetir.
- `parser.rs`: Ethernet/VLAN/loopback/IPv4/IPv6/ARP/ND baytlarını `Packet` struct'ına çözer.
- `rules.rs`: `RuleEngine`: zararlı port, port tarama, ICMP/ICMPv6 flood, SYN flood, ARP/ND spoof, port bazlı önem, cooldown, beyaz liste, alarm hız sınırı.
- `ips.rs`: `IpsEngine`: `min_block_severity`, süreli engel, `tick`, `shutdown`.
- `firewall.rs`: `Firewall` trait'i; `DryRunFirewall` ve `NetshFirewall` (`IDS_BLOCK_*`, in+out).
- `logs.rs`: INFO/WARN/ALERT mesajlarını konsola ve `ids.log` dosyasına yazar.
- Akış: `main` → `config` → `RuleEngine` + `IpsEngine` → `sniffer` → `parser::parse_packet` → `rules::evaluate` → `logs` → `ips::handle_alarm` → `firewall`.
- Derleme/test kontrolü (ids-core dizininde): `cargo check --message-format=short`; `cargo test` (93 birim testi), `cargo run -- --test` (Test 1-15).
- `ids.log` ve gerçek trafik kayıtlarını okuma, dosya yollarını `ids-core/src/...` diye ver.

- Türkçe, kısa ve sade açıkla
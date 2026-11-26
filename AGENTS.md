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
- `main.rs`: CLI argümanlarını çözer, modu (list/interface/test/help) seçer, modülleri yönetir.
- `config.rs`: `config.toml`'u okur; eşikler, beyaz liste, zararlı portlar (`IdsConfig`).
- `sniffer.rs`: Npcap ile arayüzleri listeler/yakalar, ham baytları parser'a verir.
- `parser.rs`: Ethernet/Loopback/IPv4 baytlarını `Packet` struct'ına çözer.
- `rules.rs`: `RuleEngine`: zararlı port, port tarama, ICMP/SYN flood, cooldown, beyaz liste.
- `logs.rs`: INFO/WARN/ALERT mesajlarını konsola ve `ids.log` dosyasına yazar.
- Akış: `main` → `config` → `RuleEngine::from_config`; `sniffer` → `parser::parse_packet` → `rules::evaluate` → `logs`.
- Derleme kontrolü (ids-core dizininde): `cargo check --message-format=short`
- `ids.log` ve gerçek trafik kayıtlarını okuma, dosya yollarını `ids-core/src/...` diye ver.

- Türkçe, kısa ve sade açıkla
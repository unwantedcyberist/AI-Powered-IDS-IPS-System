# IDS Projesi — Modül Planı

> Bu dosya başlangıçtaki planı değil, **gerçek dosya yapısını** ve kalan işleri yansıtır.

## Gerçek Klasör Yapısı

```
ids-project/
├── README.md
├── DURUM.md
├── docs/
│   └── kali-test.md
└── ids-core/
    ├── Cargo.toml
    ├── build.rs              ← wpcap/Packet + Windows WaitOnAddress bağlama
    ├── config.toml
    └── src/
        ├── main.rs           ← CLI, mod seçimi, Test 1-15
        ├── config.rs         ← TOML okuma + doğrulama
        ├── cidr.rs           ← IPv4/IPv6 CIDR / IpMatcher
        ├── parser.rs         ← Ethernet/VLAN/loopback/IPv4/IPv6/ARP/ND → Packet
        ├── rules.rs          ← RuleEngine (tespit + cooldown)
        ├── ips.rs            ← IpsEngine (süreli engel)
        ├── firewall.rs       ← Firewall trait, DryRun + Netsh
        ├── sniffer.rs        ← Npcap yakalama döngüsü
        └── logs.rs           ← INFO/WARN/ALERT kaydı
```

> `cargo test`: 93 birim testi; `cargo run -- --test`: Test 1-15 senaryosu.

## Modüller

| Modül | Sorumluluk |
|-------|------------|
| `main.rs` | Argümanları çözer (`--list`, `-i`, `-c`, `-f`, `--test`, `--enforce`, `--check-config`, `--version`), motorları kurar, test senaryolarını çalıştırır. |
| `config.rs` | `config.toml`'u okur; eşikler, beyaz liste/CIDR, zararlı portlar, `log_path`, `alarm_rate_limit` ve `[ips]` ayarlarını doğrular. Bilinmeyen anahtar hatadır. |
| `cidr.rs` | IPv4/IPv6 `adres/önek` çözümleme; tam IP + CIDR eşleştirme. |
| `parser.rs` | Ethernet, 802.1Q/QinQ, loopback, IPv4/IPv6, ARP ve IPv6 ND (RS/RA/NS/NA/Redirect) baytlarını `Packet`'a çözer; fragment ve padding farkındadır. |
| `rules.rs` | `RuleEngine`: zararlı port, port tarama, ICMP/ICMPv6 flood, SYN flood, ARP/ND spoof, port bazlı önem, cooldown, beyaz liste, alarm hız sınırı, takip limitleri. |
| `ips.rs` | `IpsEngine`: alarm → engel kaydı, `min_block_severity`, süre dolunca `unblock`, kapanışta `unblock_all`. |
| `firewall.rs` | `Firewall` trait'i; `DryRunFirewall` ve `NetshFirewall` (`IDS_BLOCK_*`). |
| `sniffer.rs` | Npcap ile dinler, Ctrl+C yakalar, saniyede bir `ips.tick()` çağırır. |
| `logs.rs` | Zaman damgalı konsol çıktısı + `ids.log` (append). |

## Akış

```
main
 ├─ config::load_or_default + validate
 ├─ RuleEngine::from_config
 ├─ build_firewall (--enforce + dry_run=false ise gerçek)
 └─ sniffer::start_capture
      ├─ parser::parse_packet
      ├─ rules::evaluate
      ├─ logs (INFO/WARN/ALERT)
      └─ ips::handle_alarm → firewall::block
```

## Kalan İşler

1. Gerçek `--enforce` denemesi (yönetici + test ağı).
2. IPv6 Router Advertisement (RA) / Redirect sahtelemesi tespiti; ARP/ND için L2 savunma.
3. Eski log dosyaları için otomatik temizlik/retention (10 MB rotation hazır, silme yok).
4. Spoofing'e karşı ek doğrulama (TTL / akış takibi).
5. Çok iş parçacıklı yakalama / yüksek trafik performansı.

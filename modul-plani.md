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
        ├── main.rs           ← CLI, mod seçimi, Test 1-13
        ├── config.rs         ← TOML okuma + doğrulama
        ├── cidr.rs           ← IPv4 CIDR / IpMatcher
        ├── parser.rs         ← Ethernet/VLAN/loopback/IPv4 → Packet
        ├── rules.rs          ← RuleEngine (tespit + cooldown)
        ├── ips.rs            ← IpsEngine (süreli engel)
        ├── firewall.rs       ← Firewall trait, DryRun + Netsh
        ├── sniffer.rs        ← Npcap yakalama döngüsü
        └── logs.rs           ← INFO/WARN/ALERT kaydı
```

## Modüller

| Modül | Sorumluluk |
|-------|------------|
| `main.rs` | Argümanları çözer (`--list`, `-i`, `-c`, `--test`, `--enforce`), motorları kurar, test senaryolarını çalıştırır. |
| `config.rs` | `config.toml`'u okur; eşikler, beyaz liste, zararlı portlar ve `[ips]` ayarlarını doğrular. Bilinmeyen anahtar hatadır. |
| `cidr.rs` | `a.b.c.d/prefix` çözümleme; tam IP + CIDR eşleştirme. |
| `parser.rs` | Ethernet, 802.1Q/QinQ, loopback ve ham IPv4'ü `Packet`'a çevirir; fragment ve padding farkındadır. |
| `rules.rs` | `RuleEngine`: zararlı port, port tarama, ICMP/SYN flood, cooldown, beyaz liste, takip limitleri. |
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
2. Başlangıçta yetim `IDS_BLOCK_*` kurallarını temizleme.
3. IPv6 ve ARP desteği; yalnızca gelen trafik yerine çift yönlü engelleme.
4. Log rotation ve yapılandırılabilir log yolu.
5. Spoofing'e karşı ek doğrulama (TTL / akış takibi) ve alarm hız sınırı.

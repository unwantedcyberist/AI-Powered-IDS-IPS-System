# IDS Projesi — Modül Planı

> `ids-core` projesi `cargo new ids-core --name ids_core` ile oluşturuldu.

## Planlanan Klasör Yapısı

```
ids-core/
├── Cargo.toml
└── src/
    ├── main.rs          ← giriş noktası, modülleri birbirine bağlar
    ├── sniffer/
    │   └── mod.rs
    ├── rules/
    │   └── mod.rs
    └── logs/
        └── mod.rs
```

---

## Modüller

### 1. `sniffer` — Paket Yakalama
**Sorumluluğu:** Ham ağ trafiğini dinleyip ayrıştırmak.

| Görev | Açıklama |
|-------|----------|
| Arayüz seçimi | Kullanıcının belirttiği ağ arayüzünü açar (Npcap/pcap üzerinden) |
| Paket yakalama | Ham Ethernet/IP paketlerini yakalar |
| Ayrıştırma | IP, TCP, UDP başlıklarını parse eder |
| Çıktı | Her paket için yapılandırılmış bir `Packet` struct döndürür |

**Bağımlılık:** `pcap` crate (Windows → Npcap)

---

### 2. `rules` — Kural Motoru
**Sorumluluğu:** Yakalanan paketi kurallara göre değerlendirmek ve saldırı tespiti yapmak.

| Görev | Açıklama |
|-------|----------|
| Kural tanımı | Her kural: protokol + eşleşme koşulları + aksiyon |
| Kural yükleme | Başlangıçta bir kural listesi yükler (önce sabit kodlu, sonra dosyadan) |
| Eşleştirme | Paketi sırayla kurallara karşı test eder |
| Sonuç | `RuleMatch { rule_name, severity, packet }` döndürür ya da `None` |

**İlk kurallar (örnek):**
- Port tarama tespiti (SYN flood)
- ICMP ping flood
- Bilinen zararlı port erişimi (örn. 4444, 31337)

---

### 3. `logs` — Olay Kaydı
**Sorumluluğu:** Tespit edilen olayları kayıt altına almak.

| Görev | Açıklama |
|-------|----------|
| Konsol çıktısı | Renk kodlu, timestamp'li uyarı mesajları |
| Dosya kaydı | Olayları `.log` dosyasına yazar (append modunda) |
| Önem seviyesi | `INFO`, `WARN`, `ALERT` seviyeleri |
| Format | `[ZAMAN] [SEVİYE] [KURAL] KAYNAK_IP → HEDEF_IP:PORT` |

**Bağımlılık:** `chrono` (zaman), ileride `log` + `env_logger`

---

## `main.rs` Akışı (Planlama)

```
main()
 ├─ Kullanıcıdan arayüz adı al (arg veya etkileşimli)
 ├─ rules::load() → kural listesini yükle
 ├─ sniffer::start(arayüz) → paket akışını başlat
 └─ loop:
      paket = sniffer::next_packet()
      eşleşme = rules::evaluate(paket)
      if eşleşme → logs::alert(eşleşme)
```

---

## Sonraki Adım

1. `Cargo.toml`'a `pcap` ve `chrono` bağımlılıklarını ekle
2. `src/sniffer/mod.rs`, `src/rules/mod.rs`, `src/logs/mod.rs` dosyalarını iskelet haliyle oluştur
3. `main.rs`'i modülleri bağlayacak şekilde güncelle

# Son Eksiklikler

> Bu liste, projeyi kapatmadan önce kalan gerçek doğrulama, güvenlik, operasyonel dayanıklılık ve depo temizliği maddelerini özetler.

## Mevcut Durum (Doğrulandı)
- `cargo check --message-format=short`: hatasız derleniyor.
- `cargo test`: 99 birim testi geçiyor (`0 failed`).
- `cargo clippy -- -D warnings`: uyarısız geçiyor.
- `cargo run -- --test`: Test 1–16 senaryoları geçiyor.

---

## 1. Kritik / Bitirme Öncesi Saha Doğrulaması
- [ ] **Gerçek `--enforce` (`NetshFirewall`) testi**: `ids-core/src/firewall.rs` içindeki `NetshFirewall` henüz gerçek test ağında, yönetici PowerShell ve Kali ile uçtan uca doğrulanmadı (`docs/kali-test.md` Bölüm 4 adımları uygulanıp gelen/giden `IDS_BLOCK_*` kurallarının eklendiği ve kapanışta silindiği görülmeli).
- [ ] **IPv6 `ND_SPOOF` gerçek trafik doğrulaması**: `docs/kali-test.md` Bölüm 2.7'deki Scapy NA tetikleme komutu Kali'den gerçek ağda çalıştırılıp `ND_SPOOF` alarmının üretildiği henüz doğrulanmadı.

## 2. Güvenlik ve Tespit Eksiklikleri
- [x] **IPv6 RA / Redirect sahteleme koruması**: `ids-core/src/rules.rs` içine `RaTracker` ve `ND_RA_SPOOF` / `ND_REDIRECT_SPOOF` kuralları eklendi; Test 16 ve birim testleriyle doğrulandı.
- [ ] **ARP / ND (L2) aktif savunma (kapsam dışı)**: `ARP_SPOOF` ve `ND_SPOOF` yalnızca alarm üretir; Windows kullanıcı alanı Npcap dinleyicisinde switch port güvenliği / statik ARP yönetimi kapsam dışıdır.
- [x] **Kaynak IP sahtelemeye (spoofing) karşı ek doğrulama**: `ids-core/src/parser.rs` içine `ttl` (IPv4 TTL / IPv6 Hop Limit) alanı, `ids-core/src/rules.rs` içine `TtlTracker` (`IP_SPOOF`) eklendi.

## 3. Operasyonel ve Performans Eksiklikleri
- [x] **Log retention (otomatik silme)**: `ids-core/src/logs.rs` içine `MAX_ROTATED_LOGS = 5` ve `cleanup_old_logs` eklendi.
- [x] **Senkron `netsh` yakalama blokajı**: `ids-core/src/firewall.rs` içine `AsyncFirewall` arka plan worker'ı eklendi ve `--enforce` moduna bağlandı. (Yakalama döngüsü `ids-core/src/sniffer.rs` içinde tek iş parçacıklıdır; `netsh` komutları artık yakalamayı bloklamaz.)

## 4. Depo ve Dokümantasyon Temizliği
- [x] **Geçici test config dosyaları**: `ids-core/test-dry.toml` ve `ids-core/test-enforce.toml` silindi.
- [x] **`README.md` özellikler tutarlılığı**: `README.md` güncellendi.

# IDS/IPS Projesi — Zihin Haritası ve Yol Haritası Planı

Bu belge, paylaştığınız zihin haritasındaki her bir parçanın ne işe yaradığını, birbiriyle nasıl konuştuğunu ve hangi sırayla kodlanacağını en sade haliyle açıklamaktadır.

---

## 1. Genel Bakış ve Günlük Hayat Analojisi

Ağ Güvenlik Sistemimizi bir **Havalimanı Güvenlik Noktası** gibi düşünebilirsiniz:

```
[ Ağ Trafiği / Yolcular ]
          │
          ▼
   1. 📷 SNIFFER (Kapıdaki Görevli)
      Gelen her paketi (yolcuyu) durdurup yakalar.
          │
          ▼
   2. 🔍 PARSER (X-Ray / Kimlik Kontrolü)
      Paketin üstündeki etiketi okur: Kimden geldi? Kime gidiyor? Çantasında ne var? (IP, Port, TCP/UDP)
          │
          ▼
   3. 📋 RULES (Yasaklılar Listesi & Kural Motoru)
      Gelen paket şüpheli mi? (Örn: "Bir saniyede 100 kere kapıyı çalan var mı?", "Yasaklı kapıya mı gitmek istiyor?")
          │
      ┌───┴───────────────────────┐
      │ Normal                    │ Şüpheli / Yasak
      ▼                           ▼
[ Pakete İzin Ver ]         4. 📢 LOGS (Güvenlik Defteri & Alarm)  [TAMAMLANDI ✅]
                               Ekrana renkli yazar, ids.log dosyasına saat/tarih ile kaydeder.
                                  │
                                  ▼
                            5. 🛑 ÖNLEME / IPS (Güvenlik Müdahalesi) [TAMAMLANDI ✅]
                               Şüpheli IP'yi Windows Güvenlik Duvarı ile engeller (Kapıyı kilitler).
```

---

## 2. Modüllerin Görevleri (Zihin Haritası Parçaları)

### 🟢 Tespit (IDS) Bileşenleri

1. **Sniffer (Paket Yakalama)**
   - **Görevi:** Npcap sürücüsünü kullanarak ağ kartınızdan geçen ham baytları (0'lar ve 1'ler) yakalar.
   - **Çıktısı:** Ham bayt dizisi (`Vec<u8>`).

2. **Parser (Protokol Çözücü)**
   - **Görevi:** Ham baytları anlamlı parçalara ayırır.
   - **Örnek:** "Bu bir IPv4 paketi, kaynak: `192.168.1.15`, hedef: `192.168.1.1`, protokol: TCP, port: 80".
   - **Çıktısı:** Temiz bir `Packet` veri yapısı (struct).

3. **Rules (Tespit Kuralları)**
   - **Görevi:** Parse edilmiş paketi kurallarla karşılaştırır.
   - **Kurallarımız:**
     - **SYN Flood / Port Scan:** Bir IP çok kısa sürede çok fazla bağlantı isteği atıyor mu?
     - **Ping Flood (ICMP):** Ağ trafiğini boğacak kadar çok ping var mı?
     - **Zararlı Port Taraması:** 4444 (Metasploit), 31337 (Back Orifice) gibi bilinen zararlı portlara erişim var mı?
     - **ARP / ND Spoof:** Aynı IP 60 sn içinde farklı MAC ile görülürse `ARP_SPOOF` / `ND_SPOOF` alarmı üretilir.

4. **Logs (Kayıt ve Bildirim) — [TAMAMLANDI ✅]**
   - **Görevi:** Olayları renkli konsol çıktısı (`INFO`, `WARN`, `ALERT`) ve kalıcı `ids.log` dosyasına işler.

---

### 🔴 Önleme (IPS) Bileşeni

5. **Önleme (IPS - IP Engelleme) — [TAMAMLANDI ✅]**
   - **Görevi:** IDS sadece uyarır ("Alarm çalıyor!"). IPS ise aksiyon alır ("Saldırganın kapısını kilitledim").
   - **Nasıl Yapılır:** Zararlı bir IP tespit edildiğinde Windows Firewall'a dinamik bir kural eklenerek o IP ile gelen ve giden tüm trafik kesilir (in+out).

---

### ⚪ Destek Bileşenleri

6. **Yapılandırma (Config)**
   - **Görevi:** Eşik değerleri (örn: saniyede kaç ping alarm verecek?), beyaz liste/CIDR, zararlı portlar, log yolu ve IPS ayarlarını `config.toml` dosyasından okur. Dinlenecek ağ arayüzü config'ten değil, CLI'dan (`-i <arayuz>`) seçilir.

7. **Test (Kendi Ağında Deneme)**
   - **Görevi:** Sistemi geliştirdikten sonra kendi makinemizden sahte saldırı paketleri üreterek (örn: ping veya port taraması) sistemin doğru alarm verdiğini test etmek.

---

## 3. Kodlama ve Uygulama Sırası

Aşamalı, her adımda test ederek ve git commit atarak ilerleyeceğiz:

```mermaid
flowchart TD
    A["Adım 1: logs ✅"] --> B["Adım 2: parser ✅\n(Ham veriyi struct'a dönüştürme)"]
    B --> C["Adım 3: rules ✅\n(Kural kontrol algoritmaları)"]
    C --> D["Adım 4: sniffer ✅\n(Npcap ile canlı ağ dinleme)"]
    D --> E["Adım 5: config & main ✅"]
    E --> F["Adım 6: test & IPS ✅"]
```

> [!NOTE]
> `parser` modülünü `sniffer`dan bağımsız olarak önceden yazabiliriz. Böylece Npcap bağımlılığı olmadan bile sahte bayt dizileriyle birim testlerini (unit test) kolayca koşturabiliriz.

---

## Durum

> [!NOTE]
> Tüm adımlar tamamlandı; `parser` ayrı bir `src/parser.rs` modülü olarak yazıldı.
> `cargo test` ile 93 birim testi, `cargo run -- --test` ile Test 1-15 geçiyor.

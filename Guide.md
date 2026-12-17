# 🛡️ IDS/IPS Kullanıcı Kılavuzu

Merhaba! Bu kılavuz, teknik detaylara boğulmadan **IDS/IPS Ağ Saldırı Tespit ve Engelleme Sistemini** güvenli bir şekilde kurup kullanabilmeniz için hazırlanmıştır.

---

## 🤔 Bu Sistem Ne İşe Yarar?

- 🕵️ **IDS (Tespit):** Ağınızı 7/24 dinler; port taraması, SYN/ICMP flood, zararlı portlar ve ARP/IPv6 sahteleme gibi saldırıları anında yakalar.
- 🧱 **IPS (Engelleme):** Tehlikeli bir saldırı tespit ettiğinde (isteğe bağlı olarak) saldıran IP'yi güvenlik duvarından engeller.
- 📧 **Mail + AI Yorumu:** Saldırı olduğunda size risk seviyesi, kategorisi ve özetiyle **şemalı bir e-posta** gönderir.
- 📱 **Bilgisayar Başına Geçmeden Müdahale:** Maildeki butonlara tıklayarak saldıran IP'yi doğrudan **engelleyebilir** veya **1 / 5 / 10 / 24 saat delay (süreli engel)** atabilirsiniz!

---

## 🔒 Önce Güvenlik! (Zarar Görmemek İçin 4 Altın Kural)

1. **🧪 İlk Başta Hep `dry_run = true` Kullanın:**
   Varsayılan ayar `dry_run = true` şeklindedir. Bu modda sistem **hiçbir IP'yi gerçekten engellemez**, sadece loglar ve mail atar. Kendi trafiğinizi yanlışlıkla kesmemek için önce birkaç gün bu modda test edin.
2. **🏠 Kendi IP'lerinizi Korumaya Alın:**
   [`ids-core/config.toml`](ids-core/config.toml) içinde `local_ips`, `gateway` (modem IP'niz) ve `dns_servers` alanlarını mutlaka doğru doldurun. Bu adresler **asla engellenmez**.
3. **🔑 Şifreleri Asla `config.toml`'a Yazmayın:**
   SMTP şifresi, API anahtarı ve imza anahtarı her zaman **ortam değişkenlerinden (Environment Variables)** okunur. Böylece projenizi paylaşsanız bile bilgileriniz sızmaz.
4. **🛡️ Uzaktan Butonları İnternete Açmayın (Tailscale Kullanın):**
   Maildeki butonların çalışması için `action_server` portunu modeme açmak yerine **Tailscale VPN** kullanın. Böylece butonlara sadece kendi telefonunuzdan/bilgisayarınızdan erişebilirsiniz.

---

## 🚀 Hızlı Başlangıç (Windows / Linux)

### 1️⃣ Derleme ve Arayüz Bulma
Önce projenin çalıştığını ve ağ kartlarınızı gördüğünü doğrulayın:

```bash
cd ids-core
cargo run -- --test      # Sahte saldırılarla kendi kendini test eder
cargo run -- --list      # Sistemdeki ağ arayüzlerini listeler
```

Çıktıdaki numarayı veya arayüz adını (ör. `3` veya `eth0`) not alın.

### 2️⃣ Güvenli Modda (Dry-Run) Dinleme
```bash
cargo run -- -i 3
```
> ⚠️ **Gerçek Engelleme (`--enforce`)**: Sadece gerçekten engelleme yapmak istediğinizde `--enforce` ekleyin ve `config.toml` içinde `dry_run = false` yapın. Yönetici (Admin/Root) yetkisi gerektirir.

---

## 📧 Mail Bildirimi ve Telefondan IPS Kurulumu

Saldırı anında telefonunuza mail gelmesi ve maildeki butonlarla müdahale edebilmeniz için şu 3 adımı izleyin:

### Adım 1: Gizli Anahtarları Ortam Değişkenine Ekleyin
Gmail kullanıyorsanız Google hesabınızdan **"Uygulama Şifresi (App Password)"** oluşturun (normal Gmail şifrenizi kullanmayın).

**Windows (PowerShell):**
```powershell
$env:IDS_SMTP_PASS = "xxxx xxxx xxxx xxxx"
$env:IDS_ACTION_SECRET = "uzun-ve-tahmin-edilemez-gizli-anahtar"
```

**Linux (Bash):**
```bash
export IDS_SMTP_PASS="xxxx xxxx xxxx xxxx"
export IDS_ACTION_SECRET="uzun-ve-tahmin-edilemez-gizli-anahtar"
```

### Adım 2: `config.toml` Ayarlarını Açın
[`ids-core/config.toml`](ids-core/config.toml) dosyasının altındaki bölümleri düzenleyin:

```toml
[notify]
enabled = true
smtp_host = "smtp.gmail.com"
smtp_port = 587
smtp_user = "sizin.mailiniz@gmail.com"
smtp_pass_env = "IDS_SMTP_PASS"
from = "sizin.mailiniz@gmail.com"
to = "bildirim.alacak.mail@gmail.com"
min_severity = "alert"
cooldown_secs = 120

[action_server]
enabled = true
listen_addr = "0.0.0.0:8080"
public_url = "http://100.x.y.z:8080"   # Tailscale IP adresiniz!
secret_env = "IDS_ACTION_SECRET"
```

### Adım 3: Mail Geldiğinde Ne Göreceksiniz?
Saldırı algılandığında gelen mailde şunlar yer alır:
- 🚨 **Risk Seviyesi & Kategori:** Örneğin `KRITIK` — `DDoS / TCP SYN Flood`
- 🎯 **Saldıran IP & Hedef IP:** Kimden kime, hangi porta saldırıldığı
- 🤖 **Analiz Yorumu:** Saldırının ne anlama geldiği ve önerilen aksiyon
- 🔘 **5 Tıkla-Uygula Butonu:**
  - 🔴 **IP'yi Engelle** (Uzun süreli/kalıcı engel)
  - 🔵 **1 Saat Delay**
  - 🔵 **5 Saat Delay**
  - 🔵 **10 Saat Delay**
  - 🔵 **24 Saat Delay**

Telefonunuzda Tailscale açıkken bu butonlardan birine dokunduğunuzda sistem komutu doğrular ve tarayıcıda onay mesajı gösterir.

---

## 🤖 AI Saldırı Yorumlayıcı (İsteğe Bağlı)

Sistem varsayılan olarak (`provider = "fallback"`) internetsiz ve ücretsiz şekilde akıllı kural tabanlı yorum üretir. İsterseniz yerel yapay zeka (**Ollama**) veya **OpenAI/uyumlu API** bağlayabilirsiniz:

```toml
[ai_analyst]
enabled = true
provider = "ollama"                            # "fallback" | "ollama" | "openai"
endpoint = "http://127.0.0.1:11434/api/generate"
model = "llama3.2"
```
> 💡 Ollama kapalıysa veya yanıt vermezse sistem hata vermez, otomatik olarak yerel yoruma geri döner.

---

## 🐧 Linux'ta Bilgisayar Açılışında Otomatik Çalıştırma (`systemd`)

Linux sunucunuzda veya Raspberry Pi'nizde sistemin hep açık kalması için:

```bash
cd ids-core && cargo build --release && cd ..
sudo bash deploy/linux/install.sh eth0
```

- 🔐 `root` olarak değil, yalnızca paket yakalama yetkisi (`CAP_NET_RAW`, `CAP_NET_ADMIN`) olan `ids-core` kullanıcısıyla güvenli çalışır.
- 📄 Yapılandırma: `/etc/ids-core/config.toml`
- 🌐 Arayüz ayarı: `/etc/ids-core/ids-core.env`
- 📜 Logları izleme: `sudo journalctl -u ids-core -f`

---

## ❓ Sıkça Sorulan Sorular

- **Maildeki linke başkası tıklarsa ne olur?**
  Her link **HMAC-SHA256** ile imzalanır ve 24 saat sonra geçerliliğini yitirir. Gizli anahtarınız (`IDS_ACTION_SECRET`) olmadan kimse sahte link üretemez.
- **Kendi bilgisayarımı/modemimi yanlışlıkla engeller miyim?**
  `local_ips`, `gateway`, `dns_servers` ve `127.0.0.1` adresleri motor içinde korumalıdır; uzaktan butonla bile engellenemez.
- **Programı durdurunca engeller kalır mı?**
  Hayır, güvenli kapatmada (`Ctrl+C` veya `systemctl stop`) tüm geçici engeller temizlenir.

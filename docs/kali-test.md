# Kali'den Dry-Run Saldırı Testi

Bu doküman, IDS/IPS'i **kendi test ağınızda** Kali Linux ile sınamak içindir.
Varsayılan `dry_run = true` olduğu için hiçbir gerçek firewall kuralı yazılmaz;
yalnızca tespit ve log akışı doğrulanır.

> Yalnızca sahibi olduğunuz veya yazılı izin aldığınız ağlarda test yapın.

## Yer Tutucular

| Yer tutucu | Anlamı | Örnek |
|------------|--------|-------|
| `<WIN_IP>` | IDS'in çalıştığı Windows makinesinin test ağı IP'si | `192.168.1.10` |
| `<KALI_IP>` | Kali makinesinin test ağı IP'si | `192.168.1.50` |
| `<IFACE_NO>` | Windows'ta dinlenecek arayüz numarası | `3` |

Kali IP'sini kendi makinende `ip -4 addr show` ile, Windows'ta `ipconfig` ile bul.

## 1. Windows tarafını hazırla

1. Npcap kurulu olsun (WinPcap uyumluluk modu önerilir).
2. PowerShell'i **yönetici** olarak aç.
3. Arayüz numarasını öğren:

   ```powershell
   cd ids-core
   cargo run -- --list
   ```

4. Dinlemeyi başlat (dry-run varsayılan):

   ```powershell
   cargo run -- -i <IFACE_NO>
   ```

5. `config.toml` içinde şunların olduğundan emin ol:

   ```toml
   [ips]
   enabled = true
   dry_run = true
   min_block_severity = "alert"
   ```

   Bu ayarla `PORT_SCAN` (WARN) yalnızca loglanır; `ICMP_FLOOD`, `SYN_FLOOD`
   ve zararlı port (ALERT) dry-run engel kaydı üretir.

## 2. Kali'den test trafiği üret

Her adımdan sonra Windows konsolunda ve `ids.log` içinde beklenen satırı ara.

### 2.1 Port tarama (PORT_SCAN, WARN)

```bash
sudo nmap -sS -Pn -p 1-100 <WIN_IP>
```

Beklenen: `[WARN] PORT_SCAN: ... farkli port tarandi (esik asildi)`

> Varsayılan eşik: 10 saniyede 10 farklı port. Yalnızca ACK'siz bağlantı
> denemeleri sayılır; kurulu bağlantı verisi tarama sayılmaz.

### 2.2 SYN flood (SYN_FLOOD, ALERT)

```bash
sudo hping3 --flood -S -p 80 <WIN_IP>
```

Beklenen: `[ALERT] SYN_FLOOD: ... SYN paketi (esik asildi)`
Ardından dry-run engel kaydı:

```text
[WARN] ENGEL (dry-run): <KALI_IP> - kural=IDS_BLOCK_<KALI_IP> - ...
```

Durdurmak için `Ctrl+C`.

### 2.3 ICMP flood (ICMP_FLOOD, ALERT)

```bash
sudo hping3 --flood --icmp <WIN_IP>
# veya
sudo ping -f <WIN_IP>
```

Beklenen: `[ALERT] ICMP_FLOOD: ... ping (esik asildi, code=0)`

> Kural yalnızca Echo Request (tip 8) sayar; Echo Reply flood sayılmaz.

### 2.4 Zararlı port (ZARARLI_PORT, ALERT)

```bash
nc -vz <WIN_IP> 4444
# veya
nmap -Pn -p 4444 <WIN_IP>
```

Beklenen: `[ALERT] ZARARLI_PORT: Metasploit varsayilan port (port 4444)`

## 3. Beklenen özet

| Test | Kural | Seviye | Dry-run engel |
|------|-------|--------|----------------|
| `nmap -sS -p 1-100` | `PORT_SCAN` | WARN | Yok (varsayılan eşik `alert`) |
| `hping3 --flood -S` | `SYN_FLOOD` | ALERT | Var |
| `hping3 --flood --icmp` | `ICMP_FLOOD` | ALERT | Var |
| `nc -vz ... 4444` | `ZARARLI_PORT` | ALERT | Var |

`PORT_SCAN` alarmının da engellenmesini istiyorsan:

```toml
[ips]
min_block_severity = "warn"
```

## 4. Gerçek engelleme (`--enforce`) testi

> Bu adım Windows Firewall'a gerçek kural yazar ve yönetici yetkisi ister.
> Yalnızca test ağında, Kali IP'si `<KALI_IP>` iken yap.

1. `config.toml`:

   ```toml
   [ips]
   enabled = true
   dry_run = false
   block_duration_secs = 120
   ```

2. Yönetici PowerShell:

   ```powershell
   cargo run -- -i <IFACE_NO> --enforce
   ```

3. Kali'den SYN flood üret (2.2).

4. Kuralın yazıldığını doğrula:

   ```powershell
   netsh advfirewall firewall show rule name=IDS_BLOCK_<KALI_IP>
   ```

5. Kali'den aynı hedefe erişimin engellendiğini doğrula.

6. Test sonunda kuralı temizle (uygulama kapanışta `unblock_all` çağırır;
   yine de kontrol et):

   ```powershell
   netsh advfirewall firewall delete rule name=IDS_BLOCK_<KALI_IP>
   ```

> Uygulama çökerse `IDS_BLOCK_*` kuralları kalabilir. Tümünü listelemek için:
> `netsh advfirewall firewall show rule name=all | findstr IDS_BLOCK_`

## 5. Sorun giderme

| Belirti | Olası neden |
|---------|-------------|
| `Ag arayuzleri alinamadi` | Npcap kurulu değil |
| `Paket yakalama baslatilamadi` | PowerShell yönetici değil |
| Alarm yok | Yanlış arayüz, Kali farklı VLAN'da veya `whitelist`/`local_ips` IP'yi kapsıyor |
| `PORT_SCAN` yok | 10 saniyede 10 farklı port taranmadı; `port_scan.threshold` değerini kontrol et |
| Gerçek kural yok | `--enforce` yok veya `ips.dry_run = true` |

## 6. Güvenlik notları

- Kaynak IP sahteleme (spoofing) mümkündür; engel tek başına yeterli savunma değildir.
- `gateway`, `local_ips`, `dns_servers` asla engellenmez; test öncesi kendi
  ağınıza göre güncelleyin.
- `max_blocked_ips` varsayılanı 10000'dir; gerçek `--enforce` testinde düşük
  tutun (ör. 100), aksi halde çok sayıda `netsh` kuralı sistemi yavaşlatır.

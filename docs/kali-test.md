# Kali'den Dry-Run Saldırı Testi

Bu doküman, IDS/IPS'i **kendi test ağınızda** Kali Linux ile sınamak içindir.
Varsayılan `dry_run = true` olduğu için hiçbir gerçek firewall kuralı yazılmaz;
yalnızca tespit ve log akışı doğrulanır.

> Yalnızca sahibi olduğunuz veya yazılı izin aldığınız ağlarda test yapın.

> Ön koşul: `cargo test` ile 93 birim testi geçmelidir.

## Yer Tutucular

| Yer tutucu | Anlamı | Örnek |
|------------|--------|-------|
| `<WIN_IP>` | IDS'in çalıştığı Windows makinesinin test ağı IP'si | `192.168.1.10` |
| `<WIN_IPV6>` | Windows makinesinin IPv6 adresi (varsa) | `fe80::1` |
| `<KALI_IPV6>` | Kali makinesinin IPv6 adresi | `fe80::2` |
| `<KALI_IP>` | Kali makinesinin test ağı IP'si | `192.168.1.50` |
| `<GATEWAY_IP>` | Test ağının gateway IP'si | `192.168.1.1` |
| `<IFACE_NO>` | Windows'ta dinlenecek arayüz numarası | `3` |

Kali IP'sini kendi makinende `ip -4 addr show` ile, IPv6 adresini
`ip -6 addr show` ile, Windows'ta `ipconfig` ile bul.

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
sudo nmap -sS -Pn -p 1-50 <WIN_IP>
```

Beklenen: `[WARN] PORT_SCAN: ... farkli port tarandi (esik asildi)`

> Varsayılan eşik: 10 saniyede 10 farklı port. Yalnızca ACK'siz bağlantı
> denemeleri sayılır; kurulu bağlantı verisi tarama sayılmaz.
>
> 1-100 aralığı 100 SYN üretip varsayılan `syn_flood.threshold = 100`
> eşiğini de aşabildiği için testte 1-50 kullanılır; böylece yalnızca
> `PORT_SCAN` (WARN) tetiklenir.

### 2.2 SYN flood (SYN_FLOOD, ALERT)

```bash
sudo hping3 --flood -S -p 80 <WIN_IP>
```

Beklenen: `[ALERT] SYN_FLOOD: ... SYN paketi (esik asildi)`
Ardından dry-run engel kaydı:

```text
[WARN] ENGEL (dry-run, in+out): <KALI_IP> - kural=IDS_BLOCK_<KALI_IP> - ...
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

### 2.5 IPv6 ICMPv6 flood (ICMP_FLOOD, ALERT)

Kali'de IPv6 adresi varsa (`ip -6 addr show`):

```bash
ping -6 -f <WIN_IPV6>
```

Beklenen: `[ALERT] ICMP_FLOOD: ... ping (esik asildi, code=0)`

> Kural IPv4 Echo Request (tip 8) ve ICMPv6 Echo Request (tip 128) sayar.
> IPv6 Neighbor Discovery paketleri flood sayılmaz.

### 2.6 ARP sahteleme (ARP_SPOOF, WARN)

> Yalnızca kendi test ağınızda. Kurban ve gateway yer tutucularını doldurun.

```bash
sudo arpspoof -i eth0 -t <WIN_IP> <GATEWAY_IP>
```

Beklenen: `[WARN] ARP_SPOOF: <GATEWAY_IP> adresi birden fazla MAC ile goruldu ...`

> `arpspoof`, gateway IP'sini Kali MAC'i ile duyurduğu için alarmdaki adres
> `<GATEWAY_IP>` olur (kaynak IP, ARP `sender protocol address` alanından gelir).

> Aynı IP 60 saniye içinde farklı MAC ile görülürse alarm üretilir. ARP L2
> katmanında olduğu için IPS bu alarmda firewall engeli uygulamaz; alarm
> yalnızca loglanır.

### 2.7 IPv6 ND sahteleme (ND_SPOOF, WARN)

> Yalnızca kendi test ağınızda. Aynı hedef IPv6 adresini 60 saniye içinde
> farklı MAC adresleriyle duyuran iki NA paketi gönderilir.

```bash
sudo apt install -y python3-scapy   # kurulu değilse
sudo python3 - <<'PY'
from scapy.all import Ether, IPv6, ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, sendp

iface = "eth0"
target = "<WIN_IPV6>"      # sahtelenecek hedef IPv6 adresi
src_ip = "<KALI_IPV6>"     # Kali'nin IPv6 adresi

for mac in ("02:00:00:00:00:01", "02:00:00:00:00:02"):
    pkt = (
        Ether(src=mac)
        / IPv6(src=src_ip, dst="ff02::1")
        / ICMPv6ND_NA(tgt=target, R=1, S=1, O=1)
        / ICMPv6NDOptDstLLAddr(lladdr=mac)
    )
    sendp(pkt, iface=iface, verbose=False)
PY
```

Beklenen: `[WARN] ND_SPOOF: <WIN_IPV6> adresi birden fazla MAC ile goruldu ...`

> Varsayılan `min_block_severity = "alert"` iken bu alarm yalnızca loglanır.
> `"warn"` yapılırsa kaynak IPv6 adresi firewall ile engellenebilir; IPS
> yalnızca ARP protokolünü engel dışında bırakır.
>
> Bu tetikleme komutu Kali'de çalıştırılarak **doğrulanmadı**; `parser.rs`
> NA (tip 136) + Target Link-Layer Address (opsiyon tipi 2) yapısını,
> `rules.rs` ise aynı target IPv6 için 60 sn içinde farklı MAC görülmesini
> alarm sayıyor. Bu yapıya göre hazırlandı.

## 3. Beklenen özet

| Test | Kural | Seviye | Dry-run engel |
|------|-------|--------|----------------|
| `nmap -sS -p 1-50` | `PORT_SCAN` | WARN | Yok (varsayılan eşik `alert`) |
| `hping3 --flood -S` | `SYN_FLOOD` | ALERT | Var |
| `hping3 --flood --icmp` | `ICMP_FLOOD` | ALERT | Var |
| `ping -6 -f` | `ICMP_FLOOD` | ALERT | Var |
| `arpspoof` | `ARP_SPOOF` | WARN | Yok (L2 alarmı) |
| `scapy NA (2 MAC)` | `ND_SPOOF` | WARN | Yok (varsayılan eşik `alert`) |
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

4. Kuralların yazıldığını doğrula (her IP için iki kural: `in` + `out`):

   ```powershell
   netsh advfirewall firewall show rule name=IDS_BLOCK_<KALI_IP>
   netsh advfirewall firewall show rule name=IDS_BLOCK_<KALI_IP>_out
   ```

5. Kali'den aynı hedefe erişimin engellendiğini doğrula (gelen ve giden yön).

6. Test sonunda kuralları temizle (uygulama kapanışta `unblock_all` çağırır;
   yine de kontrol et):

   ```powershell
   netsh advfirewall firewall delete rule name=IDS_BLOCK_<KALI_IP>
   netsh advfirewall firewall delete rule name=IDS_BLOCK_<KALI_IP>_out
   ```

> Uygulama çökerse `IDS_BLOCK_*` kuralları kalabilir. Tümünü listelemek için:
> `netsh advfirewall firewall show rule name=all | findstr IDS_BLOCK_`

## 5. Sorun giderme

| Belirti | Olası neden |
|---------|-------------|
| `Ag arayuzleri alinamadi` | Npcap kurulu değil |
| `Paket yakalama baslatilamadi` | PowerShell yönetici değil |
| Alarm yok | Yanlış arayüz, Kali farklı VLAN'da veya `whitelist` IP'yi kapsıyor (`local_ips` yalnızca engeli atlar) |
| `PORT_SCAN` yok | 10 saniyede 10 farklı port taranmadı; `port_scan.threshold` değerini kontrol et |
| Gerçek kural yok | `--enforce` yok veya `ips.dry_run = true` |

## 6. Güvenlik notları

- Kaynak IP sahteleme (spoofing) mümkündür; engel tek başına yeterli savunma değildir.
- ARP sahtelemesi yalnızca tespit edilir (`ARP_SPOOF`, WARN) ve loglanır; IPS
  IP tabanlı firewall kuralıyla L2 saldırısını engelleyemez.
- `gateway`, `local_ips`, `dns_servers` asla engellenmez; test öncesi kendi
  ağınıza göre güncelleyin (IPv4/IPv6 tam IP veya CIDR yazılabilir).
- `max_blocked_ips` varsayılanı 10000'dir; gerçek `--enforce` testinde düşük
  tutun (ör. 100), aksi halde her IP için iki `netsh` kuralı sistemi yavaşlatır.

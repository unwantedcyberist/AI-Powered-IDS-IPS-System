# Durum
- Tamamlandı: config.rs (IpsConfig), ips.rs (dry-run IpsEngine, 37 test geçiyor)
- Sıradaki: commit 2, IPS'i sniffer döngüsüne bağla (handle_alarm + tick)
- Sonra: config doğrulaması (threshold/window > 0), CIDR beyaz liste
- Bilinen riskler: 8443/5555 portları yanlış pozitif üretebilir
- Gerçek firewall engellemesi henüz yok, dry_run = true kalacak
- Tamamlandı: config.rs, ips.rs, IPS entegrasyonu (sniffer'a bağlı, dry-run)
- Sıradaki: config doğrulaması (threshold/window > 0), sonra CIDR beyaz liste

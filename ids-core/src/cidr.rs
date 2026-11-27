use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;

use crate::logs;

/// "a.b.c.d/prefix" bicimindeki IPv4 ag blogu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    /// CIDR metnini coz. Onek verilmezse /32 kabul edilir.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (ip_part, prefix_part) = match text.split_once('/') {
            Some((ip, prefix)) => (ip.trim(), Some(prefix.trim())),
            None => (text, None),
        };

        let ip: Ipv4Addr = ip_part
            .parse()
            .map_err(|_| format!("gecersiz IP/CIDR: {}", text))?;

        let prefix = match prefix_part {
            Some(p) => p
                .parse::<u8>()
                .map_err(|_| format!("gecersiz CIDR oneki: {}", text))?,
            None => 32,
        };

        if prefix > 32 {
            return Err(format!("CIDR oneki 0-32 araliginda olmali: {}", text));
        }

        Ok(Self {
            network: u32::from(ip) & Self::mask(prefix),
            prefix,
        })
    }

    fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }

    /// Verilen IP bu ag blogunun icinde mi?
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & Self::mask(self.prefix)) == self.network
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}

/// Tam IP adreslerini ve CIDR bloklarini birlikte eslestiren kume.
#[derive(Debug, Clone, Default)]
pub struct IpMatcher {
    exact: HashSet<Ipv4Addr>,
    cidrs: Vec<Ipv4Cidr>,
}

impl IpMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Metin listesini coz; gecersiz girdileri uyariyla atla.
    /// Hem "1.2.3.4" hem "1.2.3.0/24" kabul edilir.
    pub fn parse_all(entries: &[String], label: &str) -> Self {
        let mut matcher = Self::new();

        for entry in entries {
            if entry.contains('/') {
                match Ipv4Cidr::parse(entry) {
                    Ok(cidr) => {
                        if cidr.prefix == 0 {
                            logs::warn(&format!(
                                "{}: /0 tum IPv4 trafigini kapsar ({})",
                                label, cidr
                            ));
                        }
                        matcher.cidrs.push(cidr);
                    }
                    Err(e) => logs::warn(&format!(
                        "Gecersiz {} girdisi atlandi: {}",
                        label, e
                    )),
                }
            } else {
                match entry.trim().parse::<Ipv4Addr>() {
                    Ok(ip) => {
                        matcher.exact.insert(ip);
                    }
                    Err(_) => logs::warn(&format!(
                        "Gecersiz {} IP'si atlandi: {}",
                        label, entry
                    )),
                }
            }
        }

        matcher
    }

    /// Tek bir tam IP ekle.
    pub fn insert(&mut self, ip: Ipv4Addr) {
        self.exact.insert(ip);
    }

    /// Tam IP'yi cikar (CIDR bloklari etkilenmez).
    pub fn remove(&mut self, ip: &Ipv4Addr) -> bool {
        self.exact.remove(ip)
    }

    /// IP tam eslesme veya bir CIDR blogu ile eslesiyor mu?
    pub fn contains(&self, ip: &Ipv4Addr) -> bool {
        self.exact.contains(ip) || self.cidrs.iter().any(|cidr| cidr.contains(*ip))
    }

    /// Diger eslestiricinin tum kayitlarini ekle.
    pub fn merge(&mut self, other: &IpMatcher) {
        self.exact.extend(other.exact.iter().copied());
        self.cidrs.extend(other.cidrs.iter().copied());
    }

    /// Kayit sayisi (tam IP + CIDR bloklari).
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.exact.len() + self.cidrs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cidr_contains_and_normalizes_network() {
        let cidr = Ipv4Cidr::parse("192.168.1.77/24").expect("CIDR parse hatasi");
        assert_eq!(cidr.to_string(), "192.168.1.0/24");
        assert!(cidr.contains(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(cidr.contains(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!cidr.contains(Ipv4Addr::new(192, 168, 2, 1)));
    }

    #[test]
    fn test_plain_ip_becomes_host_route() {
        let cidr = Ipv4Cidr::parse("10.0.0.5").expect("CIDR parse hatasi");
        assert!(cidr.contains(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(!cidr.contains(Ipv4Addr::new(10, 0, 0, 6)));
    }

    #[test]
    fn test_slash_zero_matches_everything() {
        let cidr = Ipv4Cidr::parse("0.0.0.0/0").expect("CIDR parse hatasi");
        assert!(cidr.contains(Ipv4Addr::new(203, 0, 113, 9)));
    }

    #[test]
    fn test_invalid_cidr_rejected() {
        assert!(Ipv4Cidr::parse("192.168.1.0/33").is_err());
        assert!(Ipv4Cidr::parse("gecersiz/24").is_err());
        assert!(Ipv4Cidr::parse("192.168.1.0/abc").is_err());
    }

    #[test]
    fn test_matcher_mixes_exact_and_cidr() {
        let entries = vec![
            "10.0.0.5".to_string(),
            "192.168.1.0/24".to_string(),
            "bozuk_girdi".to_string(),
            "10.0.0.0/40".to_string(),
        ];
        let matcher = IpMatcher::parse_all(&entries, "test");

        assert_eq!(matcher.len(), 2);
        assert!(matcher.contains(&Ipv4Addr::new(10, 0, 0, 5)));
        assert!(matcher.contains(&Ipv4Addr::new(192, 168, 1, 42)));
        assert!(!matcher.contains(&Ipv4Addr::new(10, 0, 0, 6)));
    }

    #[test]
    fn test_matcher_insert_and_remove_exact() {
        let mut matcher = IpMatcher::new();
        let ip = Ipv4Addr::new(172, 16, 0, 9);

        matcher.insert(ip);
        assert!(matcher.contains(&ip));
        assert!(matcher.remove(&ip));
        assert!(!matcher.contains(&ip));
        assert!(!matcher.remove(&ip));
    }
}

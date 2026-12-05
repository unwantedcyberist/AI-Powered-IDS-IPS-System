use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IP benzeri tipleri `IpAddr`'e ceviren kucuk yardimci.
/// Boylece cagri yerleri hem `Ipv4Addr`, `Ipv6Addr` hem de `IpAddr` ile calisir.
pub trait AsIpAddr {
    fn as_ip_addr(&self) -> IpAddr;
}

impl AsIpAddr for IpAddr {
    fn as_ip_addr(&self) -> IpAddr {
        *self
    }
}

impl AsIpAddr for Ipv4Addr {
    fn as_ip_addr(&self) -> IpAddr {
        IpAddr::V4(*self)
    }
}

impl AsIpAddr for Ipv6Addr {
    fn as_ip_addr(&self) -> IpAddr {
        IpAddr::V6(*self)
    }
}

impl<T: AsIpAddr + ?Sized> AsIpAddr for &T {
    fn as_ip_addr(&self) -> IpAddr {
        (**self).as_ip_addr()
    }
}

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
            return Err(format!("IPv4 CIDR oneki 0-32 araliginda olmali: {}", text));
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

    /// Blok tum IPv4 uzayini mi kapsiyor (/0)?
    pub fn covers_all(&self) -> bool {
        self.prefix == 0
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}

/// IPv6 ag blogu (ornek: `2001:db8::/32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Cidr {
    network: u128,
    prefix: u8,
}

impl Ipv6Cidr {
    /// CIDR metnini coz. Onek verilmezse /128 kabul edilir.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (ip_part, prefix_part) = match text.split_once('/') {
            Some((ip, prefix)) => (ip.trim(), Some(prefix.trim())),
            None => (text, None),
        };

        let ip: Ipv6Addr = ip_part
            .parse()
            .map_err(|_| format!("gecersiz IPv6/CIDR: {}", text))?;

        let prefix = match prefix_part {
            Some(p) => p
                .parse::<u8>()
                .map_err(|_| format!("gecersiz CIDR oneki: {}", text))?,
            None => 128,
        };

        if prefix > 128 {
            return Err(format!("IPv6 CIDR oneki 0-128 araliginda olmali: {}", text));
        }

        Ok(Self {
            network: u128::from(ip) & Self::mask(prefix),
            prefix,
        })
    }

    fn mask(prefix: u8) -> u128 {
        if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        }
    }

    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        (u128::from(ip) & Self::mask(self.prefix)) == self.network
    }

    pub fn covers_all(&self) -> bool {
        self.prefix == 0
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv6Addr::from(self.network), self.prefix)
    }
}

/// IPv4 ve IPv6 bloklarini tek tipte tasir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

impl IpCidr {
    /// "1.2.3.0/24", "2001:db8::/32" veya oneksiz tam IP coz.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let ip_part = text.split('/').next().unwrap_or(text).trim();
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| format!("gecersiz IP/CIDR: {}", text))?;

        match ip {
            IpAddr::V4(_) => Ok(IpCidr::V4(Ipv4Cidr::parse(text)?)),
            IpAddr::V6(_) => Ok(IpCidr::V6(Ipv6Cidr::parse(text)?)),
        }
    }

    /// Verilen IP bu blokta mi? Aileler farkliysa false.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (IpCidr::V4(cidr), IpAddr::V4(v4)) => cidr.contains(v4),
            (IpCidr::V6(cidr), IpAddr::V6(v6)) => cidr.contains(v6),
            _ => false,
        }
    }

    /// Blok tum adres uzayini mi kapsiyor (/0)?
    pub fn covers_all(&self) -> bool {
        match self {
            IpCidr::V4(cidr) => cidr.covers_all(),
            IpCidr::V6(cidr) => cidr.covers_all(),
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpCidr::V4(cidr) => write!(f, "{}", cidr),
            IpCidr::V6(cidr) => write!(f, "{}", cidr),
        }
    }
}

/// Tam IP adreslerini ve CIDR bloklarini birlikte eslestiren kume.
#[derive(Debug, Clone, Default)]
pub struct IpMatcher {
    exact: HashSet<IpAddr>,
    cidrs: Vec<IpCidr>,
}

impl IpMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Metin listesini coz; gecersiz girdiler sessizce atlanir.
    /// Hem tam IP hem "1.2.3.0/24" / "2001:db8::/32" kabul edilir.
    /// Gecersiz girdilerin raporlanmasi icin `IdsConfig::validate` kullanilir.
    pub fn parse_all(entries: &[String]) -> Self {
        let mut matcher = Self::new();

        for entry in entries {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }

            if entry.contains('/') {
                if let Ok(cidr) = IpCidr::parse(entry) {
                    matcher.cidrs.push(cidr);
                }
            } else if let Ok(ip) = entry.parse::<IpAddr>() {
                matcher.exact.insert(ip);
            }
        }

        matcher
    }

    /// Tek bir tam IP ekle.
    pub fn insert<A: AsIpAddr>(&mut self, ip: A) {
        self.exact.insert(ip.as_ip_addr());
    }

    /// Tam IP'yi cikar (CIDR bloklari etkilenmez).
    pub fn remove<A: AsIpAddr>(&mut self, ip: &A) -> bool {
        self.exact.remove(&ip.as_ip_addr())
    }

    /// IP tam eslesme veya bir CIDR blogu ile eslesiyor mu?
    pub fn contains<A: AsIpAddr + ?Sized>(&self, ip: &A) -> bool {
        let ip = ip.as_ip_addr();
        self.exact.contains(&ip) || self.cidrs.iter().any(|cidr| cidr.contains(ip))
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
        let matcher = IpMatcher::parse_all(&entries);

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

    #[test]
    fn test_ipv6_cidr_parse_and_contains() {
        let cidr = Ipv6Cidr::parse("2001:db8:1:2::/64").expect("IPv6 CIDR parse hatasi");
        assert_eq!(cidr.to_string(), "2001:db8:1:2::/64");
        assert!(cidr.contains("2001:db8:1:2::1".parse().unwrap()));
        assert!(!cidr.contains("2001:db8:1:3::1".parse().unwrap()));
    }

    #[test]
    fn test_unified_matcher_mixes_v4_and_v6() {
        let entries = vec![
            "10.0.0.5".to_string(),
            "2001:db8::/32".to_string(),
            "fe80::1".to_string(),
            "gecersiz".to_string(),
        ];
        let matcher = IpMatcher::parse_all(&entries);

        assert_eq!(matcher.len(), 3);
        assert!(matcher.contains(&Ipv4Addr::new(10, 0, 0, 5)));
        assert!(matcher.contains(&"2001:db8:dead::1".parse::<IpAddr>().unwrap()));
        assert!(matcher.contains(&"fe80::1".parse::<IpAddr>().unwrap()));
        assert!(!matcher.contains(&"2001:db9::1".parse::<IpAddr>().unwrap()));
        // Aile uyusmazligi eslesmemeli
        assert!(!matcher.contains(&Ipv4Addr::new(10, 0, 0, 6)));
    }

    #[test]
    fn test_ipv6_slash_zero_matches_everything() {
        let cidr = IpCidr::parse("::/0").expect("CIDR parse hatasi");
        assert!(cidr.covers_all());
        assert!(cidr.contains("2001:db8::1".parse().unwrap()));
    }
}

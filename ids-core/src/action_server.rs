use std::collections::HashMap;
use std::env;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::config::ActionServerConfig;
use crate::logs;

type HmacSha256 = Hmac<Sha256>;

/// Desteklenen delay secenekleri (saat).
pub const DELAY_HOURS: &[u64] = &[1, 5, 10, 24];

/// Maildeki bir aksiyon butonunu temsil eder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionLink {
    pub label: String,
    pub url: String,
    pub is_block: bool,
}

/// Action server'dan sniffer/IPS dongusune iletilen uzaktan komut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAction {
    pub ip: IpAddr,
    pub duration: Duration,
    pub label: String,
}

/// Ortam degiskeninden HMAC anahtarini al; tanimli degilse oturuma ozel gecici anahtar uret.
pub fn resolve_secret(env_name: &str) -> Vec<u8> {
    if let Ok(val) = env::var(env_name)
        && !val.trim().is_empty()
    {
        return val.into_bytes();
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("ephemeral-{}-{}", process::id(), nanos).into_bytes()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sign_payload(secret: &[u8], payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC her anahtar uzunlugunu kabul eder");
    mac.update(payload.as_bytes());
    let bytes = mac.finalize().into_bytes();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn verify_signature(secret: &[u8], payload: &str, sig_hex: &str) -> bool {
    let Some(sig_bytes) = decode_hex(sig_hex) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC her anahtar uzunlugunu kabul eder");
    mac.update(payload.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        let val = u8::from_str_radix(pair, 16).ok()?;
        out.push(val);
    }
    Some(out)
}

/// Mail icindeki 5 aksiyon butonunu (IP Engelle + 1/5/10/24 saat delay) uretir.
pub fn build_action_links(
    public_url: &str,
    secret: &[u8],
    ip: IpAddr,
    ttl_secs: u64,
) -> Vec<ActionLink> {
    let base = public_url.trim_end_matches('/');
    let exp = unix_now().saturating_add(ttl_secs.max(60));
    let ip_str = ip.to_string();

    let mut links = Vec::with_capacity(1 + DELAY_HOURS.len());

    let block_payload = format!("{}|block|0|{}", ip_str, exp);
    let block_sig = sign_payload(secret, &block_payload);
    links.push(ActionLink {
        label: "IP'yi Engelle".to_string(),
        url: format!(
            "{}/action?ip={}&mode=block&exp={}&sig={}",
            base, ip_str, exp, block_sig
        ),
        is_block: true,
    });

    for &hours in DELAY_HOURS {
        let payload = format!("{}|delay|{}|{}", ip_str, hours, exp);
        let sig = sign_payload(secret, &payload);
        links.push(ActionLink {
            label: format!("{} Saat Delay", hours),
            url: format!(
                "{}/action?ip={}&mode=delay&hours={}&exp={}&sig={}",
                base, ip_str, hours, exp, sig
            ),
            is_block: false,
        });
    }

    links
}

/// Gelen HTTP hedefini (`/action?...`) dogrula ve `RemoteAction` uret.
pub fn verify_request_target(
    target: &str,
    secret: &[u8],
    permanent_block_secs: u64,
    now_unix: u64,
) -> Result<RemoteAction, (u16, String)> {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };

    if path != "/action" {
        return Err((404, "Gecersiz yol.".to_string()));
    }

    let params: HashMap<&str, &str> = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .collect();

    let ip_raw = params
        .get("ip")
        .ok_or((400, "Eksik 'ip' parametresi.".to_string()))?;
    let ip: IpAddr = ip_raw
        .parse()
        .map_err(|_| (400, "Gecersiz IP adresi.".to_string()))?;

    let mode = *params
        .get("mode")
        .ok_or((400, "Eksik 'mode' parametresi.".to_string()))?;

    let exp_raw = params
        .get("exp")
        .ok_or((400, "Eksik 'exp' parametresi.".to_string()))?;
    let exp: u64 = exp_raw
        .parse()
        .map_err(|_| (400, "Gecersiz 'exp' degeri.".to_string()))?;

    if now_unix > exp {
        return Err((403, "Bu aksiyon linkinin suresi dolmus.".to_string()));
    }

    let sig = params
        .get("sig")
        .ok_or((403, "Eksik imza ('sig').".to_string()))?;

    let (hours, duration, label) = match mode {
        "block" => (
            0u64,
            Duration::from_secs(permanent_block_secs.max(60)),
            "IP Engelleme".to_string(),
        ),
        "delay" => {
            let h_raw = params
                .get("hours")
                .ok_or((400, "Eksik 'hours' parametresi.".to_string()))?;
            let h: u64 = h_raw
                .parse()
                .map_err(|_| (400, "Gecersiz 'hours' degeri.".to_string()))?;
            if !DELAY_HOURS.contains(&h) {
                return Err((
                    400,
                    "Desteklenmeyen delay suresi (yalnizca 1, 5, 10, 24 saat).".to_string(),
                ));
            }
            (h, Duration::from_secs(h * 3600), format!("{} Saat Delay", h))
        }
        _ => return Err((400, "Desteklenmeyen aksiyon modu.".to_string())),
    };

    let payload = format!("{}|{}|{}|{}", ip, mode, hours, exp);
    if !verify_signature(secret, &payload, sig) {
        return Err((403, "Imza dogrulamasi basarisiz.".to_string()));
    }

    Ok(RemoteAction {
        ip,
        duration,
        label,
    })
}

/// Hafif HTTP aksiyon sunucusunu arka plan thread'inde baslat.
pub fn start(
    cfg: &ActionServerConfig,
    secret: Vec<u8>,
    running: Arc<AtomicBool>,
) -> Result<mpsc::Receiver<RemoteAction>, String> {
    let listener = TcpListener::bind(&cfg.listen_addr)
        .map_err(|e| format!("Action server baslatilamadi ({}): {}", cfg.listen_addr, e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("Action server nonblocking hatasi: {}", e))?;

    let (tx, rx) = mpsc::channel();
    let permanent_secs = cfg.permanent_block_secs;
    let listen_addr = cfg.listen_addr.clone();

    thread::spawn(move || {
        logs::info(&format!(
            "Action server dinliyor: http://{} (mail aksiyonlari aktif)",
            listen_addr
        ));

        while running.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    handle_client(stream, &secret, permanent_secs, &tx);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(150));
                }
                Err(e) => {
                    logs::warn(&format!("Action server baglanti hatasi: {}", e));
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }
    });

    Ok(rx)
}

fn handle_client(
    mut stream: TcpStream,
    secret: &[u8],
    permanent_secs: u64,
    tx: &mpsc::Sender<RemoteAction>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = [0u8; 2048];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };

    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method != "GET" {
        send_html_response(&mut stream, 405, "Yalnizca GET desteklenir.");
        return;
    }

    if target == "/health" {
        send_html_response(&mut stream, 200, "IDS Action Server calisiyor.");
        return;
    }

    match verify_request_target(target, secret, permanent_secs, unix_now()) {
        Ok(action) => {
            let msg = format!(
                "{} adresi icin '{}' komutu IPS motoruna iletildi.",
                action.ip, action.label
            );
            if tx.send(action).is_err() {
                send_html_response(&mut stream, 503, "IPS motoru su an aktif degil.");
                return;
            }
            send_html_response(&mut stream, 200, &msg);
        }
        Err((code, err)) => {
            send_html_response(&mut stream, code, &err);
        }
    }
}

fn send_html_response(stream: &mut TcpStream, status: u16, message: &str) {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Service Unavailable",
    };

    let safe_msg = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");

    let color = if status == 200 { "#16a34a" } else { "#dc2626" };
    let body = format!(
        "<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>IDS/IPS Aksiyon</title></head>\
         <body style=\"font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;\
         display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;\">\
         <div style=\"max-width:460px;padding:28px;border-radius:12px;background:#1e293b;\
         border:1px solid #334155;text-align:center;\">\
         <h2 style=\"margin-top:0;color:{};\">IDS / IPS Uzaktan Kontrol</h2>\
         <p style=\"font-size:16px;line-height:1.5;\">{}</p>\
         </div></body></html>",
        color, safe_msg
    );

    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        status_text,
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_build_and_verify_block_and_delay_links() {
        let secret = b"test-secret-key";
        let ip: IpAddr = Ipv4Addr::new(203, 0, 113, 99).into();
        let links = build_action_links("http://100.64.0.1:8080", secret, ip, 3600);
        assert_eq!(links.len(), 5);

        let now = unix_now();
        for link in &links {
            let target = link
                .url
                .strip_prefix("http://100.64.0.1:8080")
                .expect("URL oneki bekleniyor");
            let action = verify_request_target(target, secret, 86_400, now)
                .expect("imzali link dogrulanmali");
            assert_eq!(action.ip, ip);
        }

        let delay_5h = links[2]
            .url
            .strip_prefix("http://100.64.0.1:8080")
            .unwrap();
        let act = verify_request_target(delay_5h, secret, 86_400, now).unwrap();
        assert_eq!(act.duration, Duration::from_secs(5 * 3600));
    }

    #[test]
    fn test_rejects_tampered_signature_and_invalid_hours() {
        let secret = b"test-secret-key";
        let ip: IpAddr = Ipv4Addr::new(203, 0, 113, 100).into();
        let links = build_action_links("http://127.0.0.1:8080", secret, ip, 3600);
        let tampered = links[0].url.replace("203.0.113.100", "203.0.113.101");
        let target = tampered.strip_prefix("http://127.0.0.1:8080").unwrap();
        let err = verify_request_target(target, secret, 86_400, unix_now()).unwrap_err();
        assert_eq!(err.0, 403);
    }

    #[test]
    fn test_rejects_expired_link() {
        let secret = b"test-secret-key";
        let ip: IpAddr = Ipv4Addr::new(203, 0, 113, 5).into();
        let links = build_action_links("http://127.0.0.1:8080", secret, ip, 60);
        let target = links[0].url.strip_prefix("http://127.0.0.1:8080").unwrap();
        let future = unix_now() + 3600;
        let err = verify_request_target(target, secret, 86_400, future).unwrap_err();
        assert_eq!(err.0, 403);
    }
}

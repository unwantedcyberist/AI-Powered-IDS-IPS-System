use std::collections::HashMap;
use std::env;
use std::net::IpAddr;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Local;
use lettre::message::{header::ContentType, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};

use crate::action_server::{self, ActionLink};
use crate::ai_analyst::{self, AlertContext, AttackAnalysis};
use crate::config::{ActionServerConfig, AiAnalystConfig, NotifyConfig};
use crate::logs;
use crate::rules::{severity_from_config, RuleMatch, Severity};

const MAX_COOLDOWN_ENTRIES: usize = 10_000;

/// Arka plan e-posta bildirim isleyicisi (yakalama dongusunu bloklamaz).
#[derive(Clone)]
pub struct NotifyWorker {
    enabled: bool,
    min_severity: Severity,
    tx: Option<mpsc::SyncSender<AlertContext>>,
}

impl NotifyWorker {
    /// Devre disi (no-op) worker olustur.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            min_severity: Severity::Alert,
            tx: None,
        }
    }

    /// Yapilandirma aktifse arka plan mail thread'ini baslat.
    pub fn spawn(
        notify_cfg: NotifyConfig,
        ai_cfg: AiAnalystConfig,
        action_cfg: ActionServerConfig,
        action_secret: Vec<u8>,
    ) -> Self {
        if !notify_cfg.enabled {
            return Self::disabled();
        }

        let min_severity = severity_from_config(notify_cfg.min_severity);
        let (tx, rx) = mpsc::sync_channel::<AlertContext>(64);

        thread::spawn(move || {
            run_worker(rx, notify_cfg, ai_cfg, action_cfg, action_secret);
        });

        Self {
            enabled: true,
            min_severity,
            tx: Some(tx),
        }
    }

    /// Alarmi arka plan kuyruguna at (kuyruk doluysa yakalamayi bekletmez).
    pub fn notify(&self, rule_match: &RuleMatch) {
        if !self.enabled || rule_match.severity < self.min_severity {
            return;
        }
        let Some(tx) = &self.tx else {
            return;
        };

        let ctx = AlertContext {
            src_ip: rule_match.packet.src_ip,
            dst_ip: rule_match.packet.dst_ip,
            protocol: rule_match.packet.protocol,
            src_port: rule_match.packet.src_port,
            dst_port: rule_match.packet.dst_port,
            rule_name: rule_match.rule_name.clone(),
            severity: rule_match.severity,
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        };

        if let Err(mpsc::TrySendError::Full(_)) = tx.try_send(ctx) {
            logs::warn("Mail bildirim kuyrugu dolu; alarm maili atlandi.");
        }
    }
}

fn run_worker(
    rx: mpsc::Receiver<AlertContext>,
    notify_cfg: NotifyConfig,
    ai_cfg: AiAnalystConfig,
    action_cfg: ActionServerConfig,
    action_secret: Vec<u8>,
) {
    let mut cooldowns: HashMap<(IpAddr, String), Instant> = HashMap::new();
    let cooldown_dur = Duration::from_secs(notify_cfg.cooldown_secs);

    while let Ok(ctx) = rx.recv() {
        let now = Instant::now();
        let key = (ctx.src_ip, ctx.rule_name.clone());

        if cooldown_dur > Duration::ZERO
            && let Some(last) = cooldowns.get(&key)
            && now.duration_since(*last) < cooldown_dur
        {
            continue;
        }

        if cooldowns.len() >= MAX_COOLDOWN_ENTRIES {
            cooldowns.clear();
        }
        cooldowns.insert(key, now);

        let analysis = ai_analyst::analyze(&ai_cfg, &ctx);
        let links = if action_cfg.enabled {
            action_server::build_action_links(
                &action_cfg.public_url,
                &action_secret,
                ctx.src_ip,
                action_cfg.token_ttl_secs,
            )
        } else {
            Vec::new()
        };

        if let Err(e) = send_email(&notify_cfg, &ctx, &analysis, &links) {
            logs::warn(&format!("Saldiri maili gonderilemedi: {}", e));
        } else {
            logs::info(&format!(
                "Saldiri maili gonderildi: {} -> {} ({})",
                ctx.src_ip, notify_cfg.to, analysis.risk_level
            ));
        }
    }
}

fn send_email(
    cfg: &NotifyConfig,
    ctx: &AlertContext,
    analysis: &AttackAnalysis,
    links: &[ActionLink],
) -> Result<(), String> {
    let from_mb: Mailbox = cfg
        .from
        .parse()
        .map_err(|e| format!("Gecersiz 'from' adresi: {}", e))?;
    let to_mb: Mailbox = cfg
        .to
        .parse()
        .map_err(|e| format!("Gecersiz 'to' adresi: {}", e))?;

    let subject = format!(
        "[IDS {}] {} - Saldiran IP: {} ({})",
        analysis.risk_level, analysis.category, ctx.src_ip, ctx.rule_name
    );

    let html_body = render_html_email(ctx, analysis, links);
    let text_body = render_text_email(ctx, analysis, links);

    let email = Message::builder()
        .from(from_mb)
        .to(to_mb)
        .subject(subject)
        .multipart(
            MultiPart::alternative()
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_PLAIN)
                        .body(text_body),
                )
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_HTML)
                        .body(html_body),
                ),
        )
        .map_err(|e| format!("Mail olusturulamadi: {}", e))?;

    let pass = env::var(&cfg.smtp_pass_env).unwrap_or_default();
    let mut builder = if cfg.smtp_port == 465 {
        SmtpTransport::relay(&cfg.smtp_host)
            .map_err(|e| format!("SMTPS baglanti hatasi: {}", e))?
    } else {
        SmtpTransport::starttls_relay(&cfg.smtp_host)
            .map_err(|e| format!("STARTTLS baglanti hatasi: {}", e))?
    };

    builder = builder.port(cfg.smtp_port);
    if !cfg.smtp_user.trim().is_empty() && !pass.is_empty() {
        builder = builder.credentials(Credentials::new(cfg.smtp_user.clone(), pass));
    }

    let mailer = builder.build();
    mailer
        .send(&email)
        .map_err(|e| format!("SMTP gonderim hatasi: {}", e))?;
    Ok(())
}

/// Şemalı, risk rozetli ve uzaktan IPS butonlu HTML e-posta üretir.
pub fn render_html_email(
    ctx: &AlertContext,
    analysis: &AttackAnalysis,
    links: &[ActionLink],
) -> String {
    let ports = match (ctx.src_port, ctx.dst_port) {
        (Some(s), Some(d)) => format!("{} &rarr; {}", s, d),
        (None, Some(d)) => format!("&rarr; {}", d),
        (Some(s), None) => format!("{} &rarr; ?", s),
        (None, None) => "-".to_string(),
    };

    let buttons_html = if links.is_empty() {
        "<p style=\"color:#94a3b8;font-size:13px;\">\
         Uzaktan IPS aksiyon sunucusu (<code>action_server</code>) kapali.</p>"
            .to_string()
    } else {
        let mut html = String::new();
        for link in links {
            let bg = if link.is_block { "#dc2626" } else { "#2563eb" };
            html.push_str(&format!(
                "<a href=\"{}\" style=\"display:inline-block;margin:4px 6px 4px 0;\
                 padding:10px 14px;border-radius:8px;background:{};color:#ffffff;\
                 text-decoration:none;font-weight:600;font-size:13px;\">{}</a>",
                escape_html(&link.url),
                bg,
                escape_html(&link.label)
            ));
        }
        html
    };

    format!(
        "<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"></head>\
         <body style=\"margin:0;padding:20px;background:#0f172a;font-family:Segoe UI,Arial,sans-serif;color:#e2e8f0;\">\
         <div style=\"max-width:640px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:12px;overflow:hidden;\">\
           <div style=\"padding:18px 22px;background:#0b1220;border-bottom:1px solid #334155;\">\
             <span style=\"display:inline-block;padding:4px 10px;border-radius:999px;background:{risk_color};color:#fff;font-size:12px;font-weight:700;\">{risk}</span>\
             <h2 style=\"margin:10px 0 4px 0;color:#f8fafc;font-size:20px;\">IDS Saldiri Bildirimi</h2>\
             <div style=\"color:#94a3b8;font-size:13px;\">Kategori: <strong style=\"color:#e2e8f0;\">{category}</strong> &bull; {ts}</div>\
           </div>\
           <div style=\"padding:20px 22px;\">\
             <table style=\"width:100%;border-collapse:collapse;font-size:14px;margin-bottom:16px;\">\
               <tr><td style=\"padding:8px;border-bottom:1px solid #334155;color:#94a3b8;width:36%;\">Saldiran IP</td>\
                   <td style=\"padding:8px;border-bottom:1px solid #334155;font-weight:700;color:#fca5a5;\">{src_ip}</td></tr>\
               <tr><td style=\"padding:8px;border-bottom:1px solid #334155;color:#94a3b8;\">Hedef IP</td>\
                   <td style=\"padding:8px;border-bottom:1px solid #334155;\">{dst_ip}</td></tr>\
               <tr><td style=\"padding:8px;border-bottom:1px solid #334155;color:#94a3b8;\">Saldiri / Kural</td>\
                   <td style=\"padding:8px;border-bottom:1px solid #334155;font-weight:600;\">{rule} ({sev})</td></tr>\
               <tr><td style=\"padding:8px;border-bottom:1px solid #334155;color:#94a3b8;\">Protokol / Port</td>\
                   <td style=\"padding:8px;border-bottom:1px solid #334155;\">{proto} ({ports})</td></tr>\
             </table>\
             <div style=\"padding:14px;border-radius:8px;background:#0f172a;border:1px solid #334155;margin-bottom:18px;\">\
               <div style=\"font-size:12px;color:#38bdf8;font-weight:700;margin-bottom:6px;\">ANALIZ YORUMU ({source})</div>\
               <p style=\"margin:0 0 8px 0;font-size:14px;line-height:1.5;\">{summary}</p>\
               <p style=\"margin:0;font-size:13px;color:#cbd5e1;\"><strong>Oneri:</strong> {rec}</p>\
             </div>\
             <div style=\"margin-top:10px;\">\
               <div style=\"font-size:13px;color:#94a3b8;margin-bottom:8px;font-weight:600;\">Uzaktan IPS Aksiyonu Secin:</div>\
               {buttons}\
             </div>\
           </div>\
         </div></body></html>",
        risk_color = escape_html(&analysis.risk_color),
        risk = escape_html(&analysis.risk_level),
        category = escape_html(&analysis.category),
        ts = escape_html(&ctx.timestamp),
        src_ip = escape_html(&ctx.src_ip.to_string()),
        dst_ip = escape_html(&ctx.dst_ip.to_string()),
        rule = escape_html(&ctx.rule_name),
        sev = escape_html(&ctx.severity.to_string()),
        proto = escape_html(&ctx.protocol.to_string()),
        ports = ports,
        source = escape_html(&analysis.source),
        summary = escape_html(&analysis.summary),
        rec = escape_html(&analysis.recommendation),
        buttons = buttons_html,
    )
}

pub fn render_text_email(
    ctx: &AlertContext,
    analysis: &AttackAnalysis,
    links: &[ActionLink],
) -> String {
    let mut out = format!(
        "IDS SALDIRI BILDIRIMI\n\
         Kategori   : {}\n\
         Risk       : {}\n\
         Zaman      : {}\n\
         Saldiran IP: {}\n\
         Hedef IP   : {}\n\
         Saldiri    : {} ({})\n\
         Protokol   : {}\n\
         Yorum ({}) : {}\n\
         Oneri      : {}\n",
        analysis.category,
        analysis.risk_level,
        ctx.timestamp,
        ctx.src_ip,
        ctx.dst_ip,
        ctx.rule_name,
        ctx.severity,
        ctx.protocol,
        analysis.source,
        analysis.summary,
        analysis.recommendation,
    );

    if !links.is_empty() {
        out.push_str("\nUzaktan IPS Aksiyonlari:\n");
        for link in links {
            out.push_str(&format!("- {}: {}\n", link.label, link.url));
        }
    }
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::Protocol;
    use std::net::Ipv4Addr;

    #[test]
    fn test_html_email_contains_ip_category_and_5_actions() {
        let ip: IpAddr = Ipv4Addr::new(203, 0, 113, 77).into();
        let ctx = AlertContext {
            src_ip: ip,
            dst_ip: Ipv4Addr::new(192, 168, 1, 10).into(),
            protocol: Protocol::TCP,
            src_port: Some(41234),
            dst_port: Some(4444),
            rule_name: "SYN_FLOOD".to_string(),
            severity: Severity::Alert,
            timestamp: "2026-12-17 21:55:00".to_string(),
        };
        let analysis = ai_analyst::fallback_analyze(&ctx);
        let links = action_server::build_action_links("http://100.64.0.1:8080", b"sec", ip, 3600);
        let html = render_html_email(&ctx, &analysis, &links);

        assert!(html.contains("203.0.113.77"));
        assert!(html.contains("DDoS / TCP SYN Flood"));
        assert!(html.contains("IP'yi Engelle"));
        assert!(html.contains("1 Saat Delay"));
        assert!(html.contains("5 Saat Delay"));
        assert!(html.contains("10 Saat Delay"));
        assert!(html.contains("24 Saat Delay"));
    }
}

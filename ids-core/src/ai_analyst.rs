use std::env;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::AiAnalystConfig;
use crate::parser::Protocol;
use crate::rules::Severity;

/// AI veya kural tabanli analiz icin olay baglami.
#[derive(Debug, Clone)]
pub struct AlertContext {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub rule_name: String,
    pub severity: Severity,
    pub timestamp: String,
}

/// Saldiri yorumlama sonucu (mail sablonunda kullanilir).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackAnalysis {
    pub category: String,
    pub risk_level: String,
    pub risk_color: String,
    pub summary: String,
    pub recommendation: String,
    pub source: String,
}

#[derive(Debug, Deserialize)]
struct LlmAnalysisJson {
    category: Option<String>,
    risk_level: Option<String>,
    summary: Option<String>,
    recommendation: Option<String>,
}

#[derive(Debug, Serialize)]
struct OllamaRequest<'a> {
    model: &'a str,
    prompt: &'a str,
    stream: bool,
    format: &'a str,
}

#[derive(Debug, Deserialize)]
struct OllamaResponse {
    response: Option<String>,
}

#[derive(Debug, Serialize)]
struct OpenAiMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Debug, Serialize)]
struct OpenAiRequest<'a> {
    model: &'a str,
    messages: Vec<OpenAiMessage<'a>>,
    temperature: f32,
}

#[derive(Debug, Deserialize)]
struct OpenAiChoice {
    message: Option<OpenAiChoiceMessage>,
}

#[derive(Debug, Deserialize)]
struct OpenAiChoiceMessage {
    content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenAiResponse {
    choices: Option<Vec<OpenAiChoice>>,
}

/// Saldiriyi yapilandirmaya gore AI veya kural tabanli yorumla.
pub fn analyze(cfg: &AiAnalystConfig, ctx: &AlertContext) -> AttackAnalysis {
    let mut base = fallback_analyze(ctx);
    if !cfg.enabled {
        return base;
    }

    let provider = cfg.provider.trim().to_ascii_lowercase();
    if provider.is_empty() || provider == "fallback" {
        return base;
    }

    let prompt = build_prompt(ctx);
    let timeout = Duration::from_secs(cfg.timeout_secs.max(2));

    let raw_json = match provider.as_str() {
        "ollama" => query_ollama(&cfg.endpoint, &cfg.model, &prompt, timeout),
        "openai" => {
            let api_key = env::var(&cfg.api_key_env).unwrap_or_default();
            if api_key.trim().is_empty() {
                None
            } else {
                query_openai(&cfg.endpoint, &cfg.model, &api_key, &prompt, timeout)
            }
        }
        _ => None,
    };

    if let Some(text) = raw_json
        && let Some(parsed) = parse_llm_json(&text)
    {
        if let Some(cat) = non_empty(parsed.category) {
            base.category = cat;
        }
        if let Some(risk) = non_empty(parsed.risk_level) {
            base.risk_color = color_for_risk(&risk).to_string();
            base.risk_level = risk;
        }
        if let Some(summary) = non_empty(parsed.summary) {
            base.summary = summary;
        }
        if let Some(rec) = non_empty(parsed.recommendation) {
            base.recommendation = rec;
        }
        base.source = format!("ai:{}", provider);
    }

    base
}

/// Ag veya API olmadiginda kullanilan deterministik kural tabanli yorum.
pub fn fallback_analyze(ctx: &AlertContext) -> AttackAnalysis {
    let upper = ctx.rule_name.to_ascii_uppercase();
    let dst_port_str = ctx
        .dst_port
        .map(|p| format!(" (hedef port {})", p))
        .unwrap_or_default();

    let (category, risk_level, summary, recommendation) = if upper.contains("SYN_FLOOD") {
        (
            "DDoS / TCP SYN Flood".to_string(),
            "KRITIK".to_string(),
            format!(
                "{} adresi kisa surede cok sayida TCP SYN paketi gondererek baglanti tablosunu doldurmaya calisiyor.",
                ctx.src_ip
            ),
            "10 saat veya 24 saat delay ya da dogrudan IP engelleme onerilir.".to_string(),
        )
    } else if upper.contains("ICMP") && upper.contains("FLOOD") {
        (
            "DDoS / ICMP Flood".to_string(),
            "KRITIK".to_string(),
            format!(
                "{} adresi yuksek hacimli Echo Request trafigi ile bant genisligini ve sistemi yoruyor.",
                ctx.src_ip
            ),
            "5 saat veya 24 saat delay atmaniz ya da IP'yi engellemeniz onerilir.".to_string(),
        )
    } else if upper.contains("PORT_SCAN") {
        let risk = if ctx.severity == Severity::Alert {
            "YUKSEK"
        } else {
            "ORTA"
        };
        (
            "Kesif / Port Taramasi".to_string(),
            risk.to_string(),
            format!(
                "{} adresi acik servisleri tespit etmek icin birden fazla porta baglanti denemesi yapiyor.",
                ctx.src_ip
            ),
            "Ilk adimda 1 saat veya 5 saat delay uygulayip loglari izlemeniz onerilir.".to_string(),
        )
    } else if upper.contains("ARP_SPOOF")
        || upper.contains("ND_SPOOF")
        || upper.contains("ND_RA_SPOOF")
        || upper.contains("ND_REDIRECT_SPOOF")
    {
        (
            "L2 / ARP-ND Sahteleme".to_string(),
            "YUKSEK".to_string(),
            format!(
                "{} ile iliskili MAC/yonlendirici tutarsizligi tespit edildi; yerel agda ortadaki adam (MITM) riski olabilir.",
                ctx.src_ip
            ),
            "L2 saldirisi oldugu icin yerel ag cihazlarini ve DHCP/ARP tablosunu kontrol edin.".to_string(),
        )
    } else if upper.contains("IP_SPOOF") {
        (
            "IP Sahteleme (TTL Anomalisi)".to_string(),
            "YUKSEK".to_string(),
            format!(
                "{} adresinden gelen paketlerde ani TTL/Hop-Limit degisimi goruldu; kaynak IP taklidi olabilir.",
                ctx.src_ip
            ),
            "Trafik kaynağini dogrulayana kadar 5 saat veya 10 saat delay uygulayabilirsiniz.".to_string(),
        )
    } else if upper.contains("ZARARLI") || upper.contains("DANGEROUS") || ctx.dst_port.is_some() {
        let risk = match ctx.severity {
            Severity::Alert => "YUKSEK",
            Severity::Warn => "ORTA",
            Severity::Info => "DUSUK",
        };
        (
            "Supheli Port / C2 Trafigi".to_string(),
            risk.to_string(),
            format!(
                "{} adresinden supheli hedefe{} {} trafigi tespit edildi ({}).",
                ctx.src_ip, dst_port_str, ctx.protocol, ctx.rule_name
            ),
            "Hedef servis meşru degilse IP'yi engellemeniz veya 24 saat delay atmaniz onerilir."
                .to_string(),
        )
    } else {
        let risk = match ctx.severity {
            Severity::Alert => "YUKSEK",
            Severity::Warn => "ORTA",
            Severity::Info => "DUSUK",
        };
        (
            "Genel Guvenlik Olayi".to_string(),
            risk.to_string(),
            format!(
                "{} adresinden {} kuralini tetikleyen {} trafigi algilandi.",
                ctx.src_ip, ctx.rule_name, ctx.protocol
            ),
            "Duruma gore 1-5 saat delay veya engelleme uygulayabilirsiniz.".to_string(),
        )
    };

    AttackAnalysis {
        category,
        risk_color: color_for_risk(&risk_level).to_string(),
        risk_level,
        summary,
        recommendation,
        source: "kural-tabanli".to_string(),
    }
}

fn color_for_risk(risk: &str) -> &'static str {
    let upper = risk.to_ascii_uppercase();
    if upper.contains("KRITIK") || upper.contains("CRITICAL") {
        "#dc2626"
    } else if upper.contains("YUKSEK") || upper.contains("HIGH") {
        "#ea580c"
    } else if upper.contains("ORTA") || upper.contains("MEDIUM") {
        "#d97706"
    } else {
        "#2563eb"
    }
}

fn non_empty(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn build_prompt(ctx: &AlertContext) -> String {
    format!(
        "Sen bir siber guvenlik (SOC) analistisin. Asagidaki IDS alarmi icin yalnizca gecerli JSON dondur.\n\
         Alanlar: category (kisa Turkce kategori), risk_level (KRITIK|YUKSEK|ORTA|DUSUK), \
         summary (1-2 cumle Turkce yorum), recommendation (1 cumle Turkce aksiyon onerisi).\n\
         Olay: kural={}, seviye={}, kaynak_ip={}, hedef_ip={}, protokol={}, kaynak_port={:?}, hedef_port={:?}, zaman={}",
        ctx.rule_name,
        ctx.severity,
        ctx.src_ip,
        ctx.dst_ip,
        ctx.protocol,
        ctx.src_port,
        ctx.dst_port,
        ctx.timestamp
    )
}

fn query_ollama(endpoint: &str, model: &str, prompt: &str, timeout: Duration) -> Option<String> {
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();
    let body = OllamaRequest {
        model,
        prompt,
        stream: false,
        format: "json",
    };
    let resp = agent.post(endpoint).send_json(body).ok()?;
    let parsed: OllamaResponse = resp.into_json().ok()?;
    parsed.response
}

fn query_openai(
    endpoint: &str,
    model: &str,
    api_key: &str,
    prompt: &str,
    timeout: Duration,
) -> Option<String> {
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();
    let body = OpenAiRequest {
        model,
        messages: vec![OpenAiMessage {
            role: "user",
            content: prompt,
        }],
        temperature: 0.2,
    };
    let resp = agent
        .post(endpoint)
        .set("Authorization", &format!("Bearer {}", api_key))
        .send_json(body)
        .ok()?;
    let parsed: OpenAiResponse = resp.into_json().ok()?;
    parsed
        .choices?
        .into_iter()
        .next()?
        .message?
        .content
}

fn parse_llm_json(raw: &str) -> Option<LlmAnalysisJson> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<LlmAnalysisJson>(trimmed) {
        return Some(v);
    }
    // Bazi modeller ```json ... ``` blogu icinde donebilir.
    let start = trimmed.find('{')?;
    let end = trimmed.rfind('}')?;
    if end <= start {
        return None;
    }
    serde_json::from_str::<LlmAnalysisJson>(&trimmed[start..=end]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_ctx(rule: &str, severity: Severity) -> AlertContext {
        AlertContext {
            src_ip: Ipv4Addr::new(203, 0, 113, 55).into(),
            dst_ip: Ipv4Addr::new(192, 168, 1, 10).into(),
            protocol: Protocol::TCP,
            src_port: Some(54321),
            dst_port: Some(4444),
            rule_name: rule.to_string(),
            severity,
            timestamp: "2026-12-17 21:55:00".to_string(),
        }
    }

    #[test]
    fn test_fallback_syn_flood_is_critical() {
        let ctx = sample_ctx("SYN_FLOOD", Severity::Alert);
        let analysis = fallback_analyze(&ctx);
        assert_eq!(analysis.risk_level, "KRITIK");
        assert!(analysis.category.contains("SYN Flood"));
        assert_eq!(analysis.source, "kural-tabanli");
    }

    #[test]
    fn test_fallback_port_scan_is_medium_on_warn() {
        let ctx = sample_ctx("PORT_SCAN", Severity::Warn);
        let analysis = fallback_analyze(&ctx);
        assert_eq!(analysis.risk_level, "ORTA");
        assert!(analysis.category.contains("Port"));
    }

    #[test]
    fn test_parse_llm_json_extracts_fenced_block() {
        let raw = "```json\n{\"category\":\"DDoS\",\"risk_level\":\"KRITIK\",\"summary\":\"Test\",\"recommendation\":\"Engelle\"}\n```";
        let parsed = parse_llm_json(raw).expect("JSON cozulmeli");
        assert_eq!(parsed.category.as_deref(), Some("DDoS"));
        assert_eq!(parsed.risk_level.as_deref(), Some("KRITIK"));
    }
}

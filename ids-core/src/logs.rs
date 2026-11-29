use std::fs::{self, OpenOptions};
use std::io::Write;
use chrono::Local;
use colored::*;

/// Tek log dosyasi icin ust boyut (10 MB).
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
const LOG_PATH: &str = "ids.log";

fn should_rotate(size: u64, max: u64) -> bool {
    size >= max
}

/// Log dosyasi ust boyutu asarsa zaman damgali yeni ada tasi.
/// Silme yapilmaz; eski `ids.log.<zaman>` dosyalari elle temizlenebilir.
fn rotate_if_needed(path: &str) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if !should_rotate(meta.len(), MAX_LOG_BYTES) {
        return;
    }

    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let rotated = format!("{}.{}", path, stamp);
    let _ = fs::rename(path, rotated);
}

fn append_to_log(level: &str, timestamp: &str, message: &str) {
    rotate_if_needed(LOG_PATH);
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG_PATH)
    {
        let _ = writeln!(file, "[{}] [{}] {}", timestamp, level, message);
    }
}

pub fn info(message: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    println!("[{}] [{}] {}", timestamp, "INFO".green().bold(), message);
    append_to_log("INFO", &timestamp, message);
}

pub fn warn(message: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    println!("[{}] [{}] {}", timestamp, "WARN".yellow().bold(), message);
    append_to_log("WARN", &timestamp, message);
}

pub fn alert(message: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    println!("[{}] [{}] {}", timestamp, "ALERT".red().bold(), message);
    append_to_log("ALERT", &timestamp, message);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_should_rotate_threshold() {
        assert!(!should_rotate(MAX_LOG_BYTES - 1, MAX_LOG_BYTES));
        assert!(should_rotate(MAX_LOG_BYTES, MAX_LOG_BYTES));
        assert!(should_rotate(MAX_LOG_BYTES + 1, MAX_LOG_BYTES));
    }
}

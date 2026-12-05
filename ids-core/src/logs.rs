use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use chrono::Local;
use colored::*;

/// Tek log dosyasi icin ust boyut (10 MB).
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_LOG_PATH: &str = "ids.log";

static LOG_PATH: LazyLock<Mutex<PathBuf>> = LazyLock::new(|| Mutex::new(PathBuf::from(DEFAULT_LOG_PATH)));

/// Log dosyasi yolunu ayarla (config'ten cagrilir).
pub fn set_log_path(path: &str) {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut guard) = LOG_PATH.lock() {
        *guard = PathBuf::from(trimmed);
    }
}

fn log_path() -> PathBuf {
    LOG_PATH.lock().map(|g| g.clone()).unwrap_or_else(|_| PathBuf::from(DEFAULT_LOG_PATH))
}

fn should_rotate(size: u64, max: u64) -> bool {
    size >= max
}

/// Log dosyasi ust boyutu asarsa zaman damgali yeni ada tasi.
/// Silme yapilmaz; eski `ids.log.<zaman>` dosyalari elle temizlenebilir.
fn rotate_if_needed(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if !should_rotate(meta.len(), MAX_LOG_BYTES) {
        return;
    }

    let Some(name) = path.file_name() else {
        return;
    };
    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let rotated = path.with_file_name(format!("{}.{}", name.to_string_lossy(), stamp));
    let _ = fs::rename(path, rotated);
}

fn append_to_log(level: &str, timestamp: &str, message: &str) {
    let path = log_path();
    rotate_if_needed(&path);
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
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

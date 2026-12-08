use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use chrono::Local;
use colored::*;

/// Tek log dosyasi icin ust boyut (10 MB).
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
/// Saklanacak en fazla dondurulmus eski log dosyasi sayisi.
const MAX_ROTATED_LOGS: usize = 5;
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

/// Log dosyasi ust boyutu asarsa zaman damgali yeni ada tasi ve
/// en fazla `MAX_ROTATED_LOGS` adet eski dosyayi sakla.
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
    if fs::rename(path, rotated).is_ok() {
        cleanup_old_logs(path, MAX_ROTATED_LOGS);
    }
}

/// Dondurulmus eski log dosyalarindan en yeni `max_keep` tanesini korur,
/// daha eskilerini siler.
fn cleanup_old_logs(path: &Path, max_keep: usize) {
    let Some(base_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    let prefix = format!("{}.", base_name);
    let mut rotated: Vec<(String, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let file_name = e.file_name().to_str()?.to_string();
            if file_name.starts_with(&prefix) && file_name.len() > prefix.len() {
                Some((file_name, e.path()))
            } else {
                None
            }
        })
        .collect();

    if rotated.len() <= max_keep {
        return;
    }

    // Zaman damgali adlar (`ids.log.YYYYMMDD-HHMMSS`) artan sirada eskiden yeniye dizilir.
    rotated.sort_by(|a, b| a.0.cmp(&b.0));
    let remove_count = rotated.len() - max_keep;
    for (_, old_path) in rotated.into_iter().take(remove_count) {
        let _ = fs::remove_file(old_path);
    }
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

    #[test]
    fn test_cleanup_old_logs_keeps_newest() {
        let dir = std::env::temp_dir().join(format!("ids_log_ret_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("gecici klasor");

        let base = dir.join("ids.log");
        for i in 1..=7 {
            let p = dir.join(format!("ids.log.20261208-21000{}", i));
            fs::write(p, b"log").expect("log yaz");
        }

        cleanup_old_logs(&base, 5);

        let remaining: Vec<String> = fs::read_dir(&dir)
            .expect("dizin oku")
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().map(String::from))
            .collect();

        assert_eq!(remaining.len(), 5);
        assert!(!remaining.contains(&"ids.log.20261208-210001".to_string()));
        assert!(!remaining.contains(&"ids.log.20261208-210002".to_string()));
        assert!(remaining.contains(&"ids.log.20261208-210007".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }
}

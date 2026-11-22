use std::fs::OpenOptions;
use std::io::Write;
use chrono::Local;
use colored::*;

fn append_to_log(level: &str, timestamp: &str, message: &str) {
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open("ids.log")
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

use chrono::Local;
use colored::*;

pub fn info(message: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S");
    println!("[{}] [{}] {}", timestamp, "INFO".green().bold(), message);
}

pub fn warn(message: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S");
    println!("[{}] [{}] {}", timestamp, "WARN".yellow().bold(), message);
}

pub fn alert(message: &str) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S");
    println!("[{}] [{}] {}", timestamp, "ALERT".red().bold(), message);
}

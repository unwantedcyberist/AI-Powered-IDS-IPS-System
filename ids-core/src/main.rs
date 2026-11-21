mod logs;

fn main() {
    logs::info("IDS sistemi baslatiliyor...");
    logs::warn("Test uyarisi: Ag trafigi henuz dinlenmiyor.");
    logs::alert("Test alarmi: Supheli hareket algilandi!");
    logs::info("Log modulu basariyla calisiyor.");
}

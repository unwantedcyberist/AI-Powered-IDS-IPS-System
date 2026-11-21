use std::env;

fn main() {
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search=native={}", dir);
    println!("cargo:rustc-link-lib=wpcap");
    println!("cargo:rustc-link-lib=Packet");

    // vertdll.dll yerine doğru synchronization.lib'i bağla
    println!(r#"cargo:rustc-link-arg=C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\synchronization.lib"#);
}

use std::env;

fn main() {
    let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search=native={}", dir);
    println!("cargo:rustc-link-lib=wpcap");
    println!("cargo:rustc-link-lib=Packet");

    // windows_x86_64_msvc icindeki WaitOnAddress -> vertdll.dll baglantisini engellemek icin
    // Windows SDK synchronization.lib'i once bagla ve ilgili sembolleri zorla coz.
    let sdk_sync_lib = find_synchronization_lib();
    if let Some(lib_path) = sdk_sync_lib {
        let out_dir = env::var("OUT_DIR").unwrap();
        let dest = std::path::Path::new(&out_dir).join("winsync.lib");
        if std::fs::copy(&lib_path, &dest).is_ok() {
            println!("cargo:rustc-link-search=native={}", out_dir);
            println!("cargo:rustc-link-lib=static=winsync");
            println!("cargo:rustc-link-arg=/INCLUDE:__imp_WaitOnAddress");
            println!("cargo:rustc-link-arg=/INCLUDE:__imp_WakeByAddressSingle");
            println!("cargo:rustc-link-arg=/INCLUDE:__imp_WakeByAddressAll");
        }
    }
}

fn find_synchronization_lib() -> Option<std::path::PathBuf> {
    let base = std::path::Path::new(r"C:\Program Files (x86)\Windows Kits\10\Lib");
    if let Ok(entries) = std::fs::read_dir(base) {
        let mut versions: Vec<_> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path().join(r"um\x64\synchronization.lib"))
            .filter(|p| p.exists())
            .collect();
        versions.sort();
        return versions.pop();
    }
    None
}

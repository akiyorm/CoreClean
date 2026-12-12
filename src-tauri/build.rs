use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

fn write_manifest_resource(out_dir: &Path) -> PathBuf {
    let [major, minor, patch] = [
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH"),
    ]
    .map(|part| {
        part.parse::<u16>()
            .expect("Windows version components must be between 0 and 65535")
    });
    let windows_version = format!("{major}.{minor}.{patch}.0");
    let manifest = include_str!("CoreClean.exe.manifest.in")
        .replace("@WINDOWS_VERSION@", &windows_version)
        .replace("@APP_VERSION@", APP_VERSION);
    let manifest_path = out_dir.join("CoreClean.exe.manifest");
    fs::write(&manifest_path, manifest).expect("Failed to write the CoreClean Windows manifest");

    let rc_path = out_dir.join("coreclean_bin_manifest.rc");
    let resource_path = manifest_path.display().to_string().replace('\\', "\\\\");
    fs::write(&rc_path, format!("#pragma code_page(65001)\n1 24 \"{resource_path}\"\n"))
        .expect("Failed to write the Windows manifest resource script");
    rc_path
}

fn main() {
    println!("cargo:rerun-if-changed=CoreClean.exe.manifest.in");
    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed=icons");
    let config: serde_json::Value = serde_json::from_str(include_str!("tauri.conf.json"))
        .expect("Failed to read tauri.conf.json");
    assert_eq!(
        config["version"].as_str(),
        Some(APP_VERSION),
        "The Tauri version must match Cargo for consistent Windows version resources"
    );

    // Tauri generates ACLs, VERSIONINFO, and icons. Only the app binary receives our manifest.
    let attributes = tauri_build::Attributes::new()
        .windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    if let Err(err) = tauri_build::try_build(attributes) {
        panic!("Failed to configure Tauri build resources: {err}");
    }

    if env::var_os("CARGO_CFG_TARGET_OS").as_deref() == Some(std::ffi::OsStr::new("windows")) {
        let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
        let bin_rc = write_manifest_resource(&out_dir);
        embed_resource::compile_for(&bin_rc, ["coreclean"], embed_resource::NONE)
            .manifest_required()
            .expect("Failed to embed CoreClean binary UAC + Common-Controls manifest");
    }
}

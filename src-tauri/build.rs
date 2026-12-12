use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn write_manifest_rc(out_dir: &Path, file_name: &str, manifest_xml: &str) -> PathBuf {
    let mut rc_content = String::from("#pragma code_page(65001)\n1 24\n{\n");
    for line in manifest_xml.lines() {
        let escaped = line.trim().replace('"', "\"\"");
        rc_content.push_str(&format!("\" {escaped} \"\n"));
    }
    rc_content.push_str("}\n");

    let rc_path = out_dir.join(file_name);
    fs::write(&rc_path, rc_content).unwrap_or_else(|err| {
        panic!("Failed to write Windows manifest resource {file_name}: {err}")
    });
    rc_path
}

fn main() {
    println!("cargo:rerun-if-changed=CoreClean.exe.manifest");

    // Let tauri-build generate ACLs, VERSIONINFO (1.0.0.0), and icon resources without
    // embedding an app manifest across all targets, preventing duplicate manifest warnings
    // and keeping unit test harnesses free of requireAdministrator (os error 740).
    let attributes = tauri_build::Attributes::new()
        .windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    if let Err(err) = tauri_build::try_build(attributes) {
        panic!("Failed to configure Tauri build resources: {err}");
    }

    if env::var_os("CARGO_CFG_TARGET_OS").as_deref() == Some(std::ffi::OsStr::new("windows")) {
        let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set"));
        let bin_manifest = include_str!("CoreClean.exe.manifest");
        let bin_rc = write_manifest_rc(&out_dir, "coreclean_bin_manifest.rc", bin_manifest);
        embed_resource::compile_for(&bin_rc, ["coreclean"], embed_resource::NONE)
            .manifest_required()
            .expect("Failed to embed CoreClean binary UAC + Common-Controls manifest");
    }
}

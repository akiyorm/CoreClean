use bytemuck::{Pod, Zeroable};

/// Application identity and Cargo package version.
pub const APP_NAME: &str = "CoreClean";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_TITLE: &str = concat!("CoreClean v", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Copy, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CleanerCautionLevel {
    Info,
    Warning,
}

/// One cleaner rule and its effective selection, scope, and application presence.
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CleanerRuleView {
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub group: Option<String>,
    pub description: String,
    pub caution_note: Option<String>,
    pub caution_level: Option<CleanerCautionLevel>,
    pub detected: bool,
    pub default_enabled: bool,
    pub enabled: bool,
    pub overridden: bool,
    pub primary_target_path: Option<String>,
    pub additional_target_count: usize,
    pub targets: Vec<String>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub min_size_bytes: Option<u64>,
    pub max_size_bytes: Option<u64>,
    pub min_age_days: Option<u32>,
}

/// Binary IPC node layout shared between the Rust backend and the WebGL2 instanced renderer.
///
/// Every instance occupies exactly 32 bytes (8 x `f32`, C-compatible layout).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Pod, Zeroable)]
pub struct GpuNode {
    /// Normalized world X coordinate (`0.0..=1.0`).
    pub x: f32,
    /// Normalized world Y coordinate (`0.0..=1.0`).
    pub y: f32,
    /// Normalized bounding box width.
    pub w: f32,
    /// Normalized bounding box height.
    pub h: f32,
    /// Directory hierarchy depth for Semantic Zoom LOD.
    pub depth: f32,
    /// Category index (`0`: System, `1`: Applications, `2`: User Data, `3`: Media/Games).
    pub category_id: f32,
    /// Bitmask (`1.0`: JUNK, `2.0`: LOCKED, `4.0`: DIRECTORY).
    pub flags: f32,
    /// Byte density / thermal glow intensity (`0.0..=1.0`).
    pub heat: f32,
}

const _: () = assert!(std::mem::size_of::<GpuNode>() == 32);
const _: () = assert!(std::mem::align_of::<GpuNode>() == 4);

/// Casts a contiguous slice of `GpuNode` structs into raw bytes without heap copies.
#[must_use]
pub fn gpu_nodes_as_bytes(nodes: &[GpuNode]) -> &[u8] {
    bytemuck::cast_slice(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_config_versions_match_cargo() {
        for (name, source) in [
            ("package.json", include_str!("../../package.json")),
            ("tauri.conf.json", include_str!("../tauri.conf.json")),
        ] {
            let config: serde_json::Value = serde_json::from_str(source).unwrap();
            assert_eq!(config["version"].as_str(), Some(APP_VERSION), "{name}");
        }
        let lock: serde_json::Value = serde_json::from_str(include_str!("../../package-lock.json")).unwrap();
        assert_eq!(lock["version"].as_str(), Some(APP_VERSION));
        assert_eq!(lock["packages"][""]["version"].as_str(), Some(APP_VERSION));
    }

    #[cfg(windows)]
    fn windows_package_version() -> String {
        format!(
            "{}.{}.{}.0",
            env!("CARGO_PKG_VERSION_MAJOR"),
            env!("CARGO_PKG_VERSION_MINOR"),
            env!("CARGO_PKG_VERSION_PATCH")
        )
    }

    #[cfg(windows)]
    #[test]
    fn generated_windows_manifest_matches_the_package_version() {
        let manifest = include_str!(concat!(env!("OUT_DIR"), "/CoreClean.exe.manifest"));
        let identity = manifest.split_once("<assemblyIdentity").unwrap().1;
        let identity = identity.split_once("/>").unwrap().0;
        assert!(identity.contains(&format!("version=\"{}\"", windows_package_version())));
        assert!(identity.contains("name=\"CoreClean\""));
        assert!(manifest.contains(&format!("<description>{APP_TITLE} ")));
        assert!(manifest.contains("requestedExecutionLevel level=\"asInvoker\""));
        assert!(!manifest.contains("@WINDOWS_VERSION@"));
        assert!(!manifest.contains("@APP_VERSION@"));
    }

    #[cfg(windows)]
    #[test]
    fn inno_definitions_match_cargo_and_feed_installer_metadata() {
        use std::{os::windows::process::CommandExt, path::Path, process::Command};

        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("windows/build-inno.ps1");
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(script)
            .arg("-VersionDefinitionsOnly")
            .creation_flags(0x0800_0000)
            .output()
            .expect("Read Inno version definitions without invoking the installer compiler");
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let definitions = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            definitions.lines().collect::<Vec<_>>(),
            [
                format!("/DAppVersion={APP_VERSION}"),
                format!("/DAppWindowsVersion={}", windows_package_version()),
            ]
        );

        let setup = include_str!("../windows/CoreClean.iss");
        for directive in [
            "AppVersion={#AppVersion}",
            "OutputBaseFilename=CoreClean_v{#AppVersion}-setup",
            "VersionInfoVersion={#AppWindowsVersion}",
            "VersionInfoProductVersion={#AppWindowsVersion}",
            "VersionInfoTextVersion={#AppVersion}",
            "VersionInfoProductTextVersion={#AppVersion}",
        ] {
            assert!(setup.lines().any(|line| line == directive), "{directive}");
        }
    }

    #[test]
    fn gpu_node_size_and_alignment_are_locked() {
        assert_eq!(std::mem::size_of::<GpuNode>(), 32);
        assert_eq!(std::mem::align_of::<GpuNode>(), 4);
    }

    #[test]
    fn gpu_node_casts_cleanly_to_bytes() {
        let node = GpuNode {
            x: 0.25,
            y: 0.5,
            w: 0.125,
            h: 0.0625,
            depth: 2.0,
            category_id: 1.0,
            flags: 5.0,
            heat: 0.75,
        };
        let bytes = gpu_nodes_as_bytes(std::slice::from_ref(&node));
        assert_eq!(bytes.len(), 32);
        let roundtrip: &[GpuNode] = bytemuck::cast_slice(bytes);
        assert_eq!(roundtrip[0], node);
    }
}

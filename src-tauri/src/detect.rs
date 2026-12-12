//! Host capability detection for the deterministic cleaner catalog.
//!
//! A cleaner rule may declare a `requires` key (an installed browser, an application family, or a
//! GPU vendor). Rules whose capability is absent on this host are never listed in the settings tree
//! and never evaluated, so an AMD machine is not offered NVIDIA cache paths and an Edge-only
//! machine is not offered Opera paths.

use std::collections::BTreeSet;
use std::path::Path;

use crate::cleaner::expand_env_vars;

/// Every capability key that `rules/cleaners.toml` is allowed to require.
pub const KNOWN_CAPABILITIES: &[&str] = &[
    "adobe", "amd", "brave", "chrome", "discord", "firefox", "intel", "msedge", "nvidia", "opera",
    "spotify",
];

/// Returns the lowercase capability keys that are present on this host.
#[must_use]
pub fn detect_capabilities() -> BTreeSet<String> {
    let mut capabilities = BTreeSet::new();

    // Installed browsers, detected from their application directories.
    detect(
        &mut capabilities,
        "chrome",
        &[
            r"%PROGRAMFILES%\Google\Chrome\Application",
            r"%PROGRAMFILES(X86)%\Google\Chrome\Application",
            r"%LOCALAPPDATA%\Google\Chrome\Application",
        ],
    );
    detect(
        &mut capabilities,
        "msedge",
        &[
            r"%PROGRAMFILES(X86)%\Microsoft\Edge\Application",
            r"%PROGRAMFILES%\Microsoft\Edge\Application",
        ],
    );
    detect(
        &mut capabilities,
        "opera",
        &[
            r"%LOCALAPPDATA%\Programs\Opera",
            r"%APPDATA%\Opera Software",
        ],
    );
    detect(
        &mut capabilities,
        "firefox",
        &[
            r"%PROGRAMFILES%\Mozilla Firefox",
            r"%PROGRAMFILES(X86)%\Mozilla Firefox",
        ],
    );
    detect(
        &mut capabilities,
        "brave",
        &[
            r"%PROGRAMFILES%\BraveSoftware",
            r"%LOCALAPPDATA%\BraveSoftware",
        ],
    );

    // Applications that keep large local caches.
    detect(
        &mut capabilities,
        "spotify",
        &[
            r"%APPDATA%\Spotify",
            r"%LOCALAPPDATA%\Microsoft\WindowsApps\Spotify.exe",
        ],
    );
    detect(
        &mut capabilities,
        "discord",
        &[r"%APPDATA%\discord", r"%LOCALAPPDATA%\Discord"],
    );
    detect(
        &mut capabilities,
        "adobe",
        &[r"%PROGRAMFILES%\Adobe", r"%PROGRAMFILES(X86)%\Adobe"],
    );

    // GPU vendors, detected from the display driver libraries each vendor installs into System32.
    // Application folders are deliberately not used: chipset utilities can create `Program Files`
    // folders for a vendor that has no display adapter in the machine.
    detect(
        &mut capabilities,
        "nvidia",
        &[
            r"%WINDIR%\System32\nvapi64.dll",
            r"%WINDIR%\System32\nvldumdx.dll",
        ],
    );
    detect(
        &mut capabilities,
        "amd",
        &[
            r"%WINDIR%\System32\amdxc64.dll",
            r"%WINDIR%\System32\aticfx64.dll",
            r"%WINDIR%\System32\amdvlk64.dll",
        ],
    );
    detect(
        &mut capabilities,
        "intel",
        &[
            r"%WINDIR%\System32\igc64.dll",
            r"%WINDIR%\System32\igdumdim64.dll",
            r"%WINDIR%\System32\igd12umd64.dll",
            r"%WINDIR%\System32\igd10iumd64.dll",
        ],
    );

    capabilities
}

fn detect(capabilities: &mut BTreeSet<String>, key: &str, candidates: &[&str]) {
    if candidates
        .iter()
        .any(|candidate| Path::new(&expand_env_vars(candidate)).exists())
    {
        capabilities.insert(String::from(key));
    }
}

/// `true` when the rule needs no capability or the required capability is present on this host.
#[must_use]
pub fn capability_available(required: Option<&str>, capabilities: &BTreeSet<String>) -> bool {
    match required {
        None => true,
        Some(key) => {
            let normalized = key.trim().to_ascii_lowercase();
            normalized.is_empty() || capabilities.contains(normalized.as_str())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cleaner::load_cleaner_ruleset;

    #[test]
    fn capability_gate_follows_the_detected_host() {
        let mut capabilities = BTreeSet::new();
        assert!(capability_available(None, &capabilities));
        assert!(!capability_available(Some("nvidia"), &capabilities));

        capabilities.insert(String::from("nvidia"));
        assert!(capability_available(Some("NVIDIA"), &capabilities));
        assert!(!capability_available(Some("amd"), &capabilities));
    }

    #[test]
    fn every_catalog_requirement_is_a_known_capability() {
        let ruleset = load_cleaner_ruleset(None).expect("embedded cleaners.toml must parse");
        for rule in &ruleset.cleaner {
            if let Some(required) = rule.requires.as_deref() {
                let normalized = required.trim().to_ascii_lowercase();
                assert!(
                    KNOWN_CAPABILITIES.contains(&normalized.as_str()),
                    "rule '{}' requires unknown capability '{required}'",
                    rule.id
                );
            }
        }
    }
}

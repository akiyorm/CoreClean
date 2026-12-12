//! Host capability detection for the deterministic cleaner catalog.
//!
//! A cleaner rule may declare a `requires` key (an installed browser, an application family, or a
//! GPU vendor). The settings tree combines these known probes with catalog footprints and the
//! installed-app registry. Every probe is an exact lookup, without walking application folders.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::cleaner::{expand_env_vars, CleanerRule};

type Presence = BTreeMap<String, bool>;
const PRESENCE_TTL: Duration = Duration::from_secs(30);

pub(crate) fn settings_presence(rules: &[CleanerRule]) -> Presence {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hash = DefaultHasher::new();
    for rule in rules {
        (&rule.id, &rule.category, &rule.group, &rule.requires).hash(&mut hash);
        for target in &rule.targets {
            (&target.path, target.file_only, &target.action).hash(&mut hash);
        }
    }
    let identity = hash.finish();
    static CACHE: OnceLock<Mutex<Option<(u64, Instant, Presence)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let Ok(mut cached) = cache.lock() else {
        return collect_settings_presence(rules);
    };
    if let Some((key, created, presence)) = cached.as_ref() {
        if *key == identity && created.elapsed() < PRESENCE_TTL {
            return presence.clone();
        }
    }
    let presence = collect_settings_presence(rules);
    *cached = Some((identity, Instant::now(), presence.clone()));
    presence
}

pub(crate) fn presence_key(rule: &CleanerRule) -> &str {
    rule.group.as_deref().unwrap_or(&rule.category)
}

fn built_in(rule: &CleanerRule) -> bool {
    matches!(
        rule.category.as_str(),
        "Windows System" | "Windows Metro Cache"
    ) || matches!(
        presence_key(rule),
        "Windows Defender" | "Windows Explorer" | "Windows Maintenance"
    )
}

fn collect_settings_presence(rules: &[CleanerRule]) -> Presence {
    let mut groups: BTreeMap<&str, Vec<&CleanerRule>> = BTreeMap::new();
    for rule in rules {
        groups.entry(presence_key(rule)).or_default().push(rule);
    }
    let capabilities = detect_capabilities();
    let registry = installed_apps();
    let mut probed = HashMap::new();
    groups
        .into_iter()
        .map(|(group, rules)| {
            let aliases = app_aliases(group);
            let detected = rules.iter().any(|rule| {
                built_in(rule)
                    || rule
                        .requires
                        .as_deref()
                        .is_some_and(|key| capability_available(Some(key), &capabilities))
            }) || aliases.iter().any(|alias| {
                registry
                    .range(alias.clone()..)
                    .take_while(|name| name.starts_with(alias))
                    .any(|name| registry_match(name, alias))
            }) || rules
                .iter()
                .flat_map(|rule| &rule.targets)
                .filter_map(|target| {
                    footprint(&target.path, target.file_only || target.action == "vacuum")
                })
                .any(|(path, file)| {
                    let key = (path.to_ascii_lowercase(), file);
                    *probed.entry(key).or_insert_with(|| {
                        if file {
                            Path::new(&path).is_file()
                        } else {
                            Path::new(&path).is_dir()
                        }
                    })
                });
            (group.to_owned(), detected)
        })
        .collect()
}

fn footprint(template: &str, file_only: bool) -> Option<(String, bool)> {
    let (root, tail) = template.split_once(['\\', '/'])?;
    let normalized_root = root.to_ascii_uppercase();
    let root = match normalized_root.as_str() {
        "%TEMP%" | "%TMP%" | "%WINDIR%" | "%SYSTEMROOT%" | "%DOWNLOADS%" => return None,
        "%LOCALAPPDATA%LOW" => "%LOCALAPPDATALOW%",
        _ => root,
    };
    let template = format!(r"{root}\{tail}");
    let expanded = expand_env_vars(&template);
    if !Path::new(&expanded).is_absolute() || expanded.contains('%') {
        return None;
    }
    let lower = expanded.to_ascii_lowercase().replace('/', "\\");
    if lower.contains(r"\microsoft\windows\") {
        return None;
    }
    let mut probe = expand_env_vars(root)
        .trim_end_matches(['\\', '/'])
        .to_owned();
    let mut segments = tail
        .split(['\\', '/'])
        .filter(|part| !part.is_empty())
        .peekable();
    let mut user_component = false;
    while let Some(segment) = segments.next() {
        if segment == ".." || segment == "." || segment.contains(['*', '?', '[']) {
            return None;
        }
        probe.push('\\');
        probe.push_str(segment);
        if user_component {
            user_component = false;
            continue;
        }
        if segment.eq_ignore_ascii_case("users") {
            user_component = true;
            continue;
        }
        if matches!(
            segment.to_ascii_lowercase().as_str(),
            "downloads" | "windows" | "temp" | "tmp"
        ) {
            return None;
        }
        if !matches!(
            segment.to_ascii_lowercase().as_str(),
            "appdata"
                | "application data"
                | "local"
                | "locallow"
                | "roaming"
                | "virtualstore"
                | "microsoft"
                | "google"
                | "mozilla"
                | "adobe"
                | "apple"
                | "apple computer"
                | "bravesoftware"
                | "opera software"
                | "moonchild productions"
                | "macromedia"
                | "sun"
                | "packages"
                | "programs"
                | "inetcache"
                | "inetcookies"
                | "recent"
                | "documents"
                | "my documents"
                | "desktop"
                | "programdata"
                | "common"
                | "program files"
                | "program files (x86)"
                | "common files"
                | "portable apps"
                | "portableapps"
                | "apps"
                | "profiles"
                | "default"
        ) {
            // Shared parent directories are never evidence by themselves. A file
            // target is evidence only when its full, non-wildcard path is reached.
            let is_leaf = segments.peek().is_none();
            return Some((probe, file_only && is_leaf));
        }
    }
    None
}

fn app_aliases(group: &str) -> Vec<String> {
    let extras: &[&str] = match group {
        "Adobe" => &[
            "Adobe Acrobat",
            "Adobe Premiere",
            "Adobe After Effects",
            "AcroRd32",
        ],
        "Android Studio" => &["studio64", "Gradle"],
        "Brave" => &["Brave Browser"],
        "Google Earth" => &["Google Earth Pro", "googleearth", "googleearthpro"],
        "Google Chrome" => &["chrome"],
        "Java" => &["Java(TM)", "Java SE", "Java 8", "OpenJDK"],
        "Microsoft Edge" => &["msedge"],
        "Mozilla Firefox" => &["firefox"],
        "Microsoft Office" => &["Microsoft 365", "winword", "excel", "powerpnt"],
        "VLC media player" => &["vlc"],
        "Visual Studio Code and forks" => &[
            "Visual Studio Code",
            "Code",
            "VSCodium",
            "Cursor",
            "Windsurf",
            "Antigravity",
            "Devin",
        ],
        "Opera" => &["Opera Stable", "Opera GX", "Opera Crypto Browser"],
        "Vuze/Azureus" => &["Vuze", "Azureus"],
        _ => &[],
    };
    std::iter::once(group)
        .chain(extras.iter().copied())
        .filter(|name| *name != "Adobe")
        .map(|name| name.to_ascii_lowercase())
        .collect()
}

fn registry_match(entry: &str, alias: &str) -> bool {
    if entry == alias {
        return true;
    }
    entry.strip_prefix(alias).is_some_and(|suffix| {
        if !suffix.starts_with([' ', '(']) {
            return false;
        }
        // Installers decorate product names with release channels, versions,
        // architectures, and locales. An arbitrary product suffix is not a match.
        let mut qualifiers = suffix
            .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')'))
            .filter(|part| !part.is_empty() && *part != "-")
            .peekable();
        qualifiers.peek().is_some()
            && qualifiers.all(|part| {
                matches!(
                    part,
                    "beta"
                        | "dev"
                        | "canary"
                        | "nightly"
                        | "esr"
                        | "x64"
                        | "x86"
                        | "arm64"
                        | "32-bit"
                        | "64-bit"
                ) || (part
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_digit())
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || byte == b'.'))
                    || (part.len() == 5
                        && part.as_bytes()[2] == b'-'
                        && part
                            .split('-')
                            .all(|code| code.bytes().all(|byte| byte.is_ascii_lowercase())))
            })
    })
}

fn installed_apps() -> BTreeSet<String> {
    use windows::core::{w, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, RRF_RT_REG_EXPAND_SZ,
        RRF_RT_REG_SZ,
    };
    let mut entries = BTreeSet::new();
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            for (branch, app_paths) in [
                (
                    w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                    false,
                ),
                (
                    w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
                    true,
                ),
            ] {
                let mut key = HKEY::default();
                // SAFETY: Constants and fixed-size output buffers are valid for the registry calls.
                // An opened branch is closed after enumeration. No registry writes are performed.
                unsafe {
                    if RegOpenKeyExW(hive, branch, None, KEY_READ | view, &mut key) != ERROR_SUCCESS
                    {
                        continue;
                    }
                    for index in 0.. {
                        let mut name = [0u16; 256];
                        let mut length = name.len() as u32;
                        let status = RegEnumKeyExW(
                            key,
                            index,
                            Some(PWSTR(name.as_mut_ptr())),
                            &mut length,
                            None,
                            None,
                            None,
                            None,
                        );
                        if status == ERROR_NO_MORE_ITEMS {
                            break;
                        }
                        if status != ERROR_SUCCESS {
                            break;
                        }
                        if app_paths {
                            let exe = String::from_utf16_lossy(&name[..length as usize])
                                .to_ascii_lowercase();
                            if let Some(stem) = exe.strip_suffix(".exe") {
                                entries.insert(stem.to_owned());
                            }
                        }
                        for value in if app_paths {
                            [PCWSTR::null(), w!("Path")]
                        } else {
                            [w!("DisplayName"), w!("InstallLocation")]
                        } {
                            let mut data = [0u16; 1024];
                            let mut bytes = size_of_val(&data) as u32;
                            if RegGetValueW(
                                key,
                                PCWSTR(name.as_ptr()),
                                value,
                                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                                None,
                                Some(data.as_mut_ptr().cast()),
                                Some(&mut bytes),
                            ) == ERROR_SUCCESS
                            {
                                let end = data
                                    .iter()
                                    .position(|&unit| unit == 0)
                                    .unwrap_or(data.len());
                                let raw = String::from_utf16_lossy(&data[..end]);
                                let candidate = if raw.contains(['\\', '/']) {
                                    raw.trim_end_matches(['\\', '/'])
                                        .rsplit(['\\', '/'])
                                        .next()
                                        .unwrap_or("")
                                } else {
                                    &raw
                                };
                                let candidate = candidate.trim().to_ascii_lowercase();
                                if !candidate.is_empty()
                                    && !matches!(
                                        candidate.as_str(),
                                        "application"
                                            | "bin"
                                            | "program files"
                                            | "windows"
                                            | "uninstall"
                                    )
                                {
                                    entries.insert(
                                        candidate
                                            .strip_suffix(".exe")
                                            .unwrap_or(&candidate)
                                            .to_owned(),
                                    );
                                }
                            }
                        }
                    }
                    let _ = RegCloseKey(key);
                }
            }
        }
    }
    entries
}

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
            r"%PROGRAMFILES%\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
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
        &[
            r"%PROGRAMFILES%\Adobe\Acrobat DC\Acrobat\Acrobat.exe",
            r"%PROGRAMFILES(X86)%\Adobe\Acrobat Reader DC\Reader\AcroRd32.exe",
        ],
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
    fn derives_app_footprints_without_probing_shared_roots() {
        assert_eq!(
            footprint(r"D:\AppData\Roaming\Discord\Cache\*", false),
            Some((r"D:\AppData\Roaming\Discord".into(), false))
        );
        assert_eq!(
            footprint(r"D:\Microsoft\Edge\User Data\Default\Cache", false),
            Some((r"D:\Microsoft\Edge".into(), false))
        );
        assert_eq!(
            footprint(r"D:\AppData\Local\Microsoft\Windows\INetCache\*", false),
            None
        );
        assert_eq!(footprint(r"%TEMP%\vendor*.log", true), None);
        assert_eq!(footprint(r"D:\Profiles\*\Cache", false), None);
        assert_eq!(
            footprint(r"D:\PortableApps\FileZilla\Cache", false),
            Some((r"D:\PortableApps\FileZilla".into(), false))
        );
    }

    #[test]
    fn google_earth_footprint_requires_the_product_under_the_vendor_directory() {
        assert_eq!(
            footprint(
                r"D:\Users\Example\AppData\LocalLow\Google\GoogleEarth\dbCache.dat",
                true
            ),
            Some((
                r"D:\Users\Example\AppData\LocalLow\Google\GoogleEarth".into(),
                false
            ))
        );
        for path in [
            r"D:\Users\Example\Documents",
            r"D:\Users\Example\Desktop",
            r"D:\Users\Example\Downloads\BleachBit\cleaners",
            r"D:\ProgramData",
            r"D:\AppData\Roaming\Google",
            r"D:\AppData\Local\Adobe",
            r"D:\AppData\Local\Apple",
        ] {
            assert_eq!(footprint(path, false), None, "{path}");
        }
    }

    #[test]
    fn registry_matches_aliases_without_counting_updaters_or_runtimes() {
        assert!(registry_match("google chrome beta", "google chrome"));
        assert!(registry_match("msedge", "msedge"));
        assert!(app_aliases("Microsoft Office")
            .iter()
            .any(|alias| registry_match("microsoft 365 en-us", alias)));
        assert!(!registry_match(
            "microsoft edge webview2 runtime",
            "microsoft edge"
        ));
        assert!(!registry_match(
            "google chrome update helper",
            "google chrome"
        ));
        let aliases = app_aliases("Google Earth");
        for name in [
            "google earth",
            "google earth pro",
            "google earth pro 7.3 (x64)",
            "googleearth",
        ] {
            assert!(
                aliases.iter().any(|alias| registry_match(name, alias)),
                "{name}"
            );
        }
        for name in [
            "google",
            "google chrome",
            "google earth viewer",
            "google earthling",
        ] {
            assert!(
                !aliases.iter().any(|alias| registry_match(name, alias)),
                "{name}"
            );
        }
    }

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

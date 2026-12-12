use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::ExitCode;

use crate::cleaner::{self, CleanOptions};
use crate::duplicates;
use crate::ipc_types::{APP_NAME, APP_TITLE, APP_VERSION};
use crate::mft;

/// Parsed CLI command mode executed before initializing any GUI window.
#[derive(Debug, PartialEq, Eq)]
pub enum CliAction {
    LaunchGui,
    PrintVersion,
    RunHealthServer {
        port: u16,
    },
    ScanVolume {
        volume: String,
    },
    FindDuplicates {
        volume: String,
        min_size_mb: u64,
        hash: bool,
    },
    CleanDryRun {
        rules_file: Option<String>,
    },
    CleanExecute {
        rules_file: Option<String>,
    },
    MftHelper {
        pipe_name: String,
        volume: String,
        token: String,
    },
}

/// Parses process command-line arguments (skipping argv[0]).
pub fn parse_args<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(CliAction::LaunchGui);
    };

    match first.as_ref() {
        "--version" | "-V" => {
            if let Some(extra) = iter.next() {
                return Err(format!(
                    "Unexpected argument '{}' after --version.",
                    extra.as_ref()
                ));
            }
            Ok(CliAction::PrintVersion)
        }
        "--health-server" => {
            let Some(port_arg) = iter.next() else {
                return Err(String::from(
                    "Missing TCP port argument after --health-server.",
                ));
            };
            if let Some(extra) = iter.next() {
                return Err(format!(
                    "Unexpected argument '{}' after --health-server <port>.",
                    extra.as_ref()
                ));
            }
            let port: u16 = port_arg.as_ref().parse().map_err(|_| {
                format!(
                    "Invalid TCP port '{}': expected 0..=65535.",
                    port_arg.as_ref()
                )
            })?;
            Ok(CliAction::RunHealthServer { port })
        }
        "--scan" => {
            let Some(vol_arg) = iter.next() else {
                return Err(String::from(
                    "Missing volume argument after --scan (e.g., --scan C:).",
                ));
            };
            if let Some(extra) = iter.next() {
                return Err(format!(
                    "Unexpected argument '{}' after --scan <volume>.",
                    extra.as_ref()
                ));
            }
            Ok(CliAction::ScanVolume {
                volume: vol_arg.as_ref().to_owned(),
            })
        }
        "--duplicates" => {
            let Some(vol_arg) = iter.next() else {
                return Err(String::from(
                    "Missing volume argument after --duplicates (e.g., --duplicates C: 1 --hash).",
                ));
            };
            let volume = vol_arg.as_ref().to_owned();
            let mut min_size_mb = 1u64;
            let mut hash = false;
            let mut min_size_seen = false;
            for arg in iter {
                let arg = arg.as_ref();
                if arg == "--hash" {
                    hash = true;
                    continue;
                }
                if min_size_seen {
                    return Err(format!("Unexpected argument '{arg}' after --duplicates."));
                }
                min_size_mb = arg.parse::<u64>().map_err(|_| {
                    format!("Invalid duplicate minimum size '{arg}': expected whole megabytes.")
                })?;
                min_size_seen = true;
            }
            if min_size_mb == 0 || min_size_mb > 4096 {
                return Err(String::from(
                    "Duplicate minimum size must be between 1 and 4096 MB.",
                ));
            }
            Ok(CliAction::FindDuplicates {
                volume,
                min_size_mb,
                hash,
            })
        }
        "--clean-dry-run" => {
            let rules_file = iter.next().map(|s| s.as_ref().to_owned());
            if let Some(extra) = iter.next() {
                return Err(format!(
                    "Unexpected argument '{}' after --clean-dry-run.",
                    extra.as_ref()
                ));
            }
            Ok(CliAction::CleanDryRun { rules_file })
        }
        "--clean-execute" => {
            let rules_file = iter.next().map(|s| s.as_ref().to_owned());
            if let Some(extra) = iter.next() {
                return Err(format!(
                    "Unexpected argument '{}' after --clean-execute.",
                    extra.as_ref()
                ));
            }
            Ok(CliAction::CleanExecute { rules_file })
        }
        "--mft-helper" => {
            let Some(pipe_name) = iter.next() else {
                return Err(String::from("Missing pipe name for --mft-helper."));
            };
            let Some(volume) = iter.next() else {
                return Err(String::from("Missing volume for --mft-helper."));
            };
            let Some(token) = iter.next() else {
                return Err(String::from("Missing session token for --mft-helper."));
            };
            if let Some(extra) = iter.next() {
                return Err(format!(
                    "Unexpected argument '{}' after --mft-helper.",
                    extra.as_ref()
                ));
            }
            Ok(CliAction::MftHelper {
                pipe_name: pipe_name.as_ref().to_owned(),
                volume: volume.as_ref().to_owned(),
                token: token.as_ref().to_owned(),
            })
        }
        other => Err(format!("Unknown CLI option '{other}'.")),
    }
}

/// Executes CLI-only modes without spawning a GUI window.
pub fn handle_cli_args() -> Option<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(args) {
        Ok(CliAction::LaunchGui) => None,
        Ok(CliAction::PrintVersion) => {
            println!("{APP_TITLE}");
            Some(ExitCode::SUCCESS)
        }
        Ok(CliAction::RunHealthServer { port }) => {
            if let Err(err) = run_health_server(port) {
                eprintln!("CoreClean health server error: {err}");
                Some(ExitCode::FAILURE)
            } else {
                Some(ExitCode::SUCCESS)
            }
        }
        Ok(CliAction::ScanVolume { volume }) => match mft::scan_ntfs_volume(&volume) {
            Ok(index) => {
                let summary = index.summary(20);
                println!(
                    "{APP_TITLE} — NTFS MFT Scan Complete for {}",
                    summary.volume
                );
                println!("  Indexed Files      : {}", summary.total_files);
                println!("  Indexed Directories: {}", summary.total_dirs);
                println!(
                    "  Logical Footprint  : {} ({} bytes)",
                    format_bytes_human(summary.total_bytes),
                    summary.total_bytes
                );
                println!("  Elapsed Time       : {} ms", summary.elapsed_ms);
                println!(
                    "  USN Baseline       : {}",
                    if index.journal_id == 0 {
                        String::from("unavailable (incremental updates require a full rescan)")
                    } else {
                        format!(
                            "journal 0x{:016X} @ USN {}",
                            index.journal_id, index.journal_next_usn
                        )
                    }
                );
                println!(
                    "  Top {} Largest Directories:",
                    summary.top_directories.len()
                );
                for (rank, dir) in summary.top_directories.iter().enumerate() {
                    println!(
                        "    {:>2}. {:>10}  {}",
                        rank + 1,
                        format_bytes_human(dir.size_bytes),
                        dir.path
                    );
                }
                Some(ExitCode::SUCCESS)
            }
            Err(err) => {
                eprintln!("CoreClean MFT scan error: {err}");
                Some(ExitCode::FAILURE)
            }
        },
        Ok(CliAction::FindDuplicates {
            volume,
            min_size_mb,
            hash,
        }) => match mft::scan_ntfs_volume(&volume) {
            Ok(index) => {
                let min_size_bytes = min_size_mb.saturating_mul(1024 * 1024);
                println!(
                    "{APP_TITLE} — Duplicate Candidate Analysis for {}",
                    index.volume_root
                );
                let candidates = duplicates::scan_candidates(&index, min_size_bytes);
                println!(
                    "  Minimum Size       : {}",
                    format_bytes_human(min_size_bytes)
                );
                println!("  Files Considered   : {}", candidates.files_considered);
                println!("  Candidate Files    : {}", candidates.candidate_files);
                println!("  Candidate Groups   : {}", candidates.candidate_groups);
                println!(
                    "  Candidate Bytes    : {}",
                    format_bytes_human(candidates.candidate_bytes)
                );
                println!(
                    "  Redundant Upper Bd : {}",
                    format_bytes_human(candidates.redundant_bytes)
                );
                println!("  Narrowing Time     : {} ms", candidates.elapsed_ms);

                if hash {
                    let report = duplicates::find_duplicates(&index, min_size_bytes);
                    println!(
                        "  Hashed Files       : {} ({})",
                        report.hashed_files,
                        format_bytes_human(report.hashed_bytes)
                    );
                    println!("  Duplicate Groups   : {}", report.duplicate_groups);
                    println!("  Duplicate Files    : {}", report.duplicate_files);
                    println!(
                        "  Redundant Size     : {} ({} bytes)",
                        format_bytes_human(report.redundant_bytes),
                        report.redundant_bytes
                    );
                    println!("  Unreadable Skipped : {}", report.skipped_unreadable);
                    println!("  Hashing Time       : {} ms", report.elapsed_ms);
                    println!("  Result             : REPORT ONLY — no file was modified.");
                    for group in report.groups.iter().take(10) {
                        println!(
                            "    - {} copies x {}  sha256 {}",
                            group.copies,
                            format_bytes_human(group.size_bytes),
                            group.sha256
                        );
                        for file in group.files.iter().take(3) {
                            println!("        {}", file.path);
                        }
                    }
                }
                Some(ExitCode::SUCCESS)
            }
            Err(err) => {
                eprintln!("CoreClean duplicate scan error: {err}");
                Some(ExitCode::FAILURE)
            }
        },
        Ok(CliAction::CleanDryRun { rules_file }) => run_cli_clean(false, rules_file),
        Ok(CliAction::CleanExecute { rules_file }) => run_cli_clean(true, rules_file),
        Ok(CliAction::MftHelper {
            pipe_name,
            volume,
            token,
        }) => match crate::platform::serve_mft_helper_pipe(&pipe_name, &volume, &token) {
            Ok(()) => Some(ExitCode::SUCCESS),
            Err(err) => {
                eprintln!("CoreClean MFT helper error: {err}");
                Some(ExitCode::FAILURE)
            }
        },
        Err(err) => {
            eprintln!("CoreClean CLI error: {err}");
            Some(ExitCode::FAILURE)
        }
    }
}

fn run_cli_clean(execute: bool, rules_file: Option<String>) -> Option<ExitCode> {
    let custom_rules_toml = match rules_file {
        Some(path) => match std::fs::read_to_string(&path) {
            Ok(content) => Some(content),
            Err(err) => {
                eprintln!("CoreClean rules file error ('{path}'): {err}");
                return Some(ExitCode::FAILURE);
            }
        },
        None => None,
    };

    let options = CleanOptions {
        execute,
        custom_rules_toml,
        ..Default::default()
    };

    match cleaner::run_cleaner(None, &options) {
        Ok(report) => {
            let mode = if report.dry_run { "DRY-RUN" } else { "EXECUTE" };
            println!("{APP_TITLE} — Deterministic Cleaner [{mode}]");
            println!("  Matched Files    : {}", report.total_matched_files);
            println!(
                "  Reclaimable Size : {} ({} bytes)",
                format_bytes_human(report.total_bytes_targeted),
                report.total_bytes_targeted
            );
            println!(
                "  Freed Size       : {} ({} bytes)",
                format_bytes_human(report.total_bytes_freed),
                report.total_bytes_freed
            );
            println!("  Locked / Guarded : {}", report.total_skipped_locked);
            println!("  Failed Items     : {}", report.total_failed);
            println!("  Blocked Safelist : {}", report.total_blocked_safelist);
            println!("  Identity Verified: {}", report.total_identity_verified);
            println!("  Identity Rejected: {}", report.total_identity_mismatches);
            println!("  Scope Filtered   : {}", report.total_skipped_filtered);
            println!("  Elapsed Time     : {} ms", report.elapsed_ms);
            println!("  Audit Database   : {}", report.audit_log_path);
            for rule in &report.rules {
                println!(
                    "    - [{}] {}: {} files, {} targeted, {} freed ({} locked/guarded, {} failed, {} safelist blocked, {} identity verified, {} identity rejected, {} scope filtered)",
                    rule.category,
                    rule.rule_name,
                    rule.matched_files,
                    format_bytes_human(rule.bytes_targeted),
                    format_bytes_human(rule.bytes_freed),
                    rule.skipped_locked,
                    rule.failed,
                    rule.blocked_safelist,
                    rule.identity_verified,
                    rule.identity_mismatches,
                    rule.skipped_filtered
                );
            }
            for item in &report.issue_items {
                println!(
                    "      [{}] {}: {} ({} bytes)",
                    item.status, item.path, item.action, item.size_bytes
                );
            }
            Some(ExitCode::SUCCESS)
        }
        Err(err) => {
            eprintln!("CoreClean cleaner error: {err}");
            Some(ExitCode::FAILURE)
        }
    }
}

#[must_use]
pub fn format_bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit_idx = 0usize;
    while value >= 1024.0 && unit_idx < UNITS.len() - 1 {
        value /= 1024.0;
        unit_idx += 1;
    }
    if unit_idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit_idx])
    }
}

/// Returns the JSON health check payload for `GET /health`.
#[must_use]
pub fn health_json_payload() -> String {
    format!(r#"{{"status":"ok","app":"{APP_NAME}","version":"{APP_VERSION}"}}"#)
}

/// Formats an HTTP/1.1 response for a single request line.
#[must_use]
pub fn build_http_response(request_line: &str) -> Vec<u8> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let (status_line, content_type, body) = if method == "GET" && path == "/health" {
        ("HTTP/1.1 200 OK", "application/json", health_json_payload())
    } else {
        (
            "HTTP/1.1 404 Not Found",
            "application/json",
            String::from(r#"{"error":"not_found"}"#),
        )
    };

    format!(
        "{status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn run_health_server(port: u16) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener =
        TcpListener::bind(addr).map_err(|err| format!("Failed to bind 127.0.0.1:{port}: {err}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|err| format!("Failed to read bound socket address: {err}"))?;

    println!("CoreClean v{APP_VERSION} health server listening on http://{local_addr}/health");
    let _ = std::io::stdout().flush();

    for stream_res in listener.incoming() {
        match stream_res {
            Ok(stream) => {
                if let Err(err) = handle_connection(stream) {
                    eprintln!("CoreClean health connection error: {err}");
                }
            }
            Err(err) => {
                return Err(format!("Accept loop failed: {err}"));
            }
        }
    }

    Ok(())
}

fn handle_connection(mut stream: TcpStream) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    let bytes_read = reader.read_line(&mut request_line)?;
    if bytes_read == 0 {
        return Ok(());
    }

    let response = build_http_response(request_line.trim_end_matches(['\r', '\n']));
    stream.write_all(&response)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn parses_empty_args_as_gui() {
        let args: [&str; 0] = [];
        assert_eq!(parse_args(args), Ok(CliAction::LaunchGui));
    }

    #[test]
    fn parses_version_flag() {
        assert_eq!(parse_args(["--version"]), Ok(CliAction::PrintVersion));
        assert_eq!(parse_args(["-V"]), Ok(CliAction::PrintVersion));
    }

    #[test]
    fn parses_health_server_port() {
        assert_eq!(
            parse_args(["--health-server", "18080"]),
            Ok(CliAction::RunHealthServer { port: 18080 })
        );
    }

    #[test]
    fn parses_scan_and_clean_flags() {
        assert_eq!(
            parse_args(["--scan", "C:"]),
            Ok(CliAction::ScanVolume {
                volume: String::from("C:")
            })
        );
        assert_eq!(
            parse_args(["--clean-dry-run"]),
            Ok(CliAction::CleanDryRun { rules_file: None })
        );
        assert_eq!(
            parse_args(["--clean-execute", "custom.toml"]),
            Ok(CliAction::CleanExecute {
                rules_file: Some(String::from("custom.toml"))
            })
        );
    }

    #[test]
    fn rejects_invalid_health_server_port() {
        assert!(parse_args(["--health-server"]).is_err());
        assert!(parse_args(["--health-server", "not_a_port"]).is_err());
    }

    #[test]
    fn formats_health_response_with_package_version() {
        let raw = String::from_utf8(build_http_response("GET /health HTTP/1.1"))
            .expect("valid UTF-8 HTTP response");
        assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(raw.ends_with(&format!(
            r#"{{"status":"ok","app":"CoreClean","version":"{}"}}"#,
            env!("CARGO_PKG_VERSION")
        )));
    }

    #[test]
    fn formats_not_found_for_other_routes() {
        let raw = String::from_utf8(build_http_response("GET /unknown HTTP/1.1"))
            .expect("valid UTF-8 HTTP response");
        assert!(raw.starts_with("HTTP/1.1 404 Not Found\r\n"));
    }

    #[test]
    fn health_endpoint_serves_local_http_get() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local health test listener");
        let address = listener.local_addr().expect("read local test address");
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept health request");
            handle_connection(stream).expect("serve health request");
        });

        let mut client = TcpStream::connect(address).expect("connect to local health endpoint");
        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .expect("send health request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .expect("read health response");
        server.join().expect("health server thread completes");

        let response = String::from_utf8(response).expect("health response is UTF-8");
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with(&health_json_payload()));
    }
}

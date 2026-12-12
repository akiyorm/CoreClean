use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::ExitCode;

use crate::cleaner::{self, CleanOptions};
use crate::ipc_types::{APP_NAME, APP_TITLE, APP_VERSION};
use crate::mft;

/// Parsed CLI command mode executed before initializing any GUI window.
#[derive(Debug, PartialEq, Eq)]
pub enum CliAction {
    LaunchGui,
    PrintVersion,
    RunHealthServer { port: u16 },
    ScanVolume { volume: String },
    CleanDryRun { rules_file: Option<String> },
    CleanExecute { rules_file: Option<String> },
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
        Ok(CliAction::CleanDryRun { rules_file }) => run_cli_clean(false, rules_file),
        Ok(CliAction::CleanExecute { rules_file }) => run_cli_clean(true, rules_file),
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
            println!("  Elapsed Time     : {} ms", report.elapsed_ms);
            println!("  Audit Database   : {}", report.audit_log_path);
            for rule in &report.rules {
                println!(
                    "    - [{}] {}: {} files, {} targeted, {} freed ({} locked/guarded, {} failed, {} safelist blocked)",
                    rule.category,
                    rule.rule_name,
                    rule.matched_files,
                    format_bytes_human(rule.bytes_targeted),
                    format_bytes_human(rule.bytes_freed),
                    rule.skipped_locked,
                    rule.failed,
                    rule.blocked_safelist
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
    fn formats_health_response_with_locked_version() {
        let raw = String::from_utf8(build_http_response("GET /health HTTP/1.1"))
            .expect("valid UTF-8 HTTP response");
        assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(raw.ends_with(r#"{"status":"ok","app":"CoreClean","version":"1.0.0"}"#));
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
        assert!(response.ends_with(r#"{"status":"ok","app":"CoreClean","version":"1.0.0"}"#));
    }
}

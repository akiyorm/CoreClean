#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

fn main() -> ExitCode {
    if let Some(code) = coreclean_lib::cli::handle_cli_args() {
        return code;
    }

    coreclean_lib::run();
    ExitCode::SUCCESS
}

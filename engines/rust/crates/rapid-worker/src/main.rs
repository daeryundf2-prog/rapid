use std::env;
use std::process::ExitCode;

use rapidcore::ArtifactRecordV1;

use crate::evtx::{emit_evtx_records, emit_evtx_scan};
use crate::inventory::{emit_evtx_inventory, emit_file_inventory};
use crate::options::ParseOptions;

mod binxml;
mod binxml_value;
mod bytes;
mod evtx;
mod inventory;
mod message;
mod options;

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print_help();
        return Ok(());
    }
    if args == ["--version"] || args == ["version"] {
        println!("rapid-worker {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("evtx-scan") {
        return emit_evtx_scan(&args[1..]);
    }
    if args.first().map(String::as_str) != Some("parse") {
        return Err(format!("unsupported command: {}", args[0]));
    }
    let options = ParseOptions::from_args(&args[1..])?;
    if options.kind == "noop" {
        let record = ArtifactRecordV1::noop(options.case_id, options.source_id, options.source);
        println!("{}", record.to_json_line().map_err(|err| err.to_string())?);
        return Ok(());
    }
    if options.kind == "file-inventory" {
        return emit_file_inventory(options);
    }
    if options.kind == "evtx-inventory" {
        return emit_evtx_inventory(options);
    }
    if options.kind == "evtx-records" {
        return emit_evtx_records(options);
    }
    Err(format!("unsupported parser kind: {}", options.kind))
}

fn print_help() {
    println!(
        "rapid-worker\n\nCommands:\n  --version\n  evtx-scan PATH [--max-records N]\n  parse --kind noop --source PATH [--case-id CASE] [--source-id SOURCE]\n  parse --kind file-inventory --source PATH [--case-id CASE] [--source-id SOURCE] [--max-records N]\n  parse --kind evtx-inventory --source PATH [--case-id CASE] [--source-id SOURCE] [--max-records N]\n  parse --kind evtx-records --source PATH [--case-id CASE] [--source-id SOURCE] [--max-records N]"
    );
}

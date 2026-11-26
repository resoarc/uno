//! Trusted UNØ host CLI. File I/O exists here, never in the UNØ program.
use std::{env, fs, process};

fn usage() -> ! {
    eprintln!("Usage: un0-core check|run FILE.un0");
    process::exit(2);
}
fn main() {
    let mut args = env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| usage());
    let path = args.next().unwrap_or_else(|| usage());
    if args.next().is_some() || !matches!(mode.as_str(), "check" | "run" | "request") {
        usage();
    }
    if !path.ends_with(".un0") {
        eprintln!("UNØ: Expected a .un0 source file");
        process::exit(2);
    }
    let metadata = match fs::metadata(&path) {
        Ok(m) if m.is_file() && m.len() <= un0_core::MAX_SOURCE_BYTES as u64 => m,
        _ => {
            eprintln!("UNØ: Source file missing, not regular or too large");
            process::exit(1);
        }
    };
    let _ = metadata;
    let source = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => { eprintln!("UNØ: Cannot read source: {e}"); process::exit(1); }
    };
    let result = match mode.as_str() {
        "check" => un0_core::parse(&source).map(|stmts| {
            format!("Syntax OK ({} top-level statements).", stmts.len())
        }),
        "run" => un0_core::run(&source),
        "request" => un0_core::server_protocol::handle_stdin(&source),
        _ => unreachable!(),
    };
    match result {
        Ok(s) => {
            if mode == "check" || !s.is_empty() { println!("{s}"); }
        }
        Err(msg) => {
            if mode=="request" && msg.starts_with("business_rule:") {
                let reason=&msg["business_rule:".len()..];
                eprintln!("BUSINESS_RULE:{}",un0_core::server_protocol::hex(reason.as_bytes()));
                process::exit(42);
            }
            eprintln!("UNØ: {msg}"); process::exit(1);
        }
    }
}

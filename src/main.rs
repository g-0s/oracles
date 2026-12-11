#![deny(clippy::all)]

use g_0s_oracles::{audit_workspace, inspect_elf, Budgets};
use std::env;
use std::path::PathBuf;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: g-0s-oracles <audit <workspace_root> | elf <path> <max_bytes> [forbid_fmt]>"
        );
        process::exit(2);
    }

    match args[1].as_str() {
        "audit" => {
            let root = PathBuf::from(args.get(2).map(String::as_str).unwrap_or(".."));
            let budgets_path = root.join("oracles/budgets.toml");
            let budgets = match Budgets::load(&budgets_path) {
                Ok(b) => b,
                Err(e) => {
                    println!(
                        "{{\"event\":\"oracle_audit\",\"status\":\"fail\",\"error\":\"{}\"}}",
                        e
                    );
                    process::exit(1);
                }
            };
            let report = audit_workspace(&root, &budgets);
            for m in &report.metrics {
                println!(
                    "{{\"event\":\"metrics\",\"component\":\"{}\",\"loc\":{},\"unsafe_blocks\":{}}}",
                    m.name, m.loc, m.unsafe_blocks
                );
            }
            if report.violations.is_empty() {
                println!("{{\"event\":\"oracle_audit\",\"status\":\"pass\",\"violations\":0}}");
            } else {
                for v in &report.violations {
                    println!(
                        "{{\"event\":\"violation\",\"detail\":\"{}\"}}",
                        v.replace('"', "'")
                    );
                }
                println!(
                    "{{\"event\":\"oracle_audit\",\"status\":\"fail\",\"violations\":{}}}",
                    report.violations.len()
                );
                process::exit(1);
            }
        }
        "elf" => {
            if args.len() < 4 {
                eprintln!("usage: g-0s-oracles elf <path> <max_bytes> [forbid_fmt]");
                process::exit(2);
            }
            let path = PathBuf::from(&args[2]);
            let max_bytes: usize = args[3].parse().unwrap_or(0);
            let forbid_fmt = args.get(4).map(|s| s == "true").unwrap_or(true);
            match inspect_elf(&path, max_bytes, forbid_fmt) {
                Ok(r) => {
                    println!(
                        "{{\"event\":\"elf_check\",\"status\":\"pass\",\"path\":\"{}\",\"bytes\":{},\"abi_hash\":\"{:#x}\",\"core_fmt\":{}}}",
                        r.path, r.size_bytes, r.meta.abi_schema_hash, r.has_core_fmt
                    );
                }
                Err(e) => {
                    println!(
                        "{{\"event\":\"elf_check\",\"status\":\"fail\",\"error\":\"{}\"}}",
                        e.replace('"', "'")
                    );
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            process::exit(2);
        }
    }
}

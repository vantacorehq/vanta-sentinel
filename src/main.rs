use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "vanta-sentinel", version, about = "Source-to-runtime security and forensic evidence engine")]
struct Cli { #[command(subcommand)] command: Command }

#[derive(Debug, Subcommand)]
enum Command {
    Scan { #[arg(default_value = ".")] path: PathBuf, #[arg(long)] fail_above: Option<u8>, #[arg(long)] json: bool },
    Inspect { snapshot: PathBuf },
    Verify { snapshot: PathBuf },
    Record { #[arg(long)] output: PathBuf, #[arg(last = true, required = true)] command: Vec<String> },
    Replay { snapshot: PathBuf },
    Watch { #[arg(long)] kill_on_leak: bool, #[arg(last = true, required = true)] command: Vec<String> },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Scan { path, fail_above, json } => {
            let report = sentinel_scan::scan_path(&path)?;
            if json { println!("{}", serde_json::to_string_pretty(&report)?); }
            else {
                println!("Slop Score: {:.2}%", report.score);
                println!("Files: {}  Findings: {}", report.files_scanned, report.findings.len());
                for f in &report.findings { println!("{}:{} [{}] {}", f.path, f.line, f.detector, f.message); }
            }
            if fail_above.is_some_and(|limit| report.score > f64::from(limit)) { std::process::exit(2); }
        }
        Command::Inspect { snapshot } => println!("{:#?}", sentinel_core::snapshot::inspect(&snapshot)?),
        Command::Verify { snapshot } => { sentinel_core::snapshot::verify(&snapshot)?; println!("snapshot integrity: valid"); }
        Command::Record { output, command } => sentinel_replay::record(&output, &command)?,
        Command::Replay { snapshot } => sentinel_replay::replay(&snapshot)?,
        Command::Watch { kill_on_leak, command } => sentinel_watch::watch(&command, kill_on_leak)?,
    }
    Ok(())
}

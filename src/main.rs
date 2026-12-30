use anyhow::Result;
use clap::{Parser, Subcommand};
use sentinel_core::policy::Policy;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "vanta-sentinel",
    version,
    about = "Source-to-runtime security and forensic evidence engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        fail_above: Option<u8>,
        #[arg(long)]
        json: bool,
        /// Load scan exclusions and default threshold from a TOML policy.
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    Inspect {
        snapshot: PathBuf,
    },
    Verify {
        snapshot: PathBuf,
    },
    Record {
        #[arg(long)]
        output: PathBuf,
        /// Load capture limits from a TOML policy.
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Replay {
        snapshot: PathBuf,
    },
    Watch {
        #[arg(long)]
        kill_on_leak: bool,
        /// Write integrity-protected process start/exit evidence.
        #[arg(long)]
        events_output: Option<PathBuf>,
        /// Terminate the child if it exceeds this wall-clock limit.
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Load sensitive-path monitoring rules from a TOML policy.
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

fn expand_sensitive_path(value: &str) -> PathBuf {
    let Some(relative) = value.strip_prefix("~/") else {
        return PathBuf::from(value);
    };
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"));
    home.map(|directory| PathBuf::from(directory).join(relative))
        .unwrap_or_else(|| PathBuf::from(value))
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Scan {
            path,
            fail_above,
            json,
            policy,
        } => {
            let policy = policy.as_deref().map(Policy::load).transpose()?;
            let excludes = policy
                .as_ref()
                .map(|value| value.scan.exclude.as_slice())
                .unwrap_or(&[]);
            let report = sentinel_scan::scan_path_with_excludes(&path, excludes)?;
            let threshold =
                fail_above.or_else(|| policy.as_ref().and_then(|value| value.scan.fail_above));
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Slop Score: {:.2}%", report.score);
                println!(
                    "Files: {}  LOC: {}  Bytes: {}  Findings: {}",
                    report.files_scanned,
                    report.lines_scanned,
                    report.bytes_scanned,
                    report.findings.len()
                );
                for f in &report.findings {
                    println!("{}:{} [{}] {}", f.path, f.line, f.detector, f.message);
                }
            }
            if threshold.is_some_and(|limit| report.score > f64::from(limit)) {
                std::process::exit(2);
            }
        }
        Command::Inspect { snapshot } => {
            println!("{:#?}", sentinel_core::snapshot::inspect(&snapshot)?)
        }
        Command::Verify { snapshot } => {
            sentinel_core::snapshot::verify(&snapshot)?;
            println!("snapshot integrity: valid");
        }
        Command::Record {
            output,
            policy,
            command,
        } => {
            let policy = policy.as_deref().map(Policy::load).transpose()?;
            let limit = policy
                .as_ref()
                .and_then(|value| value.capture.max_snapshot_bytes)
                .unwrap_or(64 * 1024 * 1024);
            let redact_environment = policy
                .as_ref()
                .map(|value| value.capture.redact_environment)
                .unwrap_or(true);
            sentinel_replay::record_with_policy(&output, &command, limit, redact_environment)?;
        }
        Command::Replay { snapshot } => sentinel_replay::replay(&snapshot)?,
        Command::Watch {
            kill_on_leak,
            events_output,
            timeout_ms,
            policy,
            command,
        } => {
            let policy = policy.as_deref().map(Policy::load).transpose()?;
            let sensitive_paths: Vec<PathBuf> = policy
                .as_ref()
                .map(|value| {
                    value
                        .watch
                        .sensitive_paths
                        .iter()
                        .map(|path| expand_sensitive_path(path))
                        .collect()
                })
                .unwrap_or_default();
            sentinel_watch::watch(
                &command,
                kill_on_leak,
                events_output.as_deref(),
                timeout_ms.map(std::time::Duration::from_millis),
                &sensitive_paths,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_home_relative_sensitive_paths() {
        let expanded = expand_sensitive_path("~/keys/id.json");
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            assert_eq!(expanded, PathBuf::from(home).join("keys/id.json"));
        } else {
            assert_eq!(expanded, PathBuf::from("~/keys/id.json"));
        }
    }

    #[test]
    fn preserves_absolute_and_project_relative_sensitive_paths() {
        assert_eq!(expand_sensitive_path(".env"), PathBuf::from(".env"));
        let absolute = std::env::temp_dir().join("sentinel-key");
        assert_eq!(
            expand_sensitive_path(absolute.to_str().unwrap()),
            absolute
        );
    }
}

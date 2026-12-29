use anyhow::{bail, Context, Result};
use std::{path::Path, process::Command, time::{SystemTime, UNIX_EPOCH}};
#[derive(serde::Serialize)]
struct CaptureEnvelope<'a> {
    format: &'static str, captured_unix_ns: u128, argv: &'a [String],
    status_code: Option<i32>, stdout: String, stderr: String, replay_class: &'static str,
}
pub fn record(output: &Path, command: &[String]) -> Result<()> {
    let (program,args) = command.split_first().context("missing command")?;
    let start = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let result = Command::new(program).args(args).output().with_context(|| format!("running {program}"))?;
    let envelope = CaptureEnvelope {
        format: "vanta-sentinel-process-observation-v1", captured_unix_ns: start, argv: command,
        status_code: result.status.code(), stdout: String::from_utf8_lossy(&result.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&result.stderr).into_owned(), replay_class: "output-observation-only",
    };
    sentinel_core::snapshot::write(output, &serde_json::to_vec(&envelope)?)?;
    Ok(())
}
pub fn replay(snapshot: &Path) -> Result<()> {
    let payload = sentinel_core::snapshot::read_payload(snapshot)?;
    let value: serde_json::Value = serde_json::from_slice(&payload)?;
    if value["replay_class"] != "output-observation-only" { bail!("unsupported replay class"); }
    println!("Captured command: {}", value["argv"]);
    println!("Exit code: {}", value["status_code"]);
    println!("--- stdout ---\n{}", value["stdout"].as_str().unwrap_or_default());
    println!("--- stderr ---\n{}", value["stderr"].as_str().unwrap_or_default());
    eprintln!("Observation replay only; this does not re-execute the process deterministically.");
    Ok(())
}

use anyhow::{bail, Context, Result};
use std::{
    collections::BTreeMap,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_CAPTURE_STREAM_BYTES: usize = 16 * 1024 * 1024;

#[derive(serde::Serialize)]
struct CaptureEnvelope {
    format: &'static str,
    captured_unix_ns: u128,
    argv: Vec<String>,
    status_code: Option<i32>,
    success: bool,
    status_debug: String,
    stdout: String,
    stderr: String,
    stdout_total_bytes: u64,
    stderr_total_bytes: u64,
    stdout_truncated: bool,
    stderr_truncated: bool,
    environment: Option<BTreeMap<String, String>>,
    environment_redacted: bool,
    replay_class: &'static str,
}

fn redact_argv(command: &[String]) -> Vec<String> {
    let sensitive = [
        "password",
        "passwd",
        "secret",
        "secret-key",
        "private-key",
        "token",
        "access-token",
        "access_token",
        "auth-token",
        "auth_token",
        "api-key",
        "api_key",
        "access-key",
    ];
    let mut redact_next = false;
    let mut redacted = Vec::with_capacity(command.len());
    for argument in command {
        if redact_next {
            redacted.push("<redacted>".into());
            redact_next = false;
            continue;
        }
        let lower = argument.to_ascii_lowercase();
        if let Some((key, _)) = lower.split_once('=') {
            if sensitive.iter().any(|marker| key.contains(marker)) {
                let original_key = argument
                    .split_once('=')
                    .map(|(key, _)| key)
                    .unwrap_or(argument);
                redacted.push(format!("{original_key}=<redacted>"));
                continue;
            }
        }
        if sensitive
            .iter()
            .any(|marker| lower == format!("--{marker}") || lower == format!("-{marker}"))
        {
            redacted.push(argument.clone());
            redact_next = true;
        } else {
            redacted.push(argument.clone());
        }
    }
    redacted
}

fn read_capture<R: Read>(mut reader: R, limit: usize) -> Result<(String, u64, bool)> {
    let mut captured = Vec::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        let remaining = limit.saturating_sub(captured.len());
        let keep = remaining.min(read);
        captured.extend_from_slice(&buffer[..keep]);
    }
    let truncated = total > captured.len() as u64;
    Ok((
        String::from_utf8_lossy(&captured).into_owned(),
        total,
        truncated,
    ))
}

pub fn record(output: &Path, command: &[String]) -> Result<()> {
    record_with_policy(output, command, MAX_CAPTURE_STREAM_BYTES as u64 * 2, true)
}

pub fn record_with_limit(output: &Path, command: &[String], max_snapshot_bytes: u64) -> Result<()> {
    record_with_policy(output, command, max_snapshot_bytes, true)
}

pub fn record_with_policy(
    output: &Path,
    command: &[String],
    max_snapshot_bytes: u64,
    redact_environment: bool,
) -> Result<()> {
    anyhow::ensure!(
        max_snapshot_bytes > 0,
        "snapshot capture limit must be greater than zero"
    );
    anyhow::ensure!(
        max_snapshot_bytes <= 64 * 1024 * 1024,
        "snapshot capture limit exceeds VSnap maximum"
    );
    let stream_limit =
        usize::try_from(max_snapshot_bytes / 2).context("capture limit exceeds address space")?;
    let (program, args) = command.split_first().context("missing command")?;
    let environment = if redact_environment {
        None
    } else {
        let mut values = BTreeMap::new();
        let mut total = 0usize;
        for (key, value) in std::env::vars_os() {
            let key = key.to_string_lossy().into_owned();
            let value = value.to_string_lossy().into_owned();
            total = total.saturating_add(key.len()).saturating_add(value.len());
            anyhow::ensure!(
                total <= 1024 * 1024,
                "captured environment exceeds 1 MiB limit"
            );
            values.insert(key, value);
        }
        Some(values)
    };
    let start = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {program}"))?;

    let stdout = child.stdout.take().context("capturing child stdout")?;
    let stderr = child.stderr.take().context("capturing child stderr")?;
    let stdout_reader = thread::Builder::new()
        .name("sentinel-stdout-capture".into())
        .spawn(move || read_capture(stdout, stream_limit))?;
    let stderr_reader = thread::Builder::new()
        .name("sentinel-stderr-capture".into())
        .spawn(move || read_capture(stderr, stream_limit))?;

    let status = child
        .wait()
        .with_context(|| format!("waiting for {program}"))?;
    let (stdout, stdout_total_bytes, stdout_truncated) = stdout_reader
        .join()
        .map_err(|_| anyhow::anyhow!("stdout capture thread panicked"))??;
    let (stderr, stderr_total_bytes, stderr_truncated) = stderr_reader
        .join()
        .map_err(|_| anyhow::anyhow!("stderr capture thread panicked"))??;

    let envelope = CaptureEnvelope {
        format: "vanta-sentinel-process-observation-v1",
        captured_unix_ns: start,
        argv: redact_argv(command),
        status_code: status.code(),
        success: status.success(),
        status_debug: format!("{status:?}"),
        stdout,
        stderr,
        stdout_total_bytes,
        stderr_total_bytes,
        stdout_truncated,
        stderr_truncated,
        environment,
        environment_redacted: redact_environment,
        replay_class: "output-observation-only",
    };
    let payload = serde_json::to_vec(&envelope)?;
    anyhow::ensure!(
        payload.len() as u64 <= max_snapshot_bytes,
        "captured evidence exceeds configured snapshot limit"
    );
    sentinel_core::snapshot::write(output, &payload)?;
    Ok(())
}

pub fn replay(snapshot: &Path) -> Result<()> {
    let payload = sentinel_core::snapshot::read_payload(snapshot)?;
    let value: serde_json::Value = serde_json::from_slice(&payload)?;
    if value["replay_class"] == "output-observation-only" {
        println!("Captured command: {}", value["argv"]);
        println!(
            "Exit code: {}  success={}  status={}",
            value["status_code"], value["success"], value["status_debug"]
        );
        println!(
            "--- stdout ---\n{}",
            value["stdout"].as_str().unwrap_or_default()
        );
        println!(
            "--- stderr ---\n{}",
            value["stderr"].as_str().unwrap_or_default()
        );
        if value["stdout_truncated"] == true || value["stderr_truncated"] == true {
            eprintln!(
                "Capture truncated: stdout={} bytes, stderr={} bytes",
                value["stdout_total_bytes"], value["stderr_total_bytes"]
            );
        }
        eprintln!(
            "Observation replay only; this does not re-execute the process deterministically."
        );
        return Ok(());
    }

    if value["format"] == "vanta-sentinel-runtime-evidence-v2"
        || value["format"] == "vanta-sentinel-process-lifecycle-v1"
    {
        println!("Runtime evidence: {}", value["format"]);
        println!("Started: {}", value["started_unix_ns"]);
        println!("Finished: {}", value["finished_unix_ns"]);
        let events = value["events"]
            .as_array()
            .context("runtime evidence has no event array")?;
        for event in events {
            println!(
                "#{:>6} ts={} pid={} kind={} subject={} detail={}",
                event["sequence"].as_u64().unwrap_or_default(),
                event["timestamp_unix_ns"],
                event["process_id"],
                event["kind"],
                event["subject"].as_str().unwrap_or_default(),
                event["detail"].as_str().unwrap_or_default(),
            );
        }
        return Ok(());
    }

    bail!("unsupported evidence format")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_accepts_runtime_event_evidence() {
        let path = std::env::temp_dir().join(format!(
            "sentinel-runtime-replay-{}.vsnap",
            std::process::id()
        ));
        let evidence = serde_json::json!({
            "format": "vanta-sentinel-runtime-evidence-v2",
            "started_unix_ns": 10,
            "finished_unix_ns": 20,
            "events": [{
                "sequence": 0,
                "timestamp_unix_ns": 10,
                "process_id": 7,
                "kind": "process_start",
                "subject": "worker",
                "detail": "argv_count=1"
            }]
        });
        sentinel_core::snapshot::write(&path, &serde_json::to_vec(&evidence).unwrap()).unwrap();
        assert!(replay(&path).is_ok());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn redacts_sensitive_command_arguments() {
        let args = vec![
            "worker".into(),
            "--api-key".into(),
            "secret-value".into(),
            "--mode=fast".into(),
            "--token=inline-secret".into(),
        ];
        assert_eq!(
            redact_argv(&args),
            vec![
                "worker".to_string(),
                "--api-key".to_string(),
                "<redacted>".to_string(),
                "--mode=fast".to_string(),
                "--token=<redacted>".to_string(),
            ]
        );
    }

    #[test]
    fn capture_is_bounded_and_reports_truncation() {
        let input = vec![b'x'; MAX_CAPTURE_STREAM_BYTES + 32];
        let (captured, total, truncated) =
            read_capture(input.as_slice(), MAX_CAPTURE_STREAM_BYTES).unwrap();
        assert_eq!(captured.len(), MAX_CAPTURE_STREAM_BYTES);
        assert_eq!(total, (MAX_CAPTURE_STREAM_BYTES + 32) as u64);
        assert!(truncated);
    }

    #[test]
    fn records_child_output_into_verified_snapshot() {
        let executable = std::env::current_exe().unwrap();
        let path =
            std::env::temp_dir().join(format!("sentinel-record-{}.vsnap", std::process::id()));
        let command = vec![executable.to_string_lossy().into_owned(), "--list".into()];
        record_with_limit(&path, &command, 1024 * 1024).unwrap();
        let payload = sentinel_core::snapshot::read_payload(&path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(value["replay_class"], "output-observation-only");
        assert_eq!(value["success"], true);
        assert_eq!(value["environment_redacted"], true);
        assert!(value["environment"].is_null());
        assert!(value["stdout_total_bytes"].as_u64().is_some());
        assert!(value["stderr_total_bytes"].as_u64().is_some());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn environment_capture_is_explicitly_opt_in() {
        let executable = std::env::current_exe().unwrap();
        let path = std::env::temp_dir().join(format!("sentinel-env-{}.vsnap", std::process::id()));
        let command = vec![executable.to_string_lossy().into_owned(), "--list".into()];
        record_with_policy(&path, &command, 2 * 1024 * 1024, false).unwrap();
        let payload = sentinel_core::snapshot::read_payload(&path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(value["environment_redacted"], false);
        assert!(value["environment"].is_object());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn record_rejects_zero_snapshot_limit_before_spawning() {
        let result = record_with_limit(Path::new("unused.vsnap"), &["not-started".into()], 0);
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("greater than zero"));
    }

    #[test]
    fn capture_preserves_small_streams() {
        let (captured, total, truncated) =
            read_capture(&b"sentinel"[..], MAX_CAPTURE_STREAM_BYTES).unwrap();
        assert_eq!(captured, "sentinel");
        assert_eq!(total, 8);
        assert!(!truncated);
    }
}

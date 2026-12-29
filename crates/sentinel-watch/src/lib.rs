use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::{
    path::Path,
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use sentinel_core::{
    event::{Event, EventKind},
    snapshot,
};

#[derive(Serialize)]
struct ProcessEvidence {
    format: &'static str,
    started_unix_ns: u128,
    finished_unix_ns: u128,
    events: Vec<Event>,
}

/// Portable child-process supervision with optional integrity-protected lifecycle evidence.
/// This backend does not claim OS-level file or network interception.
pub fn watch(command: &[String], kill_on_leak: bool, evidence_path: Option<&Path>, timeout: Option<Duration>) -> Result<()> {
    let (program, args) = command.split_first().context("missing child command")?;
    if kill_on_leak {
        bail!("--kill-on-leak requires a platform enforcement backend; refusing an unenforced run");
    }

    let started = timestamp_ns()?;
    let mut child = Command::new(program)
        .args(args)
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let process_id = child.id();
    let start_event = Event {
        sequence: 0,
        timestamp_unix_ns: started,
        process_id,
        kind: EventKind::ProcessStart,
        subject: program.clone(),
        detail: format!("argv_count={}", command.len()),
    };

    let deadline = timeout.map(|duration| Instant::now() + duration);
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait().with_context(|| format!("polling {program}"))? {
            break (status, false);
        }
        if deadline.is_some_and(|limit| Instant::now() >= limit) {
            match child.kill() {
                Ok(()) => {
                    let status = child.wait().with_context(|| format!("reaping timed-out process {program}"))?;
                    break (status, true);
                }
                Err(kill_error) => {
                    if let Some(status) = child.try_wait()
                        .with_context(|| format!("checking process {program} after termination race"))?
                    {
                        break (status, false);
                    }
                    return Err(kill_error).with_context(|| format!("terminating timed-out process {program}"));
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let finished = timestamp_ns()?;
    let exit_event = Event {
        sequence: 1,
        timestamp_unix_ns: finished,
        process_id,
        kind: EventKind::ProcessExit,
        subject: program.clone(),
        detail: format!("success={} code={:?} timed_out={timed_out}", status.success(), status.code()),
    };

    if let Some(path) = evidence_path {
        let evidence = ProcessEvidence {
            format: "vanta-sentinel-process-lifecycle-v1",
            started_unix_ns: started,
            finished_unix_ns: finished,
            events: vec![start_event, exit_event],
        };
        snapshot::write(path, &serde_json::to_vec(&evidence)?)?;
    }

    if timed_out {
        bail!("child process exceeded its supervision timeout and was terminated");
    }
    if !status.success() {
        bail!("child process exited with {status}");
    }
    Ok(())
}

fn timestamp_ns() -> Result<u128> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_process_start_and_exit_events() {
        let executable = std::env::current_exe().unwrap();
        let path = std::env::temp_dir().join(format!("sentinel-watch-{}.vsnap", std::process::id()));
        let command = vec![executable.to_string_lossy().into_owned(), "--list".into()];
        watch(&command, false, Some(&path), Some(Duration::from_secs(10))).unwrap();

        let payload = snapshot::read_payload(&path).unwrap();
        let evidence: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(evidence["events"].as_array().unwrap().len(), 2);
        assert_eq!(evidence["events"][0]["kind"], "process_start");
        assert_eq!(evidence["events"][1]["kind"], "process_exit");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn refuses_unavailable_enforcement() {
        let result = watch(&["not-started".into()], true, None, None);
        assert!(result.unwrap_err().to_string().contains("platform enforcement backend"));
    }
}

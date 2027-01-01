use anyhow::{bail, Context, Result};
use notify::{EventKind as NotifyEventKind, RecursiveMode, Watcher};
use sentinel_core::{
    event::{Event, EventKind},
    snapshot,
};
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, TrySendError},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_WATCH_EVENTS: usize = 100_000;
const WATCH_QUEUE_CAPACITY: usize = 4_096;

#[derive(Serialize)]
struct ProcessEvidence {
    format: &'static str,
    started_unix_ns: u128,
    finished_unix_ns: u128,
    events: Vec<Event>,
}

struct WatchTarget {
    path: PathBuf,
    recursive: bool,
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    // Normalize native watcher paths through the nearest existing ancestor.
    // This also supports targets that have not been created yet.
    let mut missing = Vec::new();
    let mut ancestor = absolute.as_path();
    while !ancestor.exists() {
        let name = ancestor
            .file_name()
            .context("path has no existing ancestor")?;
        missing.push(name.to_os_string());
        ancestor = ancestor.parent().context("path has no parent directory")?;
    }
    let mut normalized = std::fs::canonicalize(ancestor)
        .with_context(|| format!("resolving path {}", absolute.display()))?;
    for component in missing.iter().rev() {
        normalized.push(component);
    }
    Ok(normalized)
}

fn watch_root(path: &Path) -> Result<PathBuf> {
    let absolute = absolute_path(path)?;
    if absolute.is_dir() {
        return Ok(absolute);
    }
    let mut root = absolute.clone();
    while !root.exists() {
        if !root.pop() {
            bail!(
                "cannot find an existing parent for sensitive path {}",
                path.display()
            );
        }
    }
    if root.is_file() {
        root.pop();
    }
    if root.as_os_str().is_empty() {
        root = std::env::current_dir()?;
    }
    Ok(root)
}

fn target_matches(target: &WatchTarget, path: &Path) -> bool {
    path == target.path.as_path() || (target.recursive && path.starts_with(&target.path))
}

#[cfg(unix)]
#[test]
fn absolute_path_resolves_symlinked_parent_for_missing_targets() {
    let root = std::env::temp_dir().join(format!("sentinel-path-{}", std::process::id()));
    let alias = root.with_extension("alias");
    std::fs::create_dir_all(&root).unwrap();
    std::os::unix::fs::symlink(&root, &alias).unwrap();

    let expected = std::fs::canonicalize(&root)
        .unwrap()
        .join("not-created-yet");
    let actual = absolute_path(&alias.join("not-created-yet")).unwrap();
    assert_eq!(actual, expected);

    let _ = std::fs::remove_file(alias);
    let _ = std::fs::remove_dir_all(root);
}

type FsReceiver = Receiver<notify::Result<notify::Event>>;
type PathMonitor = (
    Option<notify::RecommendedWatcher>,
    Option<FsReceiver>,
    Vec<WatchTarget>,
    Arc<AtomicU64>,
);

fn start_path_monitor(paths: &[PathBuf]) -> Result<PathMonitor> {
    let lost = Arc::new(AtomicU64::new(0));
    if paths.is_empty() {
        return Ok((None, None, Vec::new(), lost));
    }
    let (sender, receiver) =
        mpsc::sync_channel::<notify::Result<notify::Event>>(WATCH_QUEUE_CAPACITY);
    let dropped = Arc::clone(&lost);
    let mut watcher = notify::recommended_watcher(move |event| {
        if let Err(TrySendError::Full(_)) = sender.try_send(event) {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    })
    .context("creating filesystem notification backend")?;

    let mut targets = Vec::new();
    let mut roots: Vec<(PathBuf, bool)> = Vec::new();
    for path in paths {
        let absolute = absolute_path(path)?;
        let recursive = absolute.is_dir();
        let root = watch_root(&absolute)?;
        if let Some(index) = roots.iter().position(|(existing, _)| existing == &root) {
            roots[index].1 |= recursive;
        } else {
            roots.push((root, recursive));
        }
        targets.push(WatchTarget {
            path: absolute,
            recursive,
        });
    }
    for (root, recursive) in roots {
        watcher
            .watch(
                &root,
                if recursive {
                    RecursiveMode::Recursive
                } else {
                    RecursiveMode::NonRecursive
                },
            )
            .with_context(|| format!("watching sensitive path {}", root.display()))?;
    }
    Ok((Some(watcher), Some(receiver), targets, lost))
}

fn push_event(
    events: &mut Vec<Event>,
    process_id: u32,
    kind: EventKind,
    subject: String,
    detail: String,
) {
    let process_exit = kind == EventKind::ProcessExit;
    let limit = if process_exit {
        MAX_WATCH_EVENTS
    } else {
        MAX_WATCH_EVENTS - 2
    };
    if events.len() < limit {
        events.push(Event {
            sequence: events.len() as u64,
            timestamp_unix_ns: timestamp_ns().unwrap_or_default(),
            process_id,
            kind,
            subject,
            detail,
        });
    } else if !process_exit && events.len() == MAX_WATCH_EVENTS - 2 {
        events.push(Event {
            sequence: events.len() as u64,
            timestamp_unix_ns: timestamp_ns().unwrap_or_default(),
            process_id,
            kind: EventKind::CaptureGap,
            subject: "filesystem-monitor".into(),
            detail: "event_limit_reached".into(),
        });
    }
}

fn drain_filesystem_events(
    receiver: &Receiver<notify::Result<notify::Event>>,
    targets: &[WatchTarget],
    lost: &AtomicU64,
    process_id: u32,
    events: &mut Vec<Event>,
) {
    while let Ok(result) = receiver.try_recv() {
        match result {
            Ok(event) => {
                let change = matches!(
                    &event.kind,
                    NotifyEventKind::Create(_)
                        | NotifyEventKind::Modify(_)
                        | NotifyEventKind::Remove(_)
                );
                if !change {
                    continue;
                }
                for path in event.paths {
                    let path = match absolute_path(&path) {
                        Ok(path) => path,
                        Err(_) => continue,
                    };
                    if targets.iter().any(|target| target_matches(target, &path)) {
                        push_event(
                            events,
                            process_id,
                            EventKind::FileChange,
                            path.display().to_string(),
                            format!("filesystem_change={:?}", event.kind),
                        );
                    }
                }
            }
            Err(error) => push_event(
                events,
                process_id,
                EventKind::CaptureGap,
                "filesystem-monitor".into(),
                format!("notification_error={error}"),
            ),
        }
    }
    let dropped = lost.swap(0, Ordering::Relaxed);
    if dropped > 0 {
        push_event(
            events,
            process_id,
            EventKind::CaptureGap,
            "filesystem-monitor".into(),
            format!("dropped_notifications={dropped}"),
        );
    }
}

/// Supervises a child and records lifecycle plus filesystem changes under configured sensitive paths.
/// File notifications are change observations, not read-access auditing or network interception.
pub fn watch(
    command: &[String],
    kill_on_leak: bool,
    evidence_path: Option<&Path>,
    timeout: Option<Duration>,
    sensitive_paths: &[PathBuf],
) -> Result<()> {
    let (program, args) = command.split_first().context("missing child command")?;
    if kill_on_leak && sensitive_paths.is_empty() {
        bail!("--kill-on-leak requires at least one configured sensitive path");
    }

    let (watcher, receiver, targets, lost) = start_path_monitor(sensitive_paths)?;
    let deadline = timeout
        .map(|duration| {
            Instant::now()
                .checked_add(duration)
                .context("supervision timeout is too large")
        })
        .transpose()?;
    let started = timestamp_ns()?;
    let mut child = Command::new(program)
        .args(args)
        .spawn()
        .with_context(|| format!("starting {program}"))?;
    let process_id = child.id();
    let mut events = Vec::new();
    push_event(
        &mut events,
        process_id,
        EventKind::ProcessStart,
        program.clone(),
        format!("argv_count={}", command.len()),
    );

    let (status, timed_out, mut policy_violation) = loop {
        if let (Some(receiver), Some(_watcher)) = (&receiver, &watcher) {
            drain_filesystem_events(receiver, &targets, &lost, process_id, &mut events);
        }
        if kill_on_leak
            && events.iter().any(|event| {
                event.kind == EventKind::FileChange || event.kind == EventKind::CaptureGap
            })
        {
            match child.kill() {
                Ok(()) => {
                    let status = child
                        .wait()
                        .with_context(|| format!("reaping policy-terminated process {program}"))?;
                    break (status, false, true);
                }
                Err(kill_error) => {
                    if let Some(status) = child.try_wait().with_context(|| {
                        format!("checking process {program} after policy termination race")
                    })? {
                        break (status, false, true);
                    }
                    return Err(kill_error).with_context(|| {
                        format!("terminating policy-violating process {program}")
                    });
                }
            }
        }
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("polling {program}"))?
        {
            break (status, false, false);
        }
        if deadline.is_some_and(|limit| Instant::now() >= limit) {
            match child.kill() {
                Ok(()) => {
                    let status = child
                        .wait()
                        .with_context(|| format!("reaping timed-out process {program}"))?;
                    break (status, true, false);
                }
                Err(kill_error) => {
                    if let Some(status) = child.try_wait().with_context(|| {
                        format!("checking process {program} after termination race")
                    })? {
                        break (status, false, false);
                    }
                    return Err(kill_error)
                        .with_context(|| format!("terminating timed-out process {program}"));
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if let Some(receiver) = &receiver {
        drain_filesystem_events(receiver, &targets, &lost, process_id, &mut events);
    }
    policy_violation |= kill_on_leak
        && events.iter().any(|event| {
            event.kind == EventKind::FileChange || event.kind == EventKind::CaptureGap
        });
    let finished = timestamp_ns()?;
    push_event(
        &mut events,
        process_id,
        EventKind::ProcessExit,
        program.clone(),
        format!(
            "success={} code={:?} timed_out={timed_out} policy_violation={policy_violation}",
            status.success(),
            status.code()
        ),
    );

    if let Some(path) = evidence_path {
        let evidence = ProcessEvidence {
            format: "vanta-sentinel-runtime-evidence-v2",
            started_unix_ns: started,
            finished_unix_ns: finished,
            events,
        };
        snapshot::write(path, &serde_json::to_vec(&evidence)?)?;
    }

    drop(watcher);
    if timed_out {
        bail!("child process exceeded its supervision timeout and was terminated");
    }
    if policy_violation {
        bail!("child process was terminated after a configured sensitive-path change");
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
    #[ignore]
    fn child_sleep_helper() {
        std::thread::sleep(Duration::from_secs(12));
    }

    #[test]
    fn records_sensitive_path_change_notifications() {
        let root = std::env::temp_dir().join(format!("sentinel-monitor-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let evidence_path = root.join("events.vsnap");
        let changed_file = root.join("credential-file");
        let writer_path = changed_file.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            std::fs::write(writer_path, b"changed").unwrap();
        });

        let executable = std::env::current_exe().unwrap();
        let command = vec![
            executable.to_string_lossy().into_owned(),
            "--ignored".into(),
            "--exact".into(),
            "tests::child_sleep_helper".into(),
            "--nocapture".into(),
        ];
        watch(
            &command,
            false,
            Some(&evidence_path),
            Some(Duration::from_secs(20)),
            std::slice::from_ref(&root),
        )
        .unwrap();
        writer.join().unwrap();

        let payload = snapshot::read_payload(&evidence_path).unwrap();
        let evidence: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert!(evidence["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["kind"] == "file_change"
                && event["subject"]
                    .as_str()
                    .is_some_and(|path| path.ends_with("credential-file"))));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn matches_exact_sensitive_files_and_nested_directory_events() {
        let file = WatchTarget {
            path: PathBuf::from("/workspace/.env"),
            recursive: false,
        };
        let directory = WatchTarget {
            path: PathBuf::from("/workspace/.ssh"),
            recursive: true,
        };
        assert!(target_matches(&file, Path::new("/workspace/.env")));
        assert!(!target_matches(&file, Path::new("/workspace/.env.backup")));
        assert!(target_matches(
            &directory,
            Path::new("/workspace/.ssh/id_ed25519")
        ));
        assert!(!target_matches(
            &directory,
            Path::new("/workspace/ssh-copy")
        ));
    }

    #[test]
    fn timeout_terminates_child_and_persists_exit_evidence() {
        let executable = std::env::current_exe().unwrap();
        let path =
            std::env::temp_dir().join(format!("sentinel-timeout-{}.vsnap", std::process::id()));
        let command = vec![
            executable.to_string_lossy().into_owned(),
            "--ignored".into(),
            "--exact".into(),
            "tests::child_sleep_helper".into(),
            "--nocapture".into(),
        ];
        let result = watch(
            &command,
            false,
            Some(&path),
            Some(Duration::from_millis(50)),
            &[],
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("supervision timeout"));
        let payload = snapshot::read_payload(&path).unwrap();
        let evidence: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert!(evidence["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["kind"] == "process_exit"
                && event["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("timed_out=true"))));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn records_process_start_and_exit_events() {
        let executable = std::env::current_exe().unwrap();
        let path =
            std::env::temp_dir().join(format!("sentinel-watch-{}.vsnap", std::process::id()));
        let command = vec![executable.to_string_lossy().into_owned(), "--list".into()];
        watch(
            &command,
            false,
            Some(&path),
            Some(Duration::from_secs(10)),
            &[],
        )
        .unwrap();

        let payload = snapshot::read_payload(&path).unwrap();
        let evidence: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(evidence["events"].as_array().unwrap().len(), 2);
        assert_eq!(evidence["events"][0]["kind"], "process_start");
        assert_eq!(evidence["events"][1]["kind"], "process_exit");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn kill_on_leak_terminates_child_after_sensitive_path_change() {
        let root = std::env::temp_dir().join(format!("sentinel-kill-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let evidence_path = root.join("events.vsnap");
        let changed_file = root.join("credential-file");
        let writer_path = changed_file.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            std::fs::write(writer_path, b"changed").unwrap();
        });

        let executable = std::env::current_exe().unwrap();
        let command = vec![
            executable.to_string_lossy().into_owned(),
            "--ignored".into(),
            "--exact".into(),
            "tests::child_sleep_helper".into(),
            "--nocapture".into(),
        ];
        let result = watch(
            &command,
            true,
            Some(&evidence_path),
            Some(Duration::from_secs(20)),
            std::slice::from_ref(&root),
        );
        writer.join().unwrap();
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("sensitive-path change"));

        let payload = snapshot::read_payload(&evidence_path).unwrap();
        let evidence: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert!(evidence["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["kind"] == "process_exit"
                && event["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("policy_violation=true"))));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn requires_sensitive_paths_for_kill_on_leak() {
        let result = watch(&["not-started".into()], true, None, None, &[]);
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("configured sensitive path"));
    }
}

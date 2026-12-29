use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use walkdir::{DirEntry, WalkDir};

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub path: String,
    pub line: usize,
    pub detector: &'static str,
    pub message: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub findings: Vec<Finding>,
    pub score: f64,
}

const EXTENSIONS: &[&str] = &[
    "rs", "py", "c", "h", "cpp", "hpp", "zig", "ts", "tsx", "js", "jsx",
];
const EXCLUDED_DIRS: &[&str] = &[
    ".git", "target", "node_modules", "vendor", "build", "dist",
];
const MAX_SOURCE_BYTES: u64 = 8 * 1024 * 1024;

fn should_descend(entry: &DirEntry, configured_excludes: &[String]) -> bool {
    if !entry.file_type().is_dir() {
        return true;
    }
    entry.file_name().to_str().is_some_and(|name| {
        !EXCLUDED_DIRS.contains(&name)
            && !configured_excludes.iter().any(|excluded| excluded == name)
    })
}

pub fn scan_path(root: &Path) -> Result<ScanReport> {
    scan_path_with_excludes(root, &[])
}

pub fn scan_path_with_excludes(root: &Path, configured_excludes: &[String]) -> Result<ScanReport> {
    let mut paths = Vec::<PathBuf>::new();
    for entry in WalkDir::new(root).follow_links(false)
        .filter_entry(|entry| should_descend(entry, configured_excludes)) {
        let entry = entry.with_context(|| format!("walking source tree {}", root.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.file_name().to_str()
            .is_some_and(|name| configured_excludes.iter().any(|excluded| excluded == name))
        {
            continue;
        }
        if entry.path().extension().and_then(|value| value.to_str())
            .is_some_and(|extension| EXTENSIONS.contains(&extension))
        {
            let metadata = entry.metadata().with_context(|| format!("stat {}", entry.path().display()))?;
            if metadata.len() > MAX_SOURCE_BYTES {
                bail!("source file {} exceeds {} byte scan limit", entry.path().display(), MAX_SOURCE_BYTES);
            }
            paths.push(entry.into_path());
        }
    }
    paths.sort();

    let results: Result<Vec<(usize, u64, Vec<Finding>)>> = paths
        .par_iter()
        .map(|path| {
            let file = fs::File::open(path)
                .with_context(|| format!("opening source file {}", path.display()))?;
            let mut source = String::new();
            file.take(MAX_SOURCE_BYTES + 1)
                .read_to_string(&mut source)
                .with_context(|| format!("reading source file {}", path.display()))?;
            if source.len() as u64 > MAX_SOURCE_BYTES {
                bail!("source file {} exceeds {} byte scan limit", path.display(), MAX_SOURCE_BYTES);
            }
            let bytes = source.len() as u64;
            Ok((source.lines().count(), bytes, scan_source(path, &source)))
        })
        .collect();

    let results = results?;
    let files_scanned = results.len();
    let total_lines: usize = results.iter().map(|(lines, _, _)| *lines).sum();
    let bytes_scanned = results.iter().map(|(_, bytes, _)| *bytes).sum();
    let mut findings: Vec<Finding> = results
        .into_iter()
        .flat_map(|(_, _, file_findings)| file_findings)
        .collect();
    findings.sort_by(|left, right| left.path.cmp(&right.path)
        .then(left.line.cmp(&right.line))
        .then(left.detector.cmp(right.detector)));

    let weighted: f64 = findings.iter().map(|finding| finding.weight).sum();
    let denominator = (total_lines.max(1) as f64 / 100.0).max(1.0);
    let score = (weighted / denominator).clamp(0.0, 100.0);
    Ok(ScanReport { files_scanned, bytes_scanned, findings, score })
}

fn scan_source(path: &Path, source: &str) -> Vec<Finding> {
    let extension = path.extension().and_then(|value| value.to_str()).unwrap_or("");
    let mut findings = Vec::new();

    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        let mut push = |detector: &'static str, message: &'static str, weight: f64| {
            findings.push(Finding {
                path: path.display().to_string(),
                line: index + 1,
                detector,
                message: message.into(),
                weight,
            });
        };

        let is_stub = match extension {
            "rs" => ["todo!()", "todo!(", "unimplemented!("]
                .iter().any(|needle| trimmed.contains(needle)),
            "py" => trimmed == "pass" || trimmed.starts_with("raise NotImplementedError"),
            _ => trimmed.contains("TODO_IMPLEMENT_ME") || trimmed.contains("NOT_IMPLEMENTED"),
        };
        if is_stub {
            push("stub", "Potential unfinished implementation marker", 3.0);
        }

        // These are deliberately narrow source-pattern checks, not proof of exploitability.
        let compact = lower.chars().filter(|character| !character.is_whitespace()).collect::<String>();
        if compact.contains("danger_accept_invalid_certs(true)")
            || compact.contains("verify=false")
            || compact.contains("cert_none")
        {
            push("tls-verification-disabled", "TLS certificate verification appears disabled", 8.0);
        }

        if (lower.contains("command::new") || lower.contains("popen(") || lower.contains("os.system("))
            && (lower.contains("format!(") || lower.contains("format(") || lower.contains("+ user"))
        {
            push("shell-command-construction", "Shell/process command may be built from dynamic input", 6.0);
        }

        let assignment = lower.split_once('=').map(|(_, value)| value.trim());
        let sensitive_name = ["password", "passwd", "secret", "api_key", "apikey", "access_token"]
            .iter().any(|name| lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|part| part == *name));
        if sensitive_name {
            if let Some(value) = assignment {
                let quoted = (value.starts_with('"') && value[1..].contains('"'))
                    || (value.starts_with('\'') && value[1..].contains('\''));
                let placeholder = ["changeme", "your_", "example", "placeholder", "xxx"]
                    .iter().any(|marker| value.to_ascii_lowercase().contains(marker));
                if quoted && !placeholder {
                    push("possible-hardcoded-secret", "Sensitive variable appears assigned a string literal", 9.0);
                }
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_rust_todo_macro() {
        let findings = scan_source(Path::new("sample.rs"), "fn sample() { todo!() }");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "stub");
        assert_eq!(findings[0].line, 1);
    }

    #[test]
    fn detects_python_empty_pass_marker() {
        let findings = scan_source(Path::new("sample.py"), "def unfinished():\n    pass");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 2);
    }

    #[test]
    fn clean_source_has_no_stub_findings() {
        let findings = scan_source(Path::new("sample.rs"), "fn add(a: i32, b: i32) -> i32 { a + b }");
        assert!(findings.is_empty());
    }
    #[test]
    fn detects_disabled_tls_verification() {
        let findings = scan_source(Path::new("client.py"), "session.verify = False");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "tls-verification-disabled");
    }

    #[test]
    fn detects_possible_hardcoded_secret() {
        let findings = scan_source(Path::new("config.py"), "api_key = \"live-secret-value\"");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "possible-hardcoded-secret");
    }

    #[test]
    fn ignores_secret_placeholders() {
        let findings = scan_source(Path::new("config.py"), "api_key = \"YOUR_API_KEY\"");
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_dynamic_process_command_construction() {
        let findings = scan_source(Path::new("runner.rs"), "let child = Command::new(format!(\"{}\", input));");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "shell-command-construction");
    }

    #[test]
    fn scan_skips_generated_directories() {
        let root = std::env::temp_dir().join(format!("sentinel-scan-{}", std::process::id()));
        let generated = root.join("target");
        fs::create_dir_all(&generated).unwrap();
        fs::write(generated.join("generated.rs"), "fn generated() { todo!() }").unwrap();
        fs::write(root.join("clean.rs"), "fn clean() {}").unwrap();
        let report = scan_path(&root).unwrap();
        assert_eq!(report.files_scanned, 1);
        assert!(report.findings.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_honors_configured_directory_exclusions() {
        let root = std::env::temp_dir().join(format!("sentinel-exclude-{}", std::process::id()));
        let ignored = root.join("private-generated");
        fs::create_dir_all(&ignored).unwrap();
        fs::write(ignored.join("ignored.rs"), "fn ignored() { todo!() }").unwrap();
        fs::write(root.join("visible.rs"), "fn visible() {}").unwrap();
        let report = scan_path_with_excludes(&root, &["private-generated".to_string()]).unwrap();
        assert_eq!(report.files_scanned, 1);
        assert!(report.findings.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_oversized_source_before_reading() {
        let root = std::env::temp_dir().join(format!("sentinel-large-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("large.rs");
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_SOURCE_BYTES + 1).unwrap();
        assert!(scan_path(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

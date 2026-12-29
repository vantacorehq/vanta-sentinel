use anyhow::Result;
use rayon::prelude::*;
use serde::Serialize;
use std::{fs, path::{Path, PathBuf}};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize)]
pub struct Finding { pub path: String, pub line: usize, pub detector: &'static str, pub message: String, pub weight: f64 }
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport { pub files_scanned: usize, pub findings: Vec<Finding>, pub score: f64 }
const EXTENSIONS: &[&str] = &["rs","py","c","h","cpp","hpp","zig","ts","tsx","js","jsx"];

pub fn scan_path(root: &Path) -> Result<ScanReport> {
    let paths: Vec<PathBuf> = WalkDir::new(root).follow_links(false).into_iter().filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()).is_some_and(|x| EXTENSIONS.contains(&x)))
        .map(|e| e.into_path()).collect();
    let results: Vec<(usize, Vec<Finding>)> = paths.par_iter().map(|p| {
        let source = fs::read_to_string(p).unwrap_or_default();
        (source.lines().count(), scan_source(p, &source))
    }).collect();
    let files_scanned = results.len();
    let lines: usize = results.iter().map(|x| x.0).sum();
    let mut findings: Vec<Finding> = results.into_iter().flat_map(|x| x.1).collect();
    findings.sort_by(|a,b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let weighted: f64 = findings.iter().map(|f| f.weight).sum();
    let score = (weighted / ((lines.max(1) as f64 / 100.0).max(1.0))).clamp(0.0,100.0);
    Ok(ScanReport { files_scanned, findings, score })
}
fn scan_source(path: &Path, source: &str) -> Vec<Finding> {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    source.lines().enumerate().filter_map(|(i,line)| {
        let t = line.trim();
        let stub = match ext {
            "rs" => ["todo!()", "todo!(", "unimplemented!("].iter().any(|n| t.contains(n)),
            "py" => t == "pass" || t.starts_with("raise NotImplementedError"),
            _ => t.contains("TODO_IMPLEMENT_ME") || t.contains("NOT_IMPLEMENTED"),
        };
        stub.then(|| Finding { path: path.display().to_string(), line: i+1, detector: "stub", message: "Potential unfinished implementation marker".into(), weight: 3.0 })
    }).collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn detects_rust_todo_macro() {
        let f = scan_source(Path::new("x.rs"), "fn x() { todo!() }");
        assert_eq!(f.len(),1); assert_eq!(f[0].detector,"stub");
    }
    #[test] fn clean_source_has_no_stub_findings() {
        assert!(scan_source(Path::new("x.rs"), "fn add(a:i32,b:i32)->i32 { a+b }").is_empty());
    }
}

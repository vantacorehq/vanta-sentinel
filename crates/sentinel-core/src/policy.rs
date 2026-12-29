use anyhow::{Context, Result};
use serde::Deserialize;
use std::{fs, path::Path};

#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    #[serde(default)] pub scan: ScanPolicy,
    #[serde(default)] pub watch: WatchPolicy,
    #[serde(default)] pub capture: CapturePolicy,
}
#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScanPolicy { pub fail_above: Option<u8>, #[serde(default)] pub exclude: Vec<String> }
#[derive(Debug, Clone, Deserialize, Default)]
pub struct WatchPolicy { #[serde(default)] pub sensitive_paths: Vec<String>, #[serde(default)] pub allowed_destinations: Vec<String> }
#[derive(Debug, Clone, Deserialize, Default)]
pub struct CapturePolicy { #[serde(default)] pub redact_environment: bool, pub max_snapshot_bytes: Option<u64> }
impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path).with_context(|| format!("reading policy {}", path.display()))?;
        toml::from_str(&source).context("parsing sentinel policy")
    }
}

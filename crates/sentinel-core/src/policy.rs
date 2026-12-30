use anyhow::{Context, Result};
use serde::Deserialize;
use std::{fs, path::Path};

#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub scan: ScanPolicy,
    #[serde(default)]
    pub watch: WatchPolicy,
    #[serde(default)]
    pub capture: CapturePolicy,
}
#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScanPolicy {
    pub fail_above: Option<u8>,
    #[serde(default)]
    pub exclude: Vec<String>,
}
#[derive(Debug, Clone, Deserialize, Default)]
pub struct WatchPolicy {
    #[serde(default)]
    pub sensitive_paths: Vec<String>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct CapturePolicy {
    #[serde(default = "default_redact_environment")]
    pub redact_environment: bool,
    pub max_snapshot_bytes: Option<u64>,
}
impl Default for CapturePolicy {
    fn default() -> Self {
        Self {
            redact_environment: true,
            max_snapshot_bytes: None,
        }
    }
}
fn default_redact_environment() -> bool {
    true
}
impl Policy {
    pub fn parse(source: &str) -> Result<Self> {
        toml::from_str(source).context("parsing sentinel policy")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let source = fs::read_to_string(path)
            .with_context(|| format!("reading policy {}", path.display()))?;
        Self::parse(&source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scan_and_capture_policy() {
        let policy = Policy::parse(
            r#"
            [scan]
            fail_above = 7
            exclude = ["target", "generated"]

            [capture]
            redact_environment = true
            max_snapshot_bytes = 4096
            "#,
        )
        .unwrap();

        assert_eq!(policy.scan.fail_above, Some(7));
        assert_eq!(policy.scan.exclude, vec!["target", "generated"]);
        assert!(policy.capture.redact_environment);
        assert_eq!(policy.capture.max_snapshot_bytes, Some(4096));
    }

    #[test]
    fn environment_redaction_defaults_to_enabled() {
        let policy = Policy::parse("[scan]\nfail_above = 5").unwrap();
        assert!(policy.capture.redact_environment);
    }

    #[test]
    fn rejects_invalid_policy_types() {
        let result = Policy::parse("[scan]\nfail_above = \"high\"");
        assert!(result.is_err());
    }
}

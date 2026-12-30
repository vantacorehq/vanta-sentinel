use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    pub sequence: u64,
    pub timestamp_unix_ns: u128,
    pub process_id: u32,
    pub kind: EventKind,
    pub subject: String,
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    ProcessStart,
    ProcessExit,
    FileRead,
    FileWrite,
    FileChange,
    NetworkConnect,
    PolicyDecision,
    CaptureGap,
}

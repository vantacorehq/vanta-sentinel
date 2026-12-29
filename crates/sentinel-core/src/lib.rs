pub mod event;
pub mod policy;
pub mod snapshot;
pub const SNAPSHOT_MAGIC: &[u8; 8] = b"VSNAP\0\x01\0";
pub const SNAPSHOT_VERSION: u16 = 1;

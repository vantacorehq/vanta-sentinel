use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{fs, io::{Read, Write}, path::Path, sync::atomic::{AtomicU64, Ordering}};
use crate::{SNAPSHOT_MAGIC, SNAPSHOT_VERSION};

const HEADER_LEN: usize = 54;
const MAX_PAYLOAD_LEN: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub struct SnapshotInfo {
    pub version: u16,
    pub payload_len: u64,
    pub payload_sha256: String,
}

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn write(path: &Path, payload: &[u8]) -> Result<()> {
    let len = u64::try_from(payload.len()).context("snapshot payload too large")?;
    ensure!(len <= MAX_PAYLOAD_LEN, "snapshot payload exceeds configured maximum");
    let crc = crc32c::crc32c(payload);
    let digest = Sha256::digest(payload);
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let file_name = path.file_name().context("snapshot path has no file name")?.to_string_lossy();
    let temp_path = path.with_file_name(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        sequence
    ));

    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
            .with_context(|| format!("creating temporary snapshot {}", temp_path.display()))?;
        file.write_all(SNAPSHOT_MAGIC)?;
        file.write_all(&SNAPSHOT_VERSION.to_le_bytes())?;
        file.write_all(&len.to_le_bytes())?;
        file.write_all(&crc.to_le_bytes())?;
        file.write_all(&digest)?;
        file.write_all(payload)?;
        file.sync_all()?;
        fs::rename(&temp_path, path)
            .with_context(|| format!("committing snapshot {}", path.display()))?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn load_verified(path: &Path) -> Result<(SnapshotInfo, Vec<u8>)> {
    let file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let limit = HEADER_LEN as u64 + MAX_PAYLOAD_LEN;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(bytes.len() as u64 <= limit, "snapshot exceeds configured maximum size");
    ensure!(bytes.len() >= HEADER_LEN, "snapshot header is truncated");
    ensure!(&bytes[..8] == SNAPSHOT_MAGIC, "invalid snapshot magic");

    let version = u16::from_le_bytes(bytes[8..10].try_into()?);
    ensure!(version == SNAPSHOT_VERSION, "unsupported snapshot version {version}");
    let payload_len = u64::from_le_bytes(bytes[10..18].try_into()?);
    ensure!(payload_len <= MAX_PAYLOAD_LEN, "snapshot payload exceeds configured maximum");
    let expected_len = usize::try_from(payload_len).context("payload length exceeds address space")?;
    ensure!(
        bytes.len() == HEADER_LEN.checked_add(expected_len).context("length overflow")?,
        "snapshot length mismatch"
    );

    let payload = &bytes[HEADER_LEN..];
    let expected_crc = u32::from_le_bytes(bytes[18..22].try_into()?);
    ensure!(crc32c::crc32c(payload) == expected_crc, "CRC32C mismatch");
    let digest = Sha256::digest(payload);
    ensure!(&digest[..] == &bytes[22..54], "SHA-256 mismatch");

    let info = SnapshotInfo {
        version,
        payload_len,
        payload_sha256: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
    };
    Ok((info, bytes))
}

pub fn inspect(path: &Path) -> Result<SnapshotInfo> {
    load_verified(path).map(|(info, _)| info)
}

pub fn verify(path: &Path) -> Result<()> {
    inspect(path).map(|_| ())
}

pub fn read_payload(path: &Path) -> Result<Vec<u8>> {
    let (_, bytes) = load_verified(path)?;
    Ok(bytes[HEADER_LEN..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "sentinel-{label}-{}-{}.vsnap",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ))
    }

    #[test]
    fn round_trip_and_verify() {
        let path = temp_path("roundtrip");
        write(&path, b"evidence").unwrap();
        assert_eq!(read_payload(&path).unwrap(), b"evidence");
        verify(&path).unwrap();
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_truncated_header() {
        let path = temp_path("truncated");
        fs::write(&path, b"VSNAP").unwrap();
        assert!(verify(&path).is_err());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_payload_tampering() {
        let path = temp_path("tampered");
        write(&path, b"trusted").unwrap();
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 0x01;
        fs::write(&path, bytes).unwrap();
        assert!(verify(&path).is_err());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_declared_length_mismatch() {
        let path = temp_path("length");
        write(&path, b"payload").unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes[10..18].copy_from_slice(&999u64.to_le_bytes());
        fs::write(&path, bytes).unwrap();
        assert!(verify(&path).is_err());
        let _ = fs::remove_file(path);
    }
}

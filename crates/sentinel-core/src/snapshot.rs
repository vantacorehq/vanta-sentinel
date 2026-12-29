use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::Path};
use crate::{SNAPSHOT_MAGIC, SNAPSHOT_VERSION};

const HEADER_LEN: usize = 54;
#[derive(Debug)]
pub struct SnapshotInfo { pub version: u16, pub payload_len: u64, pub payload_sha256: String }

pub fn write(path: &Path, payload: &[u8]) -> Result<()> {
    let len = u64::try_from(payload.len()).context("snapshot payload too large")?;
    let crc = crc32c::crc32c(payload);
    let digest = Sha256::digest(payload);
    let mut file = fs::File::create(path)?;
    file.write_all(SNAPSHOT_MAGIC)?;
    file.write_all(&SNAPSHOT_VERSION.to_le_bytes())?;
    file.write_all(&len.to_le_bytes())?;
    file.write_all(&crc.to_le_bytes())?;
    file.write_all(&digest)?;
    file.write_all(payload)?;
    file.sync_all()?;
    Ok(())
}
pub fn inspect(path: &Path) -> Result<SnapshotInfo> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(bytes.len() >= HEADER_LEN, "snapshot header is truncated");
    ensure!(&bytes[..8] == SNAPSHOT_MAGIC, "invalid snapshot magic");
    let version = u16::from_le_bytes(bytes[8..10].try_into()?);
    ensure!(version == SNAPSHOT_VERSION, "unsupported snapshot version {version}");
    let len = u64::from_le_bytes(bytes[10..18].try_into()?);
    let expected = usize::try_from(len).context("payload length exceeds address space")?;
    ensure!(bytes.len() == HEADER_LEN.checked_add(expected).context("length overflow")?, "snapshot length mismatch");
    let payload = &bytes[HEADER_LEN..];
    ensure!(crc32c::crc32c(payload) == u32::from_le_bytes(bytes[18..22].try_into()?), "CRC32C mismatch");
    let digest = Sha256::digest(payload);
    ensure!(digest.as_slice() == &bytes[22..54], "SHA-256 mismatch");
    Ok(SnapshotInfo { version, payload_len: len, payload_sha256: digest.iter().map(|b| format!("{b:02x}")).collect() })
}
pub fn verify(path: &Path) -> Result<()> { inspect(path).map(|_| ()) }
pub fn read_payload(path: &Path) -> Result<Vec<u8>> { inspect(path)?; Ok(fs::read(path)?[HEADER_LEN..].to_vec()) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn round_trip_and_verify() {
        let path = std::env::temp_dir().join(format!("sentinel-{}.vsnap", std::process::id()));
        write(&path, b"evidence").unwrap();
        assert_eq!(read_payload(&path).unwrap(), b"evidence");
        verify(&path).unwrap();
        let _ = fs::remove_file(path);
    }
    #[test] fn rejects_truncated_header() {
        let path = std::env::temp_dir().join(format!("sentinel-bad-{}.vsnap", std::process::id()));
        fs::write(&path, b"VSNAP").unwrap();
        assert!(verify(&path).is_err());
        let _ = fs::remove_file(path);
    }
}

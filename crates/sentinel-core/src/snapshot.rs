use crate::{SNAPSHOT_MAGIC, SNAPSHOT_VERSION};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

const HEADER_LEN: usize = 54;
const MAX_PAYLOAD_LEN: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub struct SnapshotInfo {
    pub version: u16,
    pub payload_len: u64,
    pub payload_sha256: String,
}

pub fn write(path: &Path, payload: &[u8]) -> Result<()> {
    let len = u64::try_from(payload.len()).context("snapshot payload too large")?;
    ensure!(
        len <= MAX_PAYLOAD_LEN,
        "snapshot payload exceeds configured maximum"
    );
    let crc = crc32c::crc32c(payload);
    let digest = Sha256::digest(payload);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating snapshot temporary file in {}", parent.display()))?;
    temporary.write_all(SNAPSHOT_MAGIC)?;
    temporary.write_all(&SNAPSHOT_VERSION.to_le_bytes())?;
    temporary.write_all(&len.to_le_bytes())?;
    temporary.write_all(&crc.to_le_bytes())?;
    temporary.write_all(&digest)?;
    temporary.write_all(payload)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("committing snapshot {}", path.display()))?;
    Ok(())
}

fn load_verified(path: &Path) -> Result<(SnapshotInfo, Vec<u8>)> {
    let file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let limit = HEADER_LEN as u64 + MAX_PAYLOAD_LEN;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        bytes.len() as u64 <= limit,
        "snapshot exceeds configured maximum size"
    );
    ensure!(bytes.len() >= HEADER_LEN, "snapshot header is truncated");
    ensure!(&bytes[..8] == SNAPSHOT_MAGIC, "invalid snapshot magic");

    let version = u16::from_le_bytes(bytes[8..10].try_into()?);
    ensure!(
        version == SNAPSHOT_VERSION,
        "unsupported snapshot version {version}"
    );
    let payload_len = u64::from_le_bytes(bytes[10..18].try_into()?);
    ensure!(
        payload_len <= MAX_PAYLOAD_LEN,
        "snapshot payload exceeds configured maximum"
    );
    let expected_len =
        usize::try_from(payload_len).context("payload length exceeds address space")?;
    ensure!(
        bytes.len()
            == HEADER_LEN
                .checked_add(expected_len)
                .context("length overflow")?,
        "snapshot length mismatch"
    );

    let payload = &bytes[HEADER_LEN..];
    let expected_crc = u32::from_le_bytes(bytes[18..22].try_into()?);
    ensure!(crc32c::crc32c(payload) == expected_crc, "CRC32C mismatch");
    let digest = Sha256::digest(payload);
    ensure!(digest[..] == bytes[22..54], "SHA-256 mismatch");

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
    fn atomically_replaces_existing_snapshot() {
        let path = temp_path("replace");
        write(&path, b"old").unwrap();
        write(&path, b"new evidence").unwrap();
        assert_eq!(read_payload(&path).unwrap(), b"new evidence");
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
    fn rejects_every_single_bit_flip_in_header_and_payload() {
        let path = temp_path("all-bit-flips");
        write(&path, b"deterministic evidence payload").unwrap();
        let original = fs::read(&path).unwrap();
        for byte_index in 0..original.len() {
            for bit in 0..8 {
                let mut corrupted = original.clone();
                corrupted[byte_index] ^= 1 << bit;
                fs::write(&path, corrupted).unwrap();
                assert!(
                    verify(&path).is_err(),
                    "accepted bit flip at byte {byte_index}, bit {bit}"
                );
            }
        }
        fs::write(&path, original).unwrap();
        assert!(verify(&path).is_ok());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_digest_tampering_after_crc_remains_valid() {
        let path = temp_path("digest-tampered");
        write(&path, b"payload with valid CRC").unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes[22] ^= 0x80;
        fs::write(&path, bytes).unwrap();
        let error = verify(&path).unwrap_err();
        assert!(error.to_string().contains("SHA-256 mismatch"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_trailing_bytes_and_oversized_declared_payload() {
        let path = temp_path("length-adversarial");
        write(&path, b"bounded").unwrap();
        let mut trailing = fs::read(&path).unwrap();
        trailing.push(0);
        fs::write(&path, trailing).unwrap();
        assert!(verify(&path).is_err());

        let mut oversized = vec![0u8; HEADER_LEN];
        oversized[..8].copy_from_slice(SNAPSHOT_MAGIC);
        oversized[8..10].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        oversized[10..18].copy_from_slice(&(MAX_PAYLOAD_LEN + 1).to_le_bytes());
        fs::write(&path, oversized).unwrap();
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

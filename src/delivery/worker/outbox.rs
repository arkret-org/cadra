use super::*;
pub(super) fn recover_ready(outbox: &std::path::Path, expected: &str) -> WorkerResult<()> {
    // A supervisor keeps the acknowledged digest in its private job record.
    // Recovery never receives signing material or releases new media.
    if expected.len() != 64 || !expected.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid recovery handle".into());
    }
    let path = outbox.join(format!("{expected}.json"));
    if !path.symlink_metadata()?.is_file() {
        return Err("invalid outbox entry".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(262145)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 262144 || arkret_canonical::canonical::sha256_hex(&bytes) != expected {
        return Err("wrong recovery handle".into());
    }
    let event: arkret_wire::Event = serde_json::from_slice(&bytes)?;
    let suite = event.event_id.digest_suite_code().digest_suite();
    event.verify_event_id_matches_content_with_digest_suite(suite)?;
    event.verify_producer_proof_self_consistency(suite)?;
    if event.kind != EventKind::CallState
        || !matches!((event.payload.get("recording_transition"),event.payload.get("transcript_transition")),
            (Some(t),None)|(None,Some(t)) if t["to"]=="ready")
    {
        return Err("not Ready".into());
    }
    println!("CADRA_READY={}", std::str::from_utf8(&bytes)?);
    Ok(())
}

const MAX_HEADER: usize = 1024 * 1024;
const MAX_INTENT: usize = MAX_CIPHERTEXT + MAX_HEADER + 4;

pub(super) fn restore(
    outbox: &std::path::Path,
    handle: &str,
    binding: &serde_json::Value,
    line: &str,
) -> WorkerResult<SealedCapture> {
    if handle.len() != 64 || !handle.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid intent".into());
    }
    let path = outbox.join(format!("{handle}.intent"));
    if !path.symlink_metadata()?.is_file() {
        return Err("invalid spool".into());
    }
    let mut file = std::fs::File::open(path)?;
    let size = usize::try_from(file.metadata()?.len())?;
    if size > MAX_INTENT {
        return Err("oversized intent".into());
    }
    let mut encoded = [0; 4];
    file.read_exact(&mut encoded)?;
    let len = u32::from_be_bytes(encoded) as usize;
    if len > MAX_HEADER || size <= len + 4 || size - len - 4 > MAX_CIPHERTEXT {
        return Err("invalid intent length".into());
    }
    let mut header = vec![0; len];
    file.read_exact(&mut header)?;
    let data = crate::Spool::read(&mut file, size - len - 4)?;
    if digest(&[&encoded, &header, &data]) != handle || file.read(&mut [0; 1])? != 0 {
        return Err("intent changed".into());
    }
    let (saved, start, stop, artifact): (
        serde_json::Value,
        CommittedEventFullView,
        CommittedEventFullView,
        CaptureBlobArtifact,
    ) = serde_json::from_slice(&header)?;
    if &saved != binding || serde_json::from_str::<StreamCommitId>(line)? != stop.commit.commit_id {
        return Err("job changed".into());
    }
    original(&start, EventKind::CallRecordingStart)?;
    Ok((start, stop, artifact, data))
}

pub(super) fn store(
    outbox: &std::path::Path,
    binding: serde_json::Value,
    start: &CommittedEventFullView,
    stop: &CommittedEventFullView,
    artifact: &CaptureBlobArtifact,
    ciphertext: &[u8],
) -> WorkerResult<String> {
    let header = arkret_canonical::canonical_json_bytes(&(binding, start, stop, artifact))?;
    if header.len() > MAX_HEADER || ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT {
        return Err("oversized intent".into());
    }
    let encoded = (header.len() as u32).to_be_bytes();
    let parts: &[&[u8]] = &[&encoded, &header, ciphertext];
    let handle = digest(parts);
    persist_parts(outbox, &format!("{handle}.intent"), parts)?;
    Ok(handle)
}

fn digest(parts: &[&[u8]]) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part)
    }
    use std::fmt::Write as _;
    let mut digest = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(&mut digest, "{byte:02x}").expect("writing to String cannot fail");
    }
    digest
}

pub(super) fn persist(outbox: &std::path::Path, name: &str, bytes: &[u8]) -> WorkerResult<()> {
    persist_parts(outbox, name, &[bytes])
}

fn persist_parts(outbox: &std::path::Path, name: &str, parts: &[&[u8]]) -> WorkerResult<()> {
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // A crash may leave an incomplete staging file. Never resume it or
    // replace a completed receipt, even when two recovery workers race.
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).map_err(|_| "entropy unavailable")?;
    let pending = outbox.join(format!("{name}.{}.pending", u128::from_ne_bytes(salt)));
    let target = outbox.join(name);
    let mut file = options.open(&pending)?;
    let total = parts.iter().map(|part| part.len()).sum();
    let written = crate::spool::check_space(&file, total)
        .map_err(std::io::Error::other)
        .and_then(|()| parts.iter().try_for_each(|part| file.write_all(part)))
        .and_then(|()| file.sync_all());
    drop(file);
    let published = written.and_then(|()| std::fs::hard_link(&pending, &target));
    let cleanup = std::fs::remove_file(&pending);
    match published {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = target.symlink_metadata()?;
            if !metadata.is_file()
                || metadata.len() != parts.iter().map(|p| p.len() as u64).sum::<u64>()
            {
                return Err("conflicting outbox entry".into());
            }
            let mut existing = std::fs::File::open(&target)?;
            let mut buf = [0; 65536];
            for part in parts {
                for chunk in part.chunks(buf.len()) {
                    existing.read_exact(&mut buf[..chunk.len()])?;
                    if &buf[..chunk.len()] != chunk {
                        return Err("conflicting outbox entry".into());
                    }
                }
            }
        }
        Err(error) => return Err(error.into()),
    }
    cleanup?;
    #[cfg(unix)]
    std::fs::File::open(outbox)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod persistence_tests {
    use super::persist;
    use std::fs;

    #[test]
    fn interrupted_stage_cannot_block_or_replace_a_completed_intent() {
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).unwrap();
        let dir = std::env::temp_dir().join(format!("cadra-test-{}", u128::from_ne_bytes(salt)));
        fs::create_dir(&dir).unwrap();
        let stale = dir.join("test.intent.pending");
        fs::write(&stale, b"partial").unwrap();
        persist(&dir, "test.intent", b"complete").unwrap();
        persist(&dir, "test.intent", b"complete").unwrap();
        assert!(persist(&dir, "test.intent", b"conflict").is_err());
        let target = dir.join("test.intent");
        assert_eq!(fs::read(&target).unwrap(), b"complete");
        assert_eq!(fs::read(&stale).unwrap(), b"partial");
        fs::remove_file(target).unwrap();
        fs::remove_file(stale).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}

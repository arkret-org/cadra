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
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_INTENT as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > MAX_INTENT || arkret_canonical::canonical::sha256_hex(&data) != handle {
        return Err("intent changed".into());
    }

    let len = u32::from_be_bytes(data.get(..4).ok_or("short intent")?.try_into()?) as usize;
    if len > MAX_HEADER {
        return Err("oversized intent metadata".into());
    }
    let header = data.get(4..4 + len).ok_or("truncated intent")?;
    let (saved, start, stop, artifact): (
        serde_json::Value,
        CommittedEventFullView,
        CommittedEventFullView,
        CaptureBlobArtifact,
    ) = serde_json::from_slice(header)?;
    if &saved != binding || serde_json::from_str::<StreamCommitId>(line)? != stop.commit.commit_id {
        return Err("job changed".into());
    }
    original(&start, EventKind::CallRecordingStart)?;
    data.drain(..4 + len);
    if data.is_empty() || data.len() > MAX_CIPHERTEXT {
        return Err("invalid ciphertext length".into());
    }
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
    let mut data = Vec::with_capacity(4 + header.len() + ciphertext.len());
    data.extend_from_slice(&(header.len() as u32).to_be_bytes());
    data.extend_from_slice(&header);
    data.extend_from_slice(ciphertext);
    let handle = arkret_canonical::canonical::sha256_hex(&data);
    persist(outbox, &format!("{handle}.intent"), &data)?;
    Ok(handle)
}
pub(super) fn persist(outbox: &std::path::Path, name: &str, bytes: &[u8]) -> WorkerResult<()> {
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
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let published = written.and_then(|()| std::fs::hard_link(&pending, &target));
    let cleanup = std::fs::remove_file(&pending);
    match published {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = target.symlink_metadata()?;
            if !metadata.is_file()
                || metadata.len() != bytes.len() as u64
                || std::fs::read(&target)? != bytes
            {
                return Err("conflicting outbox entry".into());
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

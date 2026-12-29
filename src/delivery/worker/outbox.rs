use arkret_canonical::canonical::sha256_hex_from_slices;

use super::*;

pub(super) fn claim(outbox: &std::path::Path, digest: &str) -> WorkerResult<std::fs::File> {
    // OS releases this lock on crash. Only one process can finalize an intent.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(outbox.join(format!("{digest}.intent")))?;
    lock.try_lock()?;
    if outbox.join(format!("{digest}.ready")).try_exists()? {
        return Err(WorkerExitReason::Recovery.into());
    }
    if let Some(job) = std::env::var_os("CADRA_JOB") {
        let job = std::path::PathBuf::from(job);
        if job.join("outbox") != outbox {
            return Err("job outbox changed".into());
        }
        persist(&job, "intent", digest.as_bytes())?;
    }
    println!("CADRA_INTENT={digest}");
    std::io::stdout().flush()?;
    Ok(lock)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(super) fn publish_ready(
    outbox: &std::path::Path,
    intent: &str,
    bytes: &[u8],
) -> WorkerResult<String> {
    if !valid_digest(intent) || bytes.len() > 262144 {
        return Err(WorkerExitReason::Recovery.into());
    }
    let checksum = sha256_hex_from_slices(&[intent.as_bytes(), bytes]);
    persist_parts(
        outbox,
        &format!("{intent}.ready"),
        &[checksum.as_bytes(), bytes],
    )?;
    Ok(arkret_canonical::canonical::sha256_hex(bytes))
}

fn read_ready(outbox: &std::path::Path, intent: &str) -> WorkerResult<Vec<u8>> {
    if !valid_digest(intent) {
        return Err(WorkerExitReason::Recovery.into());
    }
    let path = outbox.join(format!("{intent}.ready"));
    if !path.symlink_metadata()?.is_file() {
        return Err(WorkerExitReason::Recovery.into());
    }
    let mut record = Vec::new();
    std::fs::File::open(path)?
        .take(64 + 262145)
        .read_to_end(&mut record)?;
    if !(65..=64 + 262144).contains(&record.len()) {
        return Err(WorkerExitReason::Recovery.into());
    }
    let bytes = record.split_off(64);
    if sha256_hex_from_slices(&[intent.as_bytes(), &bytes]).as_bytes() != record
        || bytes.contains(&b'\n')
        || bytes.contains(&b'\r')
    {
        return Err(WorkerExitReason::Recovery.into());
    }
    Ok(bytes)
}

pub(super) fn recover_ready(
    outbox: &std::path::Path,
    intent: &str,
    expected: Option<&str>,
) -> WorkerResult<()> {
    let bytes = read_ready(outbox, intent)?;
    if expected.is_some_and(|hash| arkret_canonical::canonical::sha256_hex(&bytes) != hash) {
        return Err(WorkerExitReason::Recovery.into());
    }
    let event: arkret_wire::Event = serde_json::from_slice(&bytes)?;
    let suite = event.event_id.digest_suite_code().digest_suite();
    event.verify_event_id_matches_content_with_digest_suite(suite)?;
    event.verify_producer_proof_self_consistency(suite)?;
    let ((binding, start, _, artifact), ()) = load_intent(outbox, intent, verify_stream)?;
    let (transition, expected_artifact) = match artifact {
        CaptureBlobArtifact::Recording(a) => ("recording_transition", serde_json::json!(a)),
        CaptureBlobArtifact::Transcript(a) => ("transcript_transition", serde_json::json!(a)),
    };
    let result = &event.payload[transition];
    if event.kind != EventKind::CallState
        || event.scope_ref != start.event.scope_ref
        || result["from"] != "stopped"
        || result["to"] != "ready"
        || result["expected_commit_id"] != start.commit.commit_id.as_str()
        || result["capture_metadata"]["artifact"] != expected_artifact
        || arkret_canonical::canonical_json_bytes(&event)? != bytes
    {
        return Err(WorkerExitReason::Recovery.into());
    }
    let public = binding["signing_public"]
        .as_str()
        .ok_or(WorkerExitReason::Recovery)?;
    let envelope = arkret_signatures::EventProofBuilder::new().envelope_bytes(&event)?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        event
            .producer_proof
            .as_ref()
            .ok_or(WorkerExitReason::Recovery)?,
        &envelope,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::decode_ed25519_multibase(public)?.to_vec(),
        },
        suite,
    )?;
    println!("CADRA_READY={}", std::str::from_utf8(&bytes)?);
    Ok(())
}

const MAX_HEADER: usize = 1024 * 1024;
const MAX_INTENT: usize = MAX_CIPHERTEXT + MAX_HEADER + 4;

pub(super) fn restore(
    outbox: &std::path::Path,
    handle: &str,
) -> WorkerResult<(serde_json::Value, SealedCapture)> {
    let ((saved, start, stop, artifact), data) =
        load_intent(outbox, handle, |file, size, prefix, header, digest| {
            let data = crate::Spool::read(file, size)?;
            if sha256_hex_from_slices(&[prefix, header, &data]) != digest {
                return Err("intent changed".into());
            }
            Ok(data)
        })?;
    Ok((saved, (start, stop, artifact, data)))
}

// A signed replay needs proof that the original intent is intact, but will
// never upload its body. Keep the private spool only for unsigned recovery.
fn verify_stream(
    file: &mut std::fs::File,
    mut size: usize,
    prefix: &[u8],
    header: &[u8],
    digest: &str,
) -> WorkerResult<()> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update(header);
    let mut buf = [0; 65536];
    while size > 0 {
        let n = size.min(buf.len());
        file.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        size -= n;
    }
    if hex::encode(hash.finalize()) != digest {
        return Err("intent changed".into());
    }
    Ok(())
}

type IntentHeader = (
    serde_json::Value,
    CommittedEventFullView,
    CommittedEventFullView,
    CaptureBlobArtifact,
);

fn load_intent<T>(
    outbox: &std::path::Path,
    handle: &str,
    read: impl FnOnce(&mut std::fs::File, usize, &[u8], &[u8], &str) -> WorkerResult<T>,
) -> WorkerResult<(IntentHeader, T)> {
    if !valid_digest(handle) {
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
    let data = read(&mut file, size - len - 4, &encoded, &header, handle)?;
    if file.read(&mut [0; 1])? != 0 {
        return Err("intent changed".into());
    }
    let header: IntentHeader = serde_json::from_slice(&header)?;
    original(&header.1, EventKind::CallRecordingStart)?;
    original(&header.2, EventKind::CallState)?;
    Ok((header, data))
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
    let handle = sha256_hex_from_slices(parts);
    persist_parts(outbox, &format!("{handle}.intent"), parts)?;
    Ok(handle)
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
    #[cfg(test)]
    if written.is_ok() && std::env::var_os("CADRA_TEST_SYNCED_EXIT").is_some() {
        std::process::exit(81);
    }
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
    use super::*;

    #[test]
    fn verify_stream_rejects_changed_and_truncated_bodies() {
        use std::io::Seek;
        let mut file = tempfile::tempfile().unwrap();
        let body = vec![7u8; 65539];
        let digest = sha256_hex_from_slices(&[b"size", b"header", &body]);
        file.write_all(&body).unwrap();
        file.rewind().unwrap();
        verify_stream(&mut file, body.len(), b"size", b"header", &digest).unwrap();
        file.rewind().unwrap();
        file.write_all(b"x").unwrap();
        file.rewind().unwrap();
        assert!(verify_stream(&mut file, body.len(), b"size", b"header", &digest).is_err());
        file.set_len(65536).unwrap();
        file.rewind().unwrap();
        assert!(verify_stream(&mut file, body.len(), b"size", b"header", &digest).is_err());
    }

    #[test]
    fn interrupted_ready_publication() {
        const INTENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        if let Some(path) = std::env::var_os("CADRA_TEST_PUBLICATION_DIRECTORY") {
            publish_ready(std::path::Path::new(&path), INTENT, b"signed bytes").unwrap();
            std::process::exit(82);
        }
        let dir = tempfile::tempdir().unwrap();
        for synced in [true, false] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "delivery::worker::outbox::persistence_tests::interrupted_ready_publication",
                ])
                .env("CADRA_TEST_PUBLICATION_DIRECTORY", dir.path());
            if synced {
                child.env("CADRA_TEST_SYNCED_EXIT", "1");
            }
            assert_eq!(
                child.status().unwrap().code(),
                Some(if synced { 81 } else { 82 })
            );
            let recovered = read_ready(dir.path(), INTENT);
            if synced {
                assert!(recovered.is_err());
            } else {
                assert_eq!(recovered.unwrap(), b"signed bytes");
                assert!(publish_ready(dir.path(), INTENT, b"new bytes").is_err());
            }
        }
    }

    #[test]
    fn ready_has_one_commit_point_and_is_bound_to_its_intent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let intent = "a".repeat(64);
        let other = "b".repeat(64);
        let target = path.join(format!("{intent}.ready"));
        fs::write(path.join(format!("{intent}.ready.0.pending")), b"partial").unwrap();
        assert!(read_ready(path, &intent).is_err());
        let handle = publish_ready(path, &intent, b"original").unwrap();
        assert_eq!(handle, arkret_canonical::canonical::sha256_hex(b"original"));
        assert!(publish_ready(path, &intent, b"replacement").is_err());
        assert_eq!(read_ready(path, &intent).unwrap(), b"original");
        fs::copy(&target, path.join(format!("{other}.ready"))).unwrap();
        assert!(read_ready(path, &other).is_err());
        fs::write(&target, [0; 72]).unwrap();
        assert!(read_ready(path, &intent).is_err());
    }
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

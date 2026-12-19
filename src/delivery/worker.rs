//! Single-use Cadra worker for a co-located, TLS-authenticated governor.
//! The trusted supervisor owns stdin/out, registers this worker's public key,
//! verifies original receipts, and holds the authorization fence through use.
//! No listener, user credentials, Station configuration or plaintext spool.
use super::*;
use crate::CaptureBlobArtifact;
use arkret_crypto::call_recording::{
    RecordingStreamEncoder, TranscriptStreamEncoder, TranscriptStreamOutput,
};
enum Frozen {
    Audio(crate::FrozenRecording),
    Text(TranscriptStreamOutput, Vec<u8>),
}
use arkret_canonical::Timestamp;
use arkret_models_collaboration::events_payloads::call::*;
use arkret_signatures::http_signature::signing_key_from_seed;
use arkret_wire::{CommittedEventFullView, EventKind, GrantId, StreamCommitId};

use std::io::{BufRead, Read, Write};
use zeroize::Zeroizing;

type WorkerResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read_control(input: &mut impl BufRead) -> WorkerResult<String> {
    let mut line = String::new();
    input.take(262144).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err("truncated control".into());
    }
    Ok(line)
}

fn original(row: &CommittedEventFullView, kind: EventKind) -> WorkerResult<()> {
    row.validate_shape()?;
    row.commit.validate_content_address()?;
    row.event
        .verify_event_id_matches_content_with_digest_suite(
            row.event.event_id.digest_suite_code().digest_suite(),
        )?;
    if row.commit.event_ref != row.event.event_id || row.event.kind != kind {
        return Err("wrong original".into());
    }
    Ok(())
}

fn recover_ready(outbox: &std::path::Path, expected: &str) -> WorkerResult<()> {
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
    if event.kind != EventKind::CallState || !matches!((event.payload.get("recording_transition"),event.payload.get("transcript_transition")),
            (Some(t),None)|(None,Some(t)) if t["to"]=="ready")
    {
        return Err("not Ready".into());
    }
    println!("CADRA_READY={}", std::str::from_utf8(&bytes)?);
    Ok(())
}

pub async fn run() -> WorkerResult<()> {
    let env = std::env::var;
    let outbox = std::path::PathBuf::from(env("CADRA_OUTBOX")?);
    if !outbox.is_absolute() || !outbox.is_dir() {
        return Err("private outbox required".into());
    }
    if let Some(expected) = std::env::args().nth(1) {
        return recover_ready(&outbox, &expected);
    }
    let base = Url::parse(&env("CADRA_STATION")?)?;
    if base.scheme() != "https"
        || base.host_str() != Some("127.0.0.1")
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err("expected local TLS governor".into());
    }
    let endpoint = base.join(
        ServiceOperationId::EdgeCaptureBlobCommandUploadV1
            .descriptor()
            .http_path,
    )?;
    let did = arkret_wire::Did::new(env("CADRA_DID")?)?;
    let method = DidUrl::new(format!("{did}#capture"))?;
    let source = arkret_wire::project_did_to_core_id(&did)?;
    let destination = DidCoreId::new(env("CADRA_DESTINATION")?)?;
    let domain = env("CADRA_DOMAIN")?;
    let ca = reqwest::Certificate::from_pem(&std::fs::read(env("CADRA_TRUST_ROOT")?)?)?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .tls_certs_only([ca])
        .no_proxy()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(std::time::Duration::from_secs(15))
        .build()?;
    let mut seed = Zeroizing::new([0; 32]);
    let mut input = std::io::stdin().lock();
    if std::env::var("CADRA_KEY_PIPE").as_deref() != Ok("1") {
        return Err("service signing key pipe required".into());
    }
    input.read_exact(&mut *seed)?;
    let key = signing_key_from_seed(&seed);
    drop(seed);
    println!(
        "CADRA_PUBLIC={}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
    );
    std::io::stdout().flush()?;
    if read_control(&mut input)?.trim() != "go" {
        return Err("not registered".into());
    }
    println!("CADRA_WAITING");
    std::io::stdout().flush()?;
    let line = read_control(&mut input)?;
    if line.trim() == "abort" {
        return Ok(());
    }
    let binding = serde_json::json!([
        1,
        method,
        endpoint.as_str(),
        destination,
        domain,
        env("CADRA_FOCUS")?,
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
    ]);
    let resume = std::env::var("CADRA_RESUME_INTENT").ok();
    let (start, stop, artifact, ciphertext) = if let Some(handle) = &resume {
        if handle.len() != 64 || !handle.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid intent".into());
        }
        let path = outbox.join(format!("{handle}.intent"));
        if !path.symlink_metadata()?.is_file() {
            return Err("invalid spool".into());
        }
        let mut data = Vec::new();
        std::fs::File::open(path)?
            .take(4194305)
            .read_to_end(&mut data)?;
        if data.len() > 4194304 || arkret_canonical::canonical::sha256_hex(&data) != *handle {
            return Err("intent changed".into());
        }
        let (saved, start, stop, artifact, encoded): (
            serde_json::Value,
            CommittedEventFullView,
            CommittedEventFullView,
            CaptureBlobArtifact,
            String,
        ) = serde_json::from_slice(&data)?;
        if saved != binding
            || serde_json::from_str::<StreamCommitId>(&line)? != stop.commit.commit_id
        {
            return Err("job changed".into());
        }
        original(&start, EventKind::CallRecordingStart)?;
        (
            start,
            stop,
            artifact,
            arkret_canonical::base64url_decode(&encoded)?,
        )
    } else {
        let (start, context, deadline, length, duration_ms): (
            CommittedEventFullView,
            serde_json::Value,
            Timestamp,
            usize,
            u64,
        ) = serde_json::from_str(&line)?;
        original(&start, EventKind::CallRecordingStart)?;
        let opening: CallRecordingStartPayload =
            serde_json::from_value(serde_json::json!(start.event.payload))?;
        if opening.mode != RecordingMode::AudioOnly
            || opening.capture_producer
                != (CaptureProducer::MediaService {
                    service_id: source.clone(),
                })
            || !(1..=1048576).contains(&length)
            || !(1..=30000).contains(&duration_ms)
            || deadline > start.commit.committed_at + jiff::SignedDuration::from_secs(30)
            || arkret_canonical::Timestamp::now() < start.commit.committed_at
            || arkret_canonical::Timestamp::now() >= deadline
        {
            return Err("capture fence refused".into());
        }
        let grant = GrantId::new(
            start
                .event
                .authorization_ref
                .as_ref()
                .ok_or("grant missing")?
                .as_str()
                .to_owned(),
        )?;
        let mut segment = Zeroizing::new([0u8; 32]);
        input.read_exact(&mut *segment)?;
        let mut audio = Zeroizing::new(vec![0u8; length]);
        input.read_exact(&mut audio)?;
        if arkret_canonical::Timestamp::now() >= deadline {
            return Err("capture expired".into());
        }
        let focus = env("CADRA_FOCUS")?;
        let expected = CaptureOrigin::MediaService {
            media_service_id: source.clone(),
            focus_id: focus,
        };
        let frozen = match opening.capture_kind {
            RecordingCaptureKind::Recording => {
                let context: CallRecordingEncryptionContext = serde_json::from_value(context)?;
                if !audio.starts_with(b"OggS")
                    || context.scope_ref != start.event.scope_ref
                    || context.call_id != opening.call_id
                    || context.recording_id != opening.recording_id
                    || context.recording_start_event_id != start.event.event_id
                    || context.origin != expected
                {
                    return Err("invalid recording source".into());
                }
                let encoder = RecordingStreamEncoder::fresh(
                    *segment,
                    context.clone(),
                    opening
                        .capture_metadata
                        .key_ref
                        .clone()
                        .ok_or("no MLS reference")?,
                    1024,
                    "audio/ogg".into(),
                    arkret_canonical::canonical::DigestSuite::Sha256,
                )?;
                drop(segment);
                // The supervisor binds the single inherited pipe to the selected RTC track.
                let lease = crate::track::TrackLease {
                    context: &context,
                    metadata: &opening.capture_metadata,
                    grant: &grant,
                    track: "supervised-pipe",
                    deadline,
                };
                let writer = crate::track::TrackWriter::new(encoder, 2097152.try_into()?, lease)?;
                let writer = writer.push(Some(lease), "supervised-pipe", &audio)?;
                drop(audio);
                Frozen::Audio(writer.finish(Some(lease))?)
            }
            RecordingCaptureKind::Transcript => {
                // Only the supervised pipe may supply the final UTF-8 text of the
                // authorized track. Keep both the input and DEK off the spool.
                let context: CallTranscriptEncryptionContext = serde_json::from_value(context)?;
                if context.scope_ref != start.event.scope_ref
                    || context.call_id != opening.call_id
                    || context.recording_id != opening.recording_id
                    || context.transcript_start_event_id != start.event.event_id
                    || context.origin != expected
                    || std::str::from_utf8(&audio)?.trim().is_empty()
                    || audio.contains(&0)
                {
                    return Err("invalid transcript source".into());
                }
                let mut encoder = TranscriptStreamEncoder::fresh(
                    *segment,
                    context,
                    opening
                        .capture_metadata
                        .key_ref
                        .clone()
                        .ok_or("missing transcript key reference")?,
                    1024,
                    "text/plain".into(),
                    arkret_canonical::DigestSuite::Sha256,
                )?;
                encoder
                    .encryption()
                    .validate_start_binding(&start.event.event_id, &opening)?;
                let mut bytes = Vec::new();
                let limit = 2097152.try_into()?;
                let mut append = |chunk: &[u8]| {
                    crate::append_bounded(&mut bytes, limit, chunk)
                };
                encoder.push_to(&audio, &mut append)?;
                drop(audio);
                Frozen::Text(encoder.finish(append)?, bytes)
            }
        };

        if arkret_canonical::Timestamp::now() >= deadline {
            return Err("capture expired".into());
        }
        println!("CADRA_SEALED");
        std::io::stdout().flush()?;
        let stop: CommittedEventFullView = serde_json::from_str(&read_control(&mut input)?)?;
        // Never stamp the artifact before the Station's Stop. Wait out a small
        // clock difference, keeping the original cut and both deadlines intact.
        let now = arkret_canonical::Timestamp::now();
        if stop.commit.committed_at > now {
            let delay = std::time::Duration::try_from(stop.commit.committed_at - now)?;
            if delay > std::time::Duration::from_secs(3) {
                return Err("station clock too far ahead".into());
            }
            tokio::time::sleep(delay).await;
        }
        let (artifact, bytes) = match frozen {
            Frozen::Audio(frozen) => {
                let output = frozen.descriptor();
                let artifact = CallRecordingArtifact {
                    schema: CallRecordingArtifact::SCHEMA.into(),
                    scope_ref: start.event.scope_ref.clone(),
                    call_id: opening.call_id,
                    recording_id: opening.recording_id,
                    recording_start_event_id: start.event.event_id.clone(),
                    blob_ref: output.blob_ref().clone(),
                    size_bytes: output.size_bytes(),
                    duration_ms,
                    media_type: output.media_type().into(),
                    encryption: output.encryption().clone(),
                    retention_policy_id: None,
                    retention: opening.capture_metadata.retention,
                    produced_by: opening.capture_producer,
                    recording_initiator_capability_ref: Some(grant),
                    created_at: arkret_canonical::normalize_timestamp_canonical(
                        arkret_canonical::Timestamp::now(),
                    ),
                    deletion_audit: None,
                };

                frozen.prepare_upload(artifact.clone(), stop.commit.commit_id.clone(), &source)?;
                (
                    CaptureBlobArtifact::Recording(Box::new(artifact)),
                    frozen.ciphertext().to_vec(),
                )
            }
            Frozen::Text(output, bytes) => {
                let artifact = CallTranscriptArtifact {
                    schema: CallTranscriptArtifact::SCHEMA.into(),
                    scope_ref: start.event.scope_ref.clone(),
                    call_id: opening.call_id,
                    recording_id: opening.recording_id,
                    transcript_start_event_id: start.event.event_id.clone(),
                    blob_ref: output.blob_ref().clone(),
                    size_bytes: output.size_bytes(),
                    media_type: output.media_type().into(),
                    language: None,
                    encryption: output.encryption().clone(),
                    retention_policy_id: None,
                    retention: opening.capture_metadata.retention,
                    produced_by: opening.capture_producer,
                    transcript_initiator_capability_ref: Some(grant),
                    created_at: arkret_canonical::normalize_timestamp_canonical(
                        arkret_canonical::Timestamp::now(),
                    ),
                    deletion_audit: None,
                };
                (CaptureBlobArtifact::Transcript(Box::new(artifact)), bytes)
            }
        };
        (start, stop, artifact, bytes)
    };
    let opening: CallRecordingStartPayload =
        serde_json::from_value(serde_json::json!(start.event.payload))?;

    original(&stop, EventKind::CallState)?;
    let (expected_stop, created_at) = match (&artifact, opening.capture_kind) {
        (CaptureBlobArtifact::Recording(a), RecordingCaptureKind::Recording) => (
            serde_json::json!({"call_id":opening.call_id,"recording_transition":{"recording_id":opening.recording_id,"from":"recording","to":"stopped"}}),
            a.created_at,
        ),
        (CaptureBlobArtifact::Transcript(a), RecordingCaptureKind::Transcript) => (
            serde_json::json!({"call_id":opening.call_id,"transcript_transition":{"recording_id":opening.recording_id,"from":"transcribing","to":"stopped"}}),
            a.created_at,
        ),
        _ => return Err("capture purpose changed".into()),
    };
    let now = arkret_canonical::Timestamp::now();
    if stop.commit.stream_ref != start.commit.stream_ref
        || stop.commit.previous_commit_ref.as_ref() != Some(&start.commit.commit_id)
        || stop.commit.committed_at < start.commit.committed_at
        || !(stop.commit.committed_at
            ..stop.commit.committed_at + jiff::SignedDuration::from_secs(120))
            .contains(&now)
        || serde_json::json!(stop.event.payload) != expected_stop
    {
        return Err("stop cut changed".into());
    }
    let blob = artifact.commitment().0.clone();
    let upload = CaptureBlobUpload::new(
        artifact.clone(),
        stop.commit.commit_id.clone(),
        &ciphertext,
        &source,
    )?;
    let (intent, _lock) = {
        let digest = if let Some(handle) = resume {
            handle
        } else {
            let data = arkret_canonical::canonical_json_bytes(&(
                binding,
                &start,
                &stop,
                &artifact,
                arkret_canonical::base64url_encode(&ciphertext),
            ))?;
            let handle = arkret_canonical::canonical::sha256_hex(&data);
            persist(&outbox, &format!("{handle}.intent"), &data)?;
            handle
        };
        // OS releases this lock on crash. Only one process can finalize an intent.
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(outbox.join(format!("{digest}.intent")))?;
        lock.try_lock()?;
        if outbox.join(format!("{digest}.signed")).try_exists()? {
            return Err("already signed".into());
        }
        println!("CADRA_INTENT={digest}");
        std::io::stdout().flush()?;
        if std::env::var_os("CADRA_DURABLE_HANDOFF").is_some()
            && read_control(&mut input)?.trim() != "durable"
        {
            return Err("missing durable job handoff".into());
        }
        (digest, lock)
    };
    // Only the accepted Stop is a lower bound on the Station clock. The
    // worker clock can run ahead, especially on guest boot. Preserve the
    // frozen artifact on retries and never extend its publication window.
    let gap = created_at - stop.commit.committed_at.min(Timestamp::now());
    if gap > jiff::SignedDuration::ZERO {
        let delay = std::time::Duration::try_from(gap)?;
        if delay > std::time::Duration::from_secs(3) {
            return Err("artifact requires clock review".into());
        }
        eprintln!(
            "Cadra frozen artifact ahead of the clock bound by {} ms",
            delay.as_millis()
        );
        tokio::time::sleep(delay).await;
    }
    if arkret_canonical::Timestamp::now()
        >= stop.commit.committed_at + jiff::SignedDuration::from_secs(120)
    {
        return Err("capture deadline elapsed".into());
    }
    let delivery = CaptureDelivery {
        source: &source,
        destination: &destination,
        endpoint: &endpoint,
        source_domain: &domain,
        destination_domain: &domain,
        idempotency_key: start.event.event_id.as_str(),
    };
    let mut receipt = delivery.send_once(&client, &upload, &method, &key).await?;
    loop {
        println!("CADRA_RECEIPT={}", &blob);
        std::io::stdout().flush()?;
        let (head, retry): (StreamCommitId, bool) =
            serde_json::from_str(&read_control(&mut input)?)?;
        if head != stop.commit.commit_id
            || arkret_canonical::Timestamp::now()
                >= stop.commit.committed_at + jiff::SignedDuration::from_secs(120)
        {
            return Err("authorization changed".into());
        }
        if !retry {
            break;
        }
        let next = delivery.send_once(&client, &upload, &method, &key).await?;
        if serde_json::json!(receipt) != serde_json::json!(next) {
            return Err("receipt changed".into());
        }
        receipt = next;
    }
    let ready = UploadedCapture::new(
        &upload,
        receipt,
        &source,
        &method,
        &key,
        stop.commit.committed_at,
    )
    .sign_capture_ready(&start.commit, &stop.commit, &key, |artifact, _, _| {
        if artifact.commitment().0 != &blob {
            return Err(WireError::Protocol("changed recording".into()));
        }
        Ok(())
    })?;
    let bytes = arkret_canonical::canonical_json_bytes(&ready.into_event())?;
    if bytes.len() > 262144 {
        return Err("oversized Ready".into());
    }
    let handle = arkret_canonical::canonical::sha256_hex(&bytes);
    persist(&outbox, &format!("{handle}.json"), &bytes)?;
    persist(&outbox, &format!("{intent}.signed"), handle.as_bytes())?;
    println!("CADRA_HANDLE={handle}");
    println!("CADRA_READY={}", std::str::from_utf8(&bytes)?);
    std::io::stdout().flush()?;
    if read_control(&mut input)?.trim() != "complete" {
        return Err("delivery incomplete".into());
    }
    Ok(())
}

fn persist(outbox: &std::path::Path, name: &str, bytes: &[u8]) -> WorkerResult<()> {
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

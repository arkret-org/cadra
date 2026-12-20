//! Single-use Cadra worker for a TLS-authenticated governor.
//! The trusted supervisor owns stdin/out, registers this worker's public key,
//! verifies original receipts, and holds the authorization fence through use.
//! No listener, user credentials, Station configuration or plaintext spool.
use super::*;
use crate::CaptureBlobArtifact;
use arkret_canonical::Timestamp;
use arkret_models_collaboration::events_payloads::call::*;
use arkret_signatures::http_signature::signing_key_from_seed;
use arkret_wire::{CommittedEventFullView, EventKind, GrantId, StreamCommitId};

use std::io::{BufRead, Read, Write};
use zeroize::Zeroizing;

type WorkerResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

mod capture;
mod isolated;
mod outbox;
mod route;
use outbox::{persist, recover_ready};
// Local resource limits only tighten the supervisor's authorization cut.
const MAX_CAPTURE: usize = 16 * 1024 * 1024;
const ENCODING_BUDGET: usize = 64 * 1024;
const MAX_CIPHERTEXT: usize = MAX_CAPTURE + ENCODING_BUDGET;

#[derive(Clone, Copy)]
struct Limits {
    bytes: usize,
    duration_ms: u64,
}

impl Limits {
    fn load() -> WorkerResult<Self> {
        fn configured(name: &str, default: usize, max: usize) -> WorkerResult<usize> {
            let Some(raw) = std::env::var_os(name) else {
                return Ok(default);
            };
            let value = raw
                .to_str()
                .ok_or("invalid media limit")?
                .parse::<usize>()?;
            if !(1..=max).contains(&value) {
                return Err("media limit out of range".into());
            }
            Ok(value)
        }
        Ok(Self {
            bytes: configured("CADRA_CAPTURE_MAX_BYTES", 1024 * 1024, MAX_CAPTURE)?,
            duration_ms: configured("CADRA_CAPTURE_MAX_MS", 30000, 30000)? as u64,
        })
    }
}

type SealedCapture = (
    CommittedEventFullView,
    CommittedEventFullView,
    CaptureBlobArtifact,
    bytes::Bytes,
);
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

pub async fn run() -> WorkerResult<()> {
    if std::env::args().nth(1).as_deref() == Some("--seal-track") {
        return isolated::seal().await;
    }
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
        || !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err("expected HTTPS Station origin".into());
    }
    let endpoint = base.join(
        ServiceOperationId::EdgeCaptureBlobCommandUploadV1
            .descriptor()
            .http_path,
    )?;
    let method = DidUrl::new(env("CADRA_SIGNING_METHOD")?)?;
    let (controller, fragment) = method
        .as_str()
        .split_once('#')
        .ok_or("missing signing method fragment")?;
    if fragment.is_empty() || fragment.contains('#') {
        return Err("invalid signing method fragment".into());
    }
    let did = arkret_wire::Did::new(controller.to_owned())?;
    let source = arkret_wire::project_did_to_core_id(&did)?;
    let destination = DidCoreId::new(env("CADRA_DESTINATION")?)?;
    let domain = env("CADRA_DOMAIN")?;
    let route = route::UploadRoute::load(&base)?;
    let mut seed = Zeroizing::new([0; 32]);
    // Duplicate the raw pipe and cap read-ahead at one byte across the
    // registration boundary. The sealer inherits the original handle.
    #[cfg(unix)]
    let pipe = {
        use std::os::fd::AsFd;
        std::io::stdin().as_fd().try_clone_to_owned()?
    };
    #[cfg(windows)]
    let pipe = {
        use std::os::windows::io::AsHandle;
        std::io::stdin().as_handle().try_clone_to_owned()?
    };
    let mut input = std::io::BufReader::with_capacity(1, std::fs::File::from(pipe));
    if std::env::var("CADRA_KEY_PIPE").as_deref() != Ok("1") {
        return Err("service signing key pipe required".into());
    }
    input.read_exact(&mut *seed)?;
    let key = signing_key_from_seed(&seed);
    let hpke_private = crate::handoff::derive_key_agreement_private_key(&seed)?;
    drop(seed);
    let key_agreement_method = crate::handoff::resolve_key_agreement_method(
        &method,
        std::env::var("CADRA_KEY_AGREEMENT_METHOD").ok().as_deref(),
    )?;
    let hpke_public = arkret_crypto::hpke::x25519_public_key(&*hpke_private)?;
    let hpke_multibase = crate::handoff::encode_x25519_multikey_multibase(&hpke_public);
    println!("CADRA_KEY_AGREEMENT={hpke_multibase}");
    println!(
        "CADRA_PUBLIC={}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
    );
    std::io::stdout().flush()?;
    if read_control(&mut input)?.trim() != "go" {
        return Err("not registered".into());
    }
    let limits = Limits::load()?;
    let binding = serde_json::json!([
        limits.bytes,
        limits.duration_ms,
        method,
        key_agreement_method,
        endpoint.as_str(),
        destination,
        domain,
        env("CADRA_FOCUS")?,
        hpke_multibase,
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
    ]);
    let dedup_dir = if let Some(job) = std::env::var_os("CADRA_JOB") {
        let dir = std::path::PathBuf::from(job).join("dedup");
        std::fs::create_dir_all(&dir)?;
        Some(dir)
    } else {
        None
    };
    let resume = std::env::var("CADRA_RESUME_INTENT").ok();
    let (start, stop, artifact, ciphertext) = if let Some(handle) = &resume {
        drop(hpke_private);
        println!("CADRA_WAITING");
        std::io::stdout().flush()?;
        let line = read_control(&mut input)?;
        if line.trim() == "abort" {
            return Ok(());
        }
        outbox::restore(&outbox, handle, &binding, &line)?
    } else {
        // No speculative read of the next phase. Only the sealer receives the
        // domain-separated HPKE recipient key, handoff envelope, and track.
        let Some(sealed) = isolated::receive(
            &mut input,
            &source,
            &key_agreement_method,
            hpke_private,
            dedup_dir.as_deref(),
            limits,
        )?
        else {
            return Ok(());
        };
        sealed
    };
    original(&start, EventKind::CallRecordingStart)?;
    let opening: CallRecordingStartPayload =
        serde_json::from_value(serde_json::json!(start.event.payload))?;

    original(&stop, EventKind::CallState)?;
    let grant = start
        .event
        .authorization_ref
        .as_ref()
        .ok_or("missing capture grant")?;
    let expected_origin = CaptureOrigin::MediaService {
        media_service_id: source.clone(),
        focus_id: env("CADRA_FOCUS")?,
    };
    let (scope, origin, capability) = match &artifact {
        CaptureBlobArtifact::Recording(a) => {
            a.encryption
                .validate_start_binding(&start.event.event_id, &opening)?;
            if a.duration_ms == 0 || a.duration_ms > limits.duration_ms {
                return Err("capture duration changed".into());
            }
            (
                &a.scope_ref,
                &a.encryption.context.origin,
                &a.recording_initiator_capability_ref,
            )
        }
        CaptureBlobArtifact::Transcript(a) => {
            a.encryption
                .validate_start_binding(&start.event.event_id, &opening)?;
            (
                &a.scope_ref,
                &a.encryption.context.origin,
                &a.transcript_initiator_capability_ref,
            )
        }
    };
    if scope != &start.event.scope_ref
        || origin != &expected_origin
        || capability.as_ref().map(|id| id.as_str()) != Some(grant.as_str())
        || opening.mode != RecordingMode::AudioOnly
        || stop.event.scope_ref != start.event.scope_ref
        || ciphertext.len() > limits.bytes + ENCODING_BUDGET
    {
        return Err("capture authorization changed".into());
    }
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
            outbox::store(&outbox, binding, &start, &stop, &artifact, &ciphertext)?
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
        if let Some(job) = std::env::var_os("CADRA_JOB") {
            let job = std::path::PathBuf::from(job);
            if job.join("outbox") != outbox {
                return Err("job outbox changed".into());
            }
            persist(&job, "intent", digest.as_bytes())?;
        }
        println!("CADRA_INTENT={digest}");
        std::io::stdout().flush()?;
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
    let send = async || {
        route
            .send(&delivery, &upload, &method, &key, stop.commit.committed_at)
            .await
    };
    let mut receipt = send().await?;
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
        let next = send().await?;
        if serde_json::json!(receipt.response()) != serde_json::json!(next.response()) {
            return Err("receipt changed".into());
        }
        receipt = next;
    }
    let ready =
        receipt.sign_capture_ready(&start.commit, &stop.commit, &key, |artifact, _, _| {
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

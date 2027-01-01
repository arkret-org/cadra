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
mod control;
mod deadline;
use deadline::Deadline;
use std::time::Duration;

#[derive(Debug)]
pub enum WorkerExitReason {
    Configuration,
    Control,
    Expired,
    Authorization,
    Recovery,
    Stop,
}
impl std::fmt::Display for WorkerExitReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for WorkerExitReason {}

fn dedup_directory() -> WorkerResult<std::path::PathBuf> {
    let dir = std::path::PathBuf::from(
        std::env::var_os("CADRA_DEDUP_DIR").ok_or(WorkerExitReason::Configuration)?,
    );
    if !dir.is_absolute() || !dir.symlink_metadata()?.is_dir() {
        return Err(WorkerExitReason::Configuration.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let info = dir.metadata()?;
        if info.mode() & 0o077 != 0 || info.uid() != rustix::process::geteuid().as_raw() {
            return Err(WorkerExitReason::Configuration.into());
        }
    }
    let path = dir.canonicalize()?;
    for name in ["CADRA_OUTBOX", "CADRA_JOB"] {
        if let Some(root) = std::env::var_os(name) {
            let root = std::fs::canonicalize(root)?;
            if path.starts_with(&root) || root.starts_with(&path) {
                return Err(WorkerExitReason::Configuration.into());
            }
        }
    }
    Ok(path)
}

mod isolated;
mod outbox;
mod route;
use outbox::recover_ready;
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
        return Err(WorkerExitReason::Control.into());
    }
    Ok(line)
}

use crate::handoff::verify_original_commit as original;

pub async fn run() -> WorkerResult<()> {
    if std::env::args().nth(1).as_deref() == Some("--compact-dedup") {
        let count = crate::handoff::ledger::compact(&dedup_directory()?)?;
        println!("CADRA_COMPACTED={count}");
        return Ok(());
    }
    let timer = Deadline::start();
    if std::env::args().nth(1).as_deref() == Some("--seal-track") {
        return isolated::seal(&timer);
    }
    let env = |name: &str| std::env::var(name).map_err(|_| WorkerExitReason::Configuration);
    let outbox = std::path::PathBuf::from(env("CADRA_OUTBOX")?);
    if !outbox.is_absolute() || !outbox.symlink_metadata()?.is_dir() {
        return Err("private outbox required".into());
    }
    if let Some(intent) = std::env::args().nth(1) {
        return recover_ready(&outbox, &intent, std::env::args().nth(2).as_deref())
            .map_err(|_| WorkerExitReason::Recovery.into());
    }
    let resume = std::env::var_os("CADRA_RESUME_INTENT")
        .map(|value| {
            value
                .into_string()
                .map_err(|_| WorkerExitReason::Configuration)
        })
        .transpose()?;
    let mut resume_lock = None;
    let restored = if let Some(handle) = &resume {
        let restored = outbox::restore(&outbox, handle).map_err(|_| WorkerExitReason::Recovery)?;
        let (_, (_, stop, artifact, _)) = &restored;
        let end = delivery_end(stop.commit.committed_at, artifact);
        check_times(stop.commit.committed_at, artifact, Timestamp::now())?;
        timer.until(end, Duration::from_secs(15))?;
        // Another signer may have completed while the frozen bytes were read.
        // Take the claim before asking the supervisor for credentials.
        resume_lock = Some(outbox::claim(&outbox, handle)?);
        Some(restored)
    } else {
        if outbox.read_dir()?.next().is_some() {
            return Err(WorkerExitReason::Recovery.into());
        }
        dedup_directory()?;
        None
    };
    let Station {
        endpoint,
        method,
        source,
        destination,
        domain,
        route,
    } = Station::load().map_err(|_| WorkerExitReason::Configuration)?;
    if std::env::var_os("CADRA_SUPERVISED").is_some() {
        println!("CADRA_KEY_REQUEST");
        std::io::stdout().flush()?;
    }
    let (mut input, key, hpke_private) = read_keys()?;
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
        return Err(WorkerExitReason::Control.into());
    }
    // The one-byte reader cannot read past the registration newline.
    let mut input = control::BufferedPipe::new(input.into_inner());
    let limits = Limits::load()?;
    let binding = serde_json::json!({
        "max_bytes":limits.bytes, "max_duration_ms":limits.duration_ms,
        "signing_method":method, "key_agreement_method":key_agreement_method,
        "endpoint":endpoint.as_str(), "destination":destination, "domain":domain,
        "focus":env("CADRA_FOCUS")?, "hpke_public":hpke_multibase,
        "signing_public":arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
    });
    let (start, stop, artifact, ciphertext) = if let Some((saved, sealed)) = restored {
        drop(hpke_private);
        println!("CADRA_WAITING");
        std::io::stdout().flush()?;
        let line = read_control(&mut input)?;
        if line.trim() == "abort" {
            return Ok(());
        }
        if saved != binding
            || serde_json::from_str::<StreamCommitId>(&line)? != sealed.1.commit.commit_id
        {
            return Err(WorkerExitReason::Recovery.into());
        }
        sealed
    } else {
        // No speculative read of the next phase. Only the sealer receives the
        // domain-separated HPKE recipient key, handoff envelope, and track.
        let Some(sealed) = isolated::receive(
            &mut input,
            &source,
            &key_agreement_method,
            hpke_private,
            &timer,
            limits,
        )?
        else {
            return Ok(());
        };
        sealed
    };
    validate_segment(&start, &stop, &artifact, &ciphertext, &source, limits)?;
    let until = delivery_end(stop.commit.committed_at, &artifact);
    timer.until(until, Duration::from_secs(120))?;
    let blob = artifact.commitment().0.clone();
    let upload = CaptureBlobUpload::new(
        artifact.clone(),
        stop.commit.commit_id.clone(),
        &ciphertext,
        &source,
    )?;
    let digest = match resume {
        Some(handle) => handle,
        None => outbox::store(&outbox, binding, &start, &stop, &artifact, &ciphertext)?,
    };
    let _lock = match resume_lock {
        Some(lock) => lock,
        None => outbox::claim(&outbox, &digest)?,
    };
    outbox::announce(&outbox, &digest)?;
    if Timestamp::now() >= until {
        return Err(WorkerExitReason::Expired.into());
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
            .send(
                &delivery,
                &upload,
                &ciphertext,
                &method,
                &key,
                stop.commit.committed_at,
            )
            .await
    };
    let mut receipt = send().await?;
    loop {
        println!("CADRA_RECEIPT={}", blob);
        std::io::stdout().flush()?;
        let (head, retry): (StreamCommitId, bool) =
            serde_json::from_str(&read_control(&mut input)?)?;
        if head != stop.commit.commit_id || Timestamp::now() >= until {
            return Err(WorkerExitReason::Authorization.into());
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
    let (handle, bytes) = outbox::publish_ready(&outbox, &digest, || {
        let ready =
            receipt.sign_capture_ready(&start.commit, &stop.commit, &key, |artifact, _, _| {
                if artifact.commitment().0 != &blob {
                    return Err(WireError::Protocol("changed recording".into()));
                }
                Ok(())
            })?;
        Ok(arkret_canonical::canonical_json_bytes(&ready.into_event())?)
    })?;
    timer.arm(Duration::from_secs(15))?;
    println!("CADRA_HANDLE={handle}");
    println!("CADRA_READY={}", std::str::from_utf8(&bytes)?);
    std::io::stdout().flush()?;
    if read_control(&mut input)?.trim() != "complete" {
        return Err(WorkerExitReason::Control.into());
    }
    Ok(())
}

fn validate_segment(
    start: &CommittedEventFullView,
    stop: &CommittedEventFullView,
    artifact: &CaptureBlobArtifact,
    ciphertext: &[u8],
    source: &DidCoreId,
    limits: Limits,
) -> WorkerResult<()> {
    original(start, EventKind::CallRecordingStart)?;
    let opening: CallRecordingStartPayload =
        serde_json::from_value(serde_json::json!(start.event.payload))?;

    original(stop, EventKind::CallState)?;
    let grant = start
        .event
        .authorization_ref
        .as_ref()
        .ok_or("missing capture grant")?;
    let expected_origin = CaptureOrigin::MediaService {
        media_service_id: source.clone(),
        focus_handle: std::env::var("CADRA_FOCUS")?,
    };
    let (scope, origin, capability) = match artifact {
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
        return Err(WorkerExitReason::Authorization.into());
    }
    let expected_stop = match (artifact, opening.capture_kind) {
        (CaptureBlobArtifact::Recording(_), RecordingCaptureKind::Recording) => {
            serde_json::json!({"call_id":opening.call_id,"recording_transition":{"recording_id":opening.recording_id,"from":"recording","to":"stopped"}})
        }
        (CaptureBlobArtifact::Transcript(_), RecordingCaptureKind::Transcript) => {
            serde_json::json!({"call_id":opening.call_id,"transcript_transition":{"recording_id":opening.recording_id,"from":"transcribing","to":"stopped"}})
        }
        _ => return Err("capture purpose changed".into()),
    };
    check_times(stop.commit.committed_at, artifact, Timestamp::now())?;
    if stop.commit.validate_successor_of(&start.commit).is_err()
        || serde_json::json!(stop.event.payload) != expected_stop
    {
        return Err(WorkerExitReason::Stop.into());
    }
    Ok(())
}

fn delivery_end(stop: Timestamp, artifact: &CaptureBlobArtifact) -> Timestamp {
    let expiry = match artifact {
        CaptureBlobArtifact::Recording(a) => a.retention.retention_expires_at,
        CaptureBlobArtifact::Transcript(a) => a.retention.retention_expires_at,
    };
    let end = stop + jiff::SignedDuration::from_secs(120);
    expiry.map_or(end, |at| end.min(at))
}

fn check_times(
    stop: Timestamp,
    artifact: &CaptureBlobArtifact,
    now: Timestamp,
) -> WorkerResult<()> {
    let created = match artifact {
        CaptureBlobArtifact::Recording(a) => a.created_at,
        CaptureBlobArtifact::Transcript(a) => a.created_at,
    };
    let rule = arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent;
    if now >= delivery_end(stop, artifact)
        || !rule.accepts_at(stop, now)
        || !rule.accepts_at(created, now)
    {
        return Err(WorkerExitReason::Expired.into());
    }
    Ok(())
}

struct Station {
    endpoint: Url,
    method: DidUrl,
    source: DidCoreId,
    destination: DidCoreId,
    domain: String,
    route: route::UploadRoute,
}

impl Station {
    fn load() -> WorkerResult<Self> {
        let env = std::env::var;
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
        Ok(Self {
            endpoint,
            method,
            source,
            destination,
            domain,
            route,
        })
    }
}

fn read_keys() -> WorkerResult<(
    std::io::BufReader<std::fs::File>,
    SigningKey,
    Zeroizing<[u8; 32]>,
)> {
    let mut seed = Zeroizing::new([0; 32]);
    // Duplicate the raw pipe and cap read-ahead at one byte across the
    // registration boundary. The sealer gets its own anonymous pipe.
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
    Ok((input, key, hpke_private))
}

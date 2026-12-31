use super::*;
use arkret_crypto::call_recording::{
    RecordingStreamEncoder, TranscriptStreamEncoder, TranscriptStreamOutput,
};
enum Frozen {
    Audio(crate::FrozenRecording),
    Text(TranscriptStreamOutput, bytes::Bytes),
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CaptureControlHeader {
    start: CommittedEventFullView,
    policy: CommittedEventFullView,
    mls_state: CommittedEventFullView,
    sender_public_key_multibase: String,
    pub delivery_deadline: Timestamp,
    pub media_deadline: Timestamp,
    pub duration_ms: u64,
    selection: [String; 3],
}

impl CaptureControlHeader {
    pub fn parse(line: &str, limits: Limits) -> WorkerResult<Self> {
        if !line.trim_start().starts_with('{') {
            return Err(WorkerExitReason::Control.into());
        }
        let header: Self = serde_json::from_str(line).map_err(|_| WorkerExitReason::Control)?;
        if !(1..=limits.duration_ms).contains(&header.duration_ms) {
            return Err(WorkerExitReason::Control.into());
        }
        Ok(header)
    }

    pub fn budget(&self) -> Duration {
        Duration::from_millis(self.duration_ms + 15000)
    }
}

pub(super) fn media_length(line: &str, limits: Limits) -> WorkerResult<usize> {
    let length = serde_json::from_str(line).map_err(|_| WorkerExitReason::Control)?;
    if !(1..=limits.bytes).contains(&length) {
        return Err(WorkerExitReason::Control.into());
    }
    Ok(length)
}

pub(super) fn capture(
    input: &mut impl BufRead,
    line: &str,
    source: &DidCoreId,
    recipient_key_id: &DidUrl,
    hpke_private: &[u8; 32],
    dedup_dir: &std::path::Path,
    timer: &Deadline,
) -> WorkerResult<SealedCapture> {
    let limits = Limits::load()?;
    let header = CaptureControlHeader::parse(line, limits)?;
    let budget = header.budget();
    let CaptureControlHeader {
        start,
        policy,
        mls_state,
        sender_public_key_multibase,
        delivery_deadline,
        media_deadline: deadline,
        duration_ms,
        selection,
    } = header;
    if selection
        .iter()
        .any(|id| id.trim().is_empty() || id.len() > 4096 || id.chars().any(char::is_control))
    {
        return Err("invalid room, publisher or track".into());
    }
    let track = serde_json::to_string(&selection)?;
    original(&start, EventKind::CallRecordingStart)?;
    let opening: CallRecordingStartPayload =
        serde_json::from_value(serde_json::json!(start.event.payload))?;
    if opening.mode != RecordingMode::AudioOnly
        || opening.capture_producer
            != (CaptureProducer::MediaService {
                service_id: source.clone(),
            })
        || !arkret_wire::ProtocolTimeToleranceScenario::CaptureStart.accepts_window(
            start.commit.committed_at,
            delivery_deadline,
            Timestamp::now(),
        )
    {
        return Err("capture fence refused".into());
    }
    let focus = std::env::var("CADRA_FOCUS")?;
    let dek_binding = crate::handoff::reconstruct_verified_dek_binding(
        source,
        recipient_key_id,
        &focus,
        &start,
        &policy,
        &mls_state,
    )?;
    timer.until(delivery_deadline.min(deadline), Duration::from_secs(15))?;
    let grant = GrantId::new(
        start
            .event
            .authorization_ref
            .as_ref()
            .ok_or("grant missing")?
            .as_str()
            .to_owned(),
    )?;
    let handoff: crate::handoff::SignedCaptureDekHandoff =
        serde_json::from_str(&read_control(input)?)?;
    let mut dedup = crate::handoff::CaptureHandoffDeduplicator::with_directory(dedup_dir)?;
    let segment = handoff.verify_and_open(
        &dek_binding,
        &sender_public_key_multibase,
        hpke_private,
        start.commit.committed_at,
        delivery_deadline,
        arkret_canonical::Timestamp::now(),
        &mut dedup,
    )?;
    let now = Timestamp::now();
    if now >= delivery_deadline
        || now + jiff::SignedDuration::from_millis(duration_ms as i64) >= deadline
    {
        return Err(WorkerExitReason::Expired.into());
    }
    timer.until(deadline, budget)?;
    println!("CADRA_ADMITTED");
    std::io::stdout().flush()?;
    let length = media_length(&read_control(input)?, limits)?;
    if Timestamp::now() >= deadline {
        return Err(WorkerExitReason::Expired.into());
    }
    let expected = CaptureOrigin::MediaService {
        media_service_id: source.clone(),
        focus_handle: focus,
    };
    let frozen = match opening.capture_kind {
        RecordingCaptureKind::Recording => {
            let context = CallRecordingEncryptionContext {
                scope_ref: start.event.scope_ref.clone(),
                call_id: opening.call_id.clone(),
                recording_id: opening.recording_id.clone(),
                recording_start_event_id: start.event.event_id.clone(),
                origin: expected,
            };
            let encoder = RecordingStreamEncoder::fresh(
                *segment,
                context.clone(),
                opening
                    .capture_metadata
                    .key_ref
                    .clone()
                    .ok_or("no MLS reference")?,
                262144,
                "audio/ogg".into(),
                arkret_canonical::canonical::DigestSuite::Sha256,
            )?;
            drop(segment);
            // The supervisor binds the single inherited pipe to the selected RTC track.
            let lease = crate::track::TrackLease {
                context: &context,
                metadata: &opening.capture_metadata,
                grant: &grant,
                track: &track,
                deadline,
            };
            let mut writer = crate::track::TrackWriter::new(
                encoder,
                (length + ENCODING_BUDGET).try_into()?,
                lease,
            )?;
            let mut remaining = length;
            let mut chunk = Zeroizing::new(vec![0u8; 64 * 1024]);
            while remaining > 0 {
                let count = remaining.min(chunk.len());
                input.read_exact(&mut chunk[..count])?;
                if remaining == length && !chunk[..count].starts_with(b"OggS") {
                    return Err("invalid recording source".into());
                }
                writer = writer.push(Some(lease), &track, &chunk[..count])?;
                remaining -= count;
            }
            Frozen::Audio(writer.finish(Some(lease))?)
        }
        RecordingCaptureKind::Transcript => {
            // Only the supervised pipe may supply the final UTF-8 text of the
            // authorized track. Keep both the input and DEK off the spool.
            let context = CallTranscriptEncryptionContext {
                scope_ref: start.event.scope_ref.clone(),
                call_id: opening.call_id.clone(),
                recording_id: opening.recording_id.clone(),
                transcript_start_event_id: start.event.event_id.clone(),
                origin: expected,
            };
            let mut encoder = TranscriptStreamEncoder::fresh(
                *segment,
                context,
                opening
                    .capture_metadata
                    .key_ref
                    .clone()
                    .ok_or("missing transcript key reference")?,
                262144,
                "text/plain".into(),
                arkret_canonical::DigestSuite::Sha256,
            )?;
            encoder
                .encryption()
                .validate_start_binding(&start.event.event_id, &opening)?;
            let mut bytes = crate::Spool::default();
            let limit = (length + ENCODING_BUDGET).try_into()?;
            let mut append = |chunk: &[u8]| bytes.append(limit, chunk);
            let mut buffer = Zeroizing::new(vec![0; 65536]);
            let (mut remaining, mut pending, mut nonempty) = (length, 0, false);
            while remaining > 0 {
                let n = remaining.min(buffer.len() - pending);
                input.read_exact(&mut buffer[pending..pending + n])?;
                remaining -= n;
                let bytes = &buffer[..pending + n];
                if Timestamp::now() >= deadline || bytes.contains(&0) {
                    return Err("expired or invalid transcript".into());
                }
                let text = match std::str::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(e) if remaining > 0 && e.error_len().is_none() => {
                        std::str::from_utf8(&bytes[..e.valid_up_to()])?
                    }
                    Err(e) => return Err(e.into()),
                };
                nonempty |= !text.trim().is_empty();
                encoder.push_to(text.as_bytes(), &mut append)?;
                let consumed = text.len();
                let total = pending + n;
                buffer.copy_within(consumed..total, 0);
                pending = total - consumed;
            }
            if !nonempty || pending != 0 {
                return Err("empty transcript".into());
            }
            let output = encoder.finish(append)?;
            Frozen::Text(output, bytes.freeze()?)
        }
    };

    if arkret_canonical::Timestamp::now() >= deadline {
        return Err("capture expired".into());
    }
    timer.arm(Duration::from_secs(15))?;
    println!("CADRA_SEALED");
    std::io::stdout().flush()?;
    let stop: CommittedEventFullView = serde_json::from_str(&read_control(input)?)?;
    if !arkret_wire::ProtocolTimeToleranceScenario::MediaInteraction
        .accepts_at(stop.commit.committed_at, Timestamp::now())
    {
        return Err("stop outside the live media interaction window".into());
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

            frozen.prepare_upload(artifact.clone(), stop.commit.commit_id.clone(), source)?;
            (
                CaptureBlobArtifact::Recording(Box::new(artifact)),
                frozen.ciphertext,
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
    Ok((start, stop, artifact, bytes))
}

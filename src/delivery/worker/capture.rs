use super::*;
use arkret_crypto::call_recording::{
    RecordingStreamEncoder, TranscriptStreamEncoder, TranscriptStreamOutput,
};
enum Frozen {
    Audio(crate::FrozenRecording),
    Text(TranscriptStreamOutput, Vec<u8>),
}
pub(super) async fn capture(
    input: &mut impl BufRead,
    line: &str,
    source: &DidCoreId,
    limits: Limits,
) -> WorkerResult<SealedCapture> {
    let (start, context, deadline, length, duration_ms, selection): (
        CommittedEventFullView,
        serde_json::Value,
        Timestamp,
        usize,
        u64,
        [String; 3],
    ) = serde_json::from_str(line)?;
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
        || !(1..=limits.bytes).contains(&length)
        || !(1..=limits.duration_ms).contains(&duration_ms)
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
    if arkret_canonical::Timestamp::now() >= deadline {
        return Err("capture expired".into());
    }
    let focus = std::env::var("CADRA_FOCUS")?;
    let expected = CaptureOrigin::MediaService {
        media_service_id: source.clone(),
        focus_id: focus,
    };
    let frozen = match opening.capture_kind {
        RecordingCaptureKind::Recording => {
            let context: CallRecordingEncryptionContext = serde_json::from_value(context)?;
            if context.scope_ref != start.event.scope_ref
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
            let mut audio = Zeroizing::new(vec![0u8; length]);
            input.read_exact(&mut audio)?;
            if Timestamp::now() >= deadline {
                return Err("transcript expired".into());
            }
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
                262144,
                "text/plain".into(),
                arkret_canonical::DigestSuite::Sha256,
            )?;
            encoder
                .encryption()
                .validate_start_binding(&start.event.event_id, &opening)?;
            let mut bytes = Vec::new();
            let limit = (length + ENCODING_BUDGET).try_into()?;
            let mut append = |chunk: &[u8]| crate::append_bounded(&mut bytes, limit, chunk);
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
    let stop: CommittedEventFullView = serde_json::from_str(&read_control(input)?)?;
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

            frozen.prepare_upload(artifact.clone(), stop.commit.commit_id.clone(), source)?;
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
    Ok((start, stop, artifact, bytes))
}

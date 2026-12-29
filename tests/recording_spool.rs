use std::num::NonZeroUsize;

use arkret_canonical::canonical::DigestSuite;
use arkret_crypto::call_recording::{RecordingStreamEncoder, decrypt_recording};
use arkret_models_collaboration::events_payloads::call::CallRecordingArtifact;
use cadra::RecordingSpool;

// Descriptor shape copied from Arkret's call-current recording codec KAT.
// The local test bytes and key exercise the codec, not media authorization.
const KEY: [u8; 32] = [7; 32];

fn spool(limit: usize) -> (RecordingSpool, CallRecordingArtifact) {
    let artifact: CallRecordingArtifact =
        serde_json::from_str(include_str!("fixtures/recording-artifact.json")).unwrap();
    let encoder = RecordingStreamEncoder::fresh(
        KEY,
        artifact.encryption.context.clone(),
        artifact.encryption.key_ref.clone(),
        artifact.encryption.segment_bytes,
        artifact.media_type.clone(),
        DigestSuite::Sha256,
    )
    .unwrap();
    (
        RecordingSpool::new(encoder, NonZeroUsize::new(limit).unwrap()),
        artifact,
    )
}

#[test]
fn frozen_bytes_and_descriptor_are_accepted_by_the_sdk_decoder() {
    let (mut spool, mut artifact) = spool(1100);
    let input = [0x89; 1041];
    for part in input.chunks(317) {
        spool.push(part).unwrap();
    }
    let frozen = spool.finish().unwrap();
    let descriptor = frozen.descriptor();
    assert_eq!(
        artifact.encryption.key_commitment,
        descriptor.encryption().key_commitment
    );
    artifact.encryption = descriptor.encryption().clone();
    artifact.blob_ref = descriptor.blob_ref().clone();
    artifact.size_bytes = descriptor.size_bytes();
    artifact.media_type = descriptor.media_type().to_owned();
    assert_eq!(artifact.size_bytes as usize, frozen.ciphertext().len());
    assert_eq!(
        decrypt_recording(&KEY, &artifact, frozen.ciphertext())
            .unwrap()
            .as_slice(),
        input
    );
    artifact.encryption.key_commitment =
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"different content key")).unwrap();
    assert!(decrypt_recording(&KEY, &artifact, frozen.ciphertext()).is_err());
}

#[test]
fn empty_attempt_has_no_artifact() {
    let (mut spool, _) = spool(32);
    spool.push(&[]).unwrap();
    assert!(spool.finish().is_err());
}

#[test]
fn intermediate_overflow_poisoned_attempt_cannot_finish() {
    let (mut spool, _) = spool(1039);
    assert!(spool.push(&[7; 1025]).is_err());
    assert!(spool.finish().is_err());
}

#[test]
fn final_overflow_has_no_artifact() {
    let (mut spool, _) = spool(16);
    spool.push(&[7]).unwrap();
    assert!(spool.finish().is_err());
}

#[test]
fn upload_binds_the_original_service_and_reuses_frozen_bytes() {
    use arkret_models_collaboration::objects::capture_blob::CaptureBlobUpload;
    use arkret_wire::{DidCoreId, StreamCommitId};
    let (mut spool, artifact) = spool(1100);
    spool.push(&[9; 1041]).unwrap();
    let frozen = spool.finish().unwrap();
    let stop = StreamCommitId::new("ak:stream_commit:AYsM5LR_x_KJQd23F28YjZzrYXonwnS9HlD0_IU-pxcA")
        .unwrap();
    let service = DidCoreId::new("ak:did_core:web:media.example").unwrap();
    let other = DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert!(
        frozen
            .prepare_upload(artifact.clone(), stop.clone(), &other)
            .is_err()
    );
    let mut changed = artifact.clone();
    changed.media_type = "video/webm".into();
    assert!(
        frozen
            .prepare_upload(changed, stop.clone(), &service)
            .is_err()
    );
    let upload = frozen
        .prepare_upload(artifact, stop.clone(), &service)
        .unwrap();
    let first = upload.multipart().unwrap();
    let retry = upload.multipart().unwrap();
    assert_eq!(first.parts(), retry.parts());
    assert!(std::ptr::eq(first.parts()[1], frozen.ciphertext().as_ref()));
    let head = std::str::from_utf8(first.parts()[0]).unwrap();
    assert!(head.contains(stop.as_str()));
    assert!(head.contains(frozen.descriptor().blob_ref().as_str()));
    let mut corrupt = frozen.ciphertext().to_vec();
    corrupt[0] ^= 1;
    assert!(CaptureBlobUpload::new(upload.artifact().clone(), stop, &corrupt, &service).is_err());
}

#[test]
fn service_signature_covers_the_complete_multipart_and_retry_key() {
    use arkret_signatures::http_signature::{
        HttpSignatureScenario, SignatureVerificationPolicy, signing_key_from_seed,
        verify_signed_http_message,
    };
    use arkret_wire::{DidCoreId, DidUrl, StreamCommitId};
    use cadra::delivery::CaptureDelivery;
    let (mut spool, artifact) = spool(1100);
    spool.push(&[17; 1030]).unwrap();
    let frozen = spool.finish().unwrap();
    let source = DidCoreId::new("ak:did_core:web:media.example").unwrap();
    let stop = StreamCommitId::new("ak:stream_commit:AYsM5LR_x_KJQd23F28YjZzrYXonwnS9HlD0_IU-pxcA")
        .unwrap();
    let upload = frozen.prepare_upload(artifact, stop, &source).unwrap();
    let delivery = CaptureDelivery {
        source: &source,
        destination: &DidCoreId::new("ak:did_core:web:governor.example").unwrap(),
        endpoint: &"https://governor.example:8443/_arkret/edge/capture-blobs/upload"
            .parse()
            .unwrap(),
        source_domain: "media.example",
        destination_domain: "governor.example",
        idempotency_key: "frozen-attempt",
    };
    let key = signing_key_from_seed(&[11; 32]);
    let id = DidUrl::new("did:web:media.example#signing").unwrap();
    let now = 1_800_000_000;
    let borrowed = DidUrl::new("did:web:governor.example#signing").unwrap();
    assert!(delivery.sign(&upload, &borrowed, &key, now).is_err());
    let attempt = delivery.sign(&upload, &id, &key, now).unwrap();
    let req = attempt.request;
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &[
            "content-digest",
            "idempotency-key",
            "source-trust-domain",
            "destination-trust-domain",
        ],
    )
    .unwrap();
    let verify = |headers: Vec<(String, String)>, bytes: &[u8]| {
        verify_signed_http_message(
            &req.method,
            &req.target_uri,
            &req.authority,
            &req.path,
            headers,
            bytes,
            &key.verifying_key(),
            &policy,
            now,
        )
    };
    let mut body = attempt.body.parts().concat();
    verify(req.headers.clone(), &body).unwrap();
    let mut changed = req.headers.clone();
    changed
        .iter_mut()
        .find(|(n, _)| n == "idempotency-key")
        .unwrap()
        .1 = "swapped".into();
    assert!(verify(changed, &body).is_err());
    body[attempt.body.parts()[0].len()] ^= 1;
    assert!(verify(req.headers, &body).is_err());
}

#[test]
fn writer_stops_on_revocation_rotation_expiry_or_wrong_track() {
    use arkret_models_collaboration::events_payloads::call::RecordingStartMetadata;
    use cadra::track::{TrackLease, TrackWriter};
    use jiff::SignedDuration;

    let (_, artifact) = spool(1100);
    let metadata = RecordingStartMetadata {
        key_ref: Some(artifact.encryption.key_ref.clone()),
        retention: artifact.retention.clone(),
    };
    let lease = TrackLease {
        context: &artifact.encryption.context,
        metadata: &metadata,
        grant: artifact
            .recording_initiator_capability_ref
            .as_ref()
            .unwrap(),
        track: "room/alice/one",
        deadline: arkret_canonical::Timestamp::now() + SignedDuration::from_secs(30),
    };
    let writer = || {
        let encoder = RecordingStreamEncoder::fresh(
            KEY,
            lease.context.clone(),
            artifact.encryption.key_ref.clone(),
            1024,
            artifact.media_type.clone(),
            DigestSuite::Sha256,
        )
        .unwrap();
        TrackWriter::new(encoder, NonZeroUsize::new(1100).unwrap(), lease)
            .unwrap()
            .push(Some(lease), lease.track, &[1; 1025])
            .unwrap()
    };
    assert!(writer().push(None, lease.track, &[2]).is_err());
    assert!(writer().finish(None).is_err());
    assert!(writer().push(Some(lease), "room/bob/one", &[2]).is_err());
    let expired = TrackLease {
        deadline: arkret_canonical::Timestamp::now(),
        ..lease
    };
    assert!(writer().finish(Some(expired)).is_err());
    let mut rotated = metadata.clone();
    let mut value = serde_json::to_value(&metadata.key_ref).unwrap();
    value["group_state_ref"] = serde_json::json!(artifact.recording_start_event_id);
    rotated.key_ref = serde_json::from_value(value).unwrap();
    let next = TrackLease {
        metadata: &rotated,
        ..lease
    };
    assert!(writer().push(Some(next), lease.track, &[2]).is_err());
    assert!(writer().finish(Some(next)).is_err());
    let frozen = writer().finish(Some(lease)).unwrap();
    let stop = arkret_wire::StreamCommitId::new(
        "ak:stream_commit:AYsM5LR_x_KJQd23F28YjZzrYXonwnS9HlD0_IU-pxcA",
    )
    .unwrap();
    let service = arkret_wire::DidCoreId::new("ak:did_core:web:media.example").unwrap();
    assert!(
        frozen
            .prepare_upload(artifact.clone(), stop.clone(), &service)
            .is_ok()
    );
    let mut changed = artifact;
    changed.recording_initiator_capability_ref = None;
    assert!(frozen.prepare_upload(changed, stop, &service).is_err());
}

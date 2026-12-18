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

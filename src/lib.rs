//! Recording ciphertext preparation and signed HTTPS delivery.
//! Media ingress and capture authorization remain the caller’s responsibility.

pub mod delivery;
pub mod track;

use std::num::NonZeroUsize;

use arkret_crypto::{
    Error, Result,
    call_recording::{RecordingStreamEncoder, RecordingStreamOutput},
};
use arkret_models_collaboration::{
    events_payloads::call::CallRecordingArtifact,
    objects::capture_blob::{CaptureBlobArtifact, CaptureBlobUpload},
};
use arkret_wire::{DidCoreId, StreamCommitId};

/// One in-memory preparation attempt. The caller must hold the authorized
/// capture fence when admitting media and must stop admitting bytes on loss of
/// authority. The SDK retains at most its configured final plaintext segment.
pub struct RecordingSpool {
    encoder: RecordingStreamEncoder,
    ciphertext: Vec<u8>,
    limit: NonZeroUsize,
    admitted: bool,
}

/// Exact ciphertext and the descriptor calculated from those same bytes.
/// Borrow both across upload attempts; never re-encrypt as part of a retry.
pub struct FrozenRecording {
    ciphertext: Vec<u8>,
    descriptor: RecordingStreamOutput,
    writer_grant: Option<arkret_wire::GrantId>,
}

impl RecordingSpool {
    pub fn new(encoder: RecordingStreamEncoder, limit: NonZeroUsize) -> Self {
        Self {
            encoder,
            ciphertext: Vec::new(),
            limit,
            admitted: false,
        }
    }

    /// Synchronous so the caller can keep the capture fence through emission.
    pub fn push(&mut self, plaintext: &[u8]) -> Result<()> {
        self.encoder.push_to(plaintext, |chunk| {
            append_bounded(&mut self.ciphertext, self.limit, chunk)
        })?;
        self.admitted |= !plaintext.is_empty();
        Ok(())
    }

    /// Seal only already-admitted bytes; this cannot grant additional ingress.
    pub fn finish(self) -> Result<FrozenRecording> {
        let Self {
            encoder,
            mut ciphertext,
            limit,
            admitted,
        } = self;
        if !admitted {
            return Err(Error::Protocol("cannot freeze an empty recording".into()));
        }
        let descriptor = encoder.finish(|chunk| append_bounded(&mut ciphertext, limit, chunk))?;
        Ok(FrozenRecording {
            ciphertext,
            descriptor,
            writer_grant: None,
        })
    }
}

impl FrozenRecording {
    /// Bind an already authorized Stop and the original service to these
    /// exact bytes. Never silently relabel a different capture or epoch.
    pub fn prepare_upload(
        &self,
        mut artifact: CallRecordingArtifact,
        stop: StreamCommitId,
        source: &DidCoreId,
    ) -> arkret_wire::Result<CaptureBlobUpload<'_>> {
        let encryption = self.descriptor.encryption();
        if self.writer_grant.as_ref().is_some_and(|grant| {
            artifact.recording_initiator_capability_ref.as_ref() != Some(grant)
        }) || artifact.encryption.context != encryption.context
            || artifact.encryption.key_ref != encryption.key_ref
            || artifact.media_type != self.descriptor.media_type()
        {
            return Err(arkret_wire::WireError::Protocol(
                "capture binding changed".into(),
            ));
        }
        artifact.encryption = encryption.clone();
        artifact.blob_ref = self.descriptor.blob_ref().clone();
        artifact.size_bytes = self.descriptor.size_bytes();
        CaptureBlobUpload::new(
            CaptureBlobArtifact::Recording(Box::new(artifact)),
            stop,
            &self.ciphertext,
            source,
        )
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn descriptor(&self) -> &RecordingStreamOutput {
        &self.descriptor
    }
}

fn append_bounded(output: &mut Vec<u8>, limit: NonZeroUsize, chunk: &[u8]) -> Result<()> {
    if chunk.len() > limit.get().saturating_sub(output.len()) {
        return Err(Error::Protocol(
            "recording ciphertext limit exceeded".into(),
        ));
    }
    let needed = output.len() + chunk.len();
    if needed > output.capacity() {
        let target = needed
            .max(output.capacity().saturating_mul(2))
            .min(limit.get());
        output
            .try_reserve_exact(target - output.len())
            .map_err(|_| Error::Protocol("recording ciphertext allocation failed".into()))?;
    }
    output.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciphertext_cap_rejects_whole_chunk_without_mutating_prior_bytes() {
        let mut output = Vec::new();
        let limit = NonZeroUsize::new(4).unwrap();
        append_bounded(&mut output, limit, &[1, 2, 3]).unwrap();
        assert!(append_bounded(&mut output, limit, &[4, 5]).is_err());
        assert_eq!(output, [1, 2, 3]);
        append_bounded(&mut output, limit, &[4]).unwrap();
        assert_eq!(output, [1, 2, 3, 4]);
    }
}

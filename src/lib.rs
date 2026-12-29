//! Recording ciphertext preparation and signed HTTPS delivery.
//! Media ingress and capture authorization remain the caller’s responsibility.

pub mod delivery;
pub mod handoff;
mod spool;
pub mod track;
use spool::Spool;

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

/// One file-backed preparation attempt. The caller must hold the authorized
/// capture fence when admitting media and must stop admitting bytes on loss of
/// authority. The SDK retains at most its configured final plaintext segment.
pub struct RecordingSpool {
    encoder: RecordingStreamEncoder,
    ciphertext: Spool,
    limit: NonZeroUsize,
    admitted: bool,
}

/// Exact ciphertext and the descriptor calculated from those same bytes.
/// Borrow both across upload attempts; never re-encrypt as part of a retry.
pub struct FrozenRecording {
    ciphertext: bytes::Bytes,
    descriptor: RecordingStreamOutput,
    writer_grant: Option<arkret_wire::GrantId>,
}

impl RecordingSpool {
    pub fn new(encoder: RecordingStreamEncoder, limit: NonZeroUsize) -> Self {
        Self {
            encoder,
            ciphertext: Spool::default(),
            limit,
            admitted: false,
        }
    }

    /// Synchronous so the caller can keep the capture fence through emission.
    pub fn push(&mut self, plaintext: &[u8]) -> Result<()> {
        self.encoder
            .push_to(plaintext, |chunk| self.ciphertext.append(self.limit, chunk))?;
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
        let descriptor = encoder.finish(|chunk| ciphertext.append(limit, chunk))?;
        Ok(FrozenRecording {
            ciphertext: ciphertext.freeze()?,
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

    pub fn ciphertext(&self) -> &bytes::Bytes {
        &self.ciphertext
    }

    pub fn descriptor(&self) -> &RecordingStreamOutput {
        &self.descriptor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciphertext_cap_rejects_whole_chunk_without_mutating_prior_bytes() {
        let mut output = Spool::default();
        let limit = NonZeroUsize::new(4).unwrap();
        output.append(limit, &[1, 2, 3]).unwrap();
        assert!(output.append(limit, &[4, 5]).is_err());
        output.append(limit, &[4]).unwrap();
        assert_eq!(&output.freeze().unwrap()[..], &[1, 2, 3, 4]);
    }
}

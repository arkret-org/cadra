//! Writer for one authorized track. The supervisor must supply current facts
//! under its authorization and MLS installation lock through each operation.
use super::*;
use arkret_canonical::Timestamp;
use arkret_models_collaboration::events_payloads::call::{
    CallRecordingEncryptionContext, RecordingStartMetadata,
};
use arkret_wire::GrantId;

/// A borrowed view of the live grant. Pass None on denial or lookup failure.
/// The track identifier must be scoped by room and publisher by the supervisor.
#[derive(Clone, Copy)]
pub struct TrackLease<'a> {
    pub context: &'a CallRecordingEncryptionContext,
    pub metadata: &'a RecordingStartMetadata,
    pub grant: &'a GrantId,
    pub track: &'a str,
    pub deadline: Timestamp,
}

/// Consuming operations drop all pending bytes on denial. A later renewal
/// cannot resume a writer that already observed revocation or key rotation.
pub struct TrackWriter {
    spool: RecordingSpool,
    grant: GrantId,
    track: String,
    deadline: Timestamp,
}

impl TrackWriter {
    pub fn new(
        encoder: RecordingStreamEncoder,
        limit: NonZeroUsize,
        lease: TrackLease<'_>,
    ) -> Result<Self> {
        let writer = Self {
            spool: RecordingSpool::new(encoder, limit),
            grant: lease.grant.clone(),
            track: lease.track.to_owned(),
            deadline: lease.deadline,
        };
        writer.check(Some(lease))?;
        Ok(writer)
    }

    fn check(&self, current: Option<TrackLease<'_>>) -> Result<Timestamp> {
        let encryption = self.spool.encoder.encryption();
        if let Some(lease) = current.filter(|lease| {
            lease.context == &encryption.context
                && lease.metadata.key_ref.as_ref() == Some(&encryption.key_ref)
                && lease.grant == &self.grant
                && !self.track.trim().is_empty()
                && lease.track == self.track
                && arkret_canonical::Timestamp::now() < self.deadline.min(lease.deadline)
        }) {
            Ok(self.deadline.min(lease.deadline))
        } else {
            Err(Error::Protocol("recording lease expired or changed".into()))
        }
    }

    pub fn push(
        mut self,
        current: Option<TrackLease<'_>>,
        source_track: &str,
        bytes: &[u8],
    ) -> Result<Self> {
        self.deadline = self.check(current)?;
        if source_track != self.track {
            return Err(Error::Protocol("unexpected recording track".into()));
        }
        self.spool.push(bytes)?;
        self.check(current)?;
        Ok(self)
    }

    pub fn finish(self, current: Option<TrackLease<'_>>) -> Result<FrozenRecording> {
        let deadline = self.check(current)?;
        let mut frozen = self.spool.finish()?;
        frozen.writer_grant = Some(self.grant);
        if arkret_canonical::Timestamp::now() >= deadline {
            return Err(Error::Protocol(
                "recording lease expired during seal".into(),
            ));
        }
        Ok(frozen)
    }
}

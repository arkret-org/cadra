//! Only the verified upload path can construct this local continuation.
//! It confers no read rights and does not represent Station acceptance of Ready.
use super::*;
use arkret_canonical::Timestamp;
use arkret_models_collaboration::{
    events_payloads::call::{
        CallRecordingArtifact, CallRecordingMetadata, CallRecordingState, CallRecordingTransition,
        CallStatePayload,
    },
    objects::{blob::BlobUploadResponseBody, capture_blob::CaptureBlobArtifact},
};
use arkret_wire::{
    ActorId, AuthoredEvent, Event, EventId, EventKind, StreamCommit, StreamCommitId,
};

pub struct UploadedCapture {
    response: BlobUploadResponseBody,
    artifact: CaptureBlobArtifact,
    stop: StreamCommitId,
    stopped_at: Timestamp,
    source: DidCoreId,
    method: DidUrl,
    public: ed25519_dalek::VerifyingKey,
}

impl UploadedCapture {
    pub(super) fn new(
        upload: &CaptureBlobUpload<'_>,
        response: BlobUploadResponseBody,
        source: &DidCoreId,
        method: &DidUrl,
        key: &SigningKey,
        stopped_at: Timestamp,
    ) -> Self {
        Self {
            response,
            artifact: upload.artifact().clone(),
            stop: upload.stopped_state_commit_id().clone(),
            stopped_at,
            source: source.clone(),
            method: method.clone(),
            public: key.verifying_key(),
        }
    }

    pub fn response(&self) -> &BlobUploadResponseBody {
        &self.response
    }

    /// The caller must verify both accepted commits and keep the live permission
    /// fence through signing. Recheck the original grant, assignment, normal
    /// Stop and pending result under that fence. Forward the returned Event
    /// unchanged via the authorized hosting Station, including on retry.
    pub fn sign_recording_ready(
        self,
        start: &StreamCommit,
        stop: &StreamCommit,
        key: &SigningKey,
        recheck: impl FnOnce(&CallRecordingArtifact, &StreamCommit, &StreamCommit) -> Result<()>,
    ) -> Result<AuthoredEvent> {
        self.artifact.validate_service(&self.source)?;
        let CaptureBlobArtifact::Recording(a) = self.artifact else {
            return Err(WireError::Protocol("expected recording upload".into()));
        };
        if start.event_ref != a.recording_start_event_id
            || start.stream_ref.scope_ref() != a.scope_ref
            || start.stream_ref != stop.stream_ref
            || start.stream_position >= stop.stream_position
            || start.committed_at > stop.committed_at
            || stop.commit_id != self.stop
            || stop.committed_at != self.stopped_at
            || key.verifying_key() != self.public
        {
            return Err(WireError::Protocol(
                "capture history or producer changed".into(),
            ));
        }
        recheck(&a, start, stop)?;
        sign(
            *a,
            start.commit_id.clone(),
            self.stopped_at,
            self.source,
            &self.method,
            key,
            arkret_canonical::Timestamp::now(),
        )
    }
}

fn sign(
    a: CallRecordingArtifact,
    pending: StreamCommitId,
    stopped_at: Timestamp,
    source: DidCoreId,
    method: &DidUrl,
    key: &SigningKey,
    now: Timestamp,
) -> Result<AuthoredEvent> {
    let now = arkret_canonical::normalize_timestamp_canonical(now);
    if !(stopped_at..stopped_at + jiff::SignedDuration::from_secs(120)).contains(&now)
        || a.created_at > now
        || a.retention
            .retention_expires_at
            .is_some_and(|expiry| expiry <= now)
    {
        return Err(WireError::Protocol(
            "recording publication window closed".into(),
        ));
    }
    let scope_ref = a.scope_ref.clone();
    let payload = CallStatePayload {
        call_id: a.call_id.clone(),
        state_transition: None,
        focus: None,
        transcript_transition: None,
        roster_delta: None,
        moderation_delta: None,
        recording_transition: Some(CallRecordingTransition {
            recording_id: a.recording_id.clone(),
            from: CallRecordingState::Stopped,
            to: CallRecordingState::Ready,
            expected_commit_id: Some(pending),
            timeout_basis: None,
            capture_metadata: Some(CallRecordingMetadata {
                artifact: Some(a),
                ..Default::default()
            }),
        }),
    };
    payload
        .validate()
        .map_err(|e| WireError::Protocol(e.to_string()))?;
    let suite = arkret_canonical::DigestSuite::Sha256;
    let event = Event {
        event_id: EventId::from_digest(suite, [0; 32]),
        kind: EventKind::CallState,
        scope_ref,
        actor_id: ActorId::service(source),
        executed_by: None,
        authorization_ref: None,
        applet_id: None,
        external_ref: None,
        created_at: now,
        semantic_refs: Vec::new(),
        payload: serde_json::from_value(serde_json::to_value(payload).map_err(invalid)?)
            .map_err(invalid)?,
        producer_proof: None,
    };
    let mut authored = AuthoredEvent::finalize_with_digest_suite(event, suite)?;
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::new(key.clone(), method.as_str());
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(now),
    )
    .map_err(invalid)?;
    authored.validate_proof_bindings_with_digest_suite(suite)?;
    Ok(authored)
}

fn invalid(e: impl std::fmt::Display) -> WireError {
    WireError::Protocol(e.to_string())
}

#[cfg(test)]
#[test]
fn original_recording_proof_binds_pending_revision_and_closes_at_deadline() {
    let artifact: CallRecordingArtifact =
        serde_json::from_str(include_str!("../../tests/fixtures/recording-artifact.json")).unwrap();
    let source = DidCoreId::new("ak:did_core:web:media.example").unwrap();
    let method = DidUrl::new("did:web:media.example#recording").unwrap();
    let key = SigningKey::from_bytes(&[42; 32]);
    let pending = StreamCommitId::from_digest([12; 32]);
    let at = artifact.created_at;
    let attempt = |ms| {
        sign(
            artifact.clone(),
            pending.clone(),
            at,
            source.clone(),
            &method,
            &key,
            at + jiff::SignedDuration::from_millis(ms),
        )
    };
    assert!(attempt(120000).is_err());
    let event = attempt(119999).unwrap().into_event();
    assert_eq!(event.actor_id, ActorId::service(source));
    assert!(event.applet_id.is_none() && event.executed_by.is_none());
    let transition = &event.payload["recording_transition"];
    assert_eq!(transition["expected_commit_id"], pending.as_str());
    assert_eq!(
        transition["capture_metadata"]["artifact"],
        serde_json::json!(artifact)
    );
    let bytes = arkret_signatures::EventProofBuilder::new()
        .envelope_bytes(&event)
        .unwrap();
    let verify = |k: &SigningKey| {
        arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
            event.producer_proof.as_ref().unwrap(),
            &bytes,
            &event.actor_id,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: k.verifying_key().to_bytes().to_vec(),
            },
            arkret_canonical::DigestSuite::Sha256,
        )
    };
    verify(&key).unwrap();
    assert!(verify(&SigningKey::from_bytes(&[43; 32])).is_err());
}

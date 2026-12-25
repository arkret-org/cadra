//! RFC 9180 HPKE segment DEK handoff verification and `(call_id, capture_kind, recording_id, mls_epoch)` deduplication.
//!
//! Both sides reconstruct [`CaptureDekBinding`] exclusively from verified
//! content-addressed originals. No unauthenticated AAD member is accepted from
//! the sender, and raw DEK bytes are never persisted to disk.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use arkret_canonical::{
    Timestamp, base64url_decode, base64url_encode, canonical_json_bytes, decode_ed25519_multibase,
    decode_multibase_base58btc, encode_multibase_base58btc,
};
use arkret_crypto::call_recording::handoff::CaptureDekBinding;
use arkret_crypto::{Error, Result, hpke};
use arkret_models_collaboration::events_payloads::RealmSettingsUpdatePayload;
use arkret_models_collaboration::events_payloads::call::{
    CallRecordingStartPayload, CaptureProducer, RecordingMode,
};
use arkret_models_crypto::{MlsCommitPayload, RecordingCaptureKind};
use arkret_models_kernel::events_payloads::mls::MlsGenesisPayload;
use arkret_wire::{
    ActorId, Base64UrlString, CallId, CallRecordingId, CommittedEventFullView, Did, DidCoreId,
    DidUrl, EventKind, project_did_to_core_id,
};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const HANDOFF_CONTEXT: &str = "ak.rtc_capture_dek_handoff.v1";
const KEY_AGREEMENT_DERIVATION_DOMAIN: &[u8] = b"ak.cadra.key_agreement.v1\0";
const DEDUP_COMMITMENT_DOMAIN: &[u8] = b"ak.cadra.dek_dedup.v1\0";

/// Derive a domain-separated 32-byte X25519 `keyAgreement` private key from the
/// service seed so the isolated sealer never receives the Ed25519 signing seed.
pub fn derive_key_agreement_private_key(service_seed: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut hasher = Sha256::new();
    hasher.update(KEY_AGREEMENT_DERIVATION_DOMAIN);
    hasher.update(service_seed);
    let mut derived = Zeroizing::new([0_u8; 32]);
    derived.copy_from_slice(&hasher.finalize());
    let public = hpke::x25519_public_key(&*derived)?;
    hpke::validate_x25519_recipient_key(&public)?;
    Ok(derived)
}

/// Encode a 32-byte X25519 public key as a W3C `Multikey` `publicKeyMultibase`
/// (`z` + base58btc(`0xec 0x01 || public_key`)).
pub fn encode_x25519_multikey_multibase(public_key: &[u8; 32]) -> String {
    let mut prefixed = [0_u8; 34];
    prefixed[0] = 0xec;
    prefixed[1] = 0x01;
    prefixed[2..].copy_from_slice(public_key);
    encode_multibase_base58btc(prefixed)
}

/// Decode a W3C `Multikey` `publicKeyMultibase` (`0xec 0x01 || public_key`) into
/// its raw 32-byte X25519 public key and check contributory KEM validity.
pub fn decode_x25519_multikey_multibase(multibase: &str) -> Result<[u8; 32]> {
    let bytes = decode_multibase_base58btc(multibase)
        .map_err(|e| Error::Protocol(format!("invalid X25519 multibase: {e}")))?;
    if bytes.len() != 34 || bytes[..2] != [0xec, 0x01] {
        return Err(Error::Protocol(
            "expected X25519 Multikey multicodec (0xec 0x01)".into(),
        ));
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(&bytes[2..]);
    hpke::validate_x25519_recipient_key(&key)?;
    Ok(key)
}

/// Derive the default `{did}#key-agreement` method URL from `CADRA_SIGNING_METHOD`
/// and ensure it belongs to the same controller DID with a distinct fragment.
pub fn resolve_key_agreement_method(
    signing_method: &DidUrl,
    configured: Option<&str>,
) -> Result<DidUrl> {
    let (controller, signing_fragment) = signing_method
        .as_str()
        .split_once('#')
        .filter(|(_, fragment)| !fragment.is_empty() && !fragment.contains('#'))
        .ok_or_else(|| Error::Protocol("invalid signing method fragment".into()))?;
    let did = Did::new(controller.to_owned())
        .map_err(|e| Error::Protocol(format!("invalid service DID: {e}")))?;
    let candidate = match configured {
        Some(raw) => DidUrl::new(raw.to_owned())
            .map_err(|e| Error::Protocol(format!("invalid keyAgreement method: {e}")))?,
        None => DidUrl::new(format!("{did}#key-agreement"))
            .map_err(|e| Error::Protocol(format!("invalid keyAgreement method: {e}")))?,
    };
    let (candidate_controller, candidate_fragment) = candidate
        .as_str()
        .split_once('#')
        .filter(|(_, fragment)| !fragment.is_empty() && !fragment.contains('#'))
        .ok_or_else(|| Error::Protocol("missing keyAgreement method fragment".into()))?;
    if candidate_controller != did.as_str() || candidate_fragment == signing_fragment {
        return Err(Error::Protocol(
            "keyAgreement method must share controller DID and use a distinct fragment".into(),
        ));
    }
    Ok(candidate)
}

fn verify_original_commit(row: &CommittedEventFullView, expected_kind: EventKind) -> Result<()> {
    row.validate_shape()
        .map_err(|e| Error::Protocol(e.to_string()))?;
    row.commit
        .validate_content_address()
        .map_err(|e| Error::Protocol(e.to_string()))?;
    row.event
        .verify_event_id_matches_content_with_digest_suite(
            row.event.event_id.digest_suite_code().digest_suite(),
        )
        .map_err(|e| Error::Protocol(e.to_string()))?;
    if row.commit.event_ref != row.event.event_id || row.event.kind != expected_kind {
        return Err(Error::Protocol("unexpected original commit kind".into()));
    }
    Ok(())
}

/// Reconstruct [`CaptureDekBinding`] strictly from verified `ak.call.recording.start`,
/// `ak.realm.settings.update`, and `ak.mls.genesis` / `ak.mls.commit` originals.
pub fn reconstruct_verified_dek_binding(
    source: &DidCoreId,
    recipient_key_id: &DidUrl,
    focus_handle: &str,
    start: &CommittedEventFullView,
    policy: &CommittedEventFullView,
    mls_state: &CommittedEventFullView,
) -> Result<CaptureDekBinding> {
    let (controller, fragment) = recipient_key_id
        .as_str()
        .split_once('#')
        .filter(|(_, fragment)| !fragment.is_empty() && !fragment.contains('#'))
        .ok_or_else(|| Error::Protocol("invalid recipient keyAgreement method".into()))?;
    let controller_did =
        Did::new(controller.to_owned()).map_err(|e| Error::Protocol(e.to_string()))?;
    if &project_did_to_core_id(&controller_did).map_err(|e| Error::Protocol(e.to_string()))?
        != source
        || fragment.is_empty()
    {
        return Err(Error::Protocol(
            "recipient keyAgreement method controller differs from capture service".into(),
        ));
    }

    verify_original_commit(start, EventKind::CallRecordingStart)?;
    let opening: CallRecordingStartPayload =
        serde_json::from_value(serde_json::json!(start.event.payload))
            .map_err(|e| Error::Protocol(format!("invalid CallRecordingStart payload: {e}")))?;
    if opening.mode != RecordingMode::AudioOnly
        || opening.capture_producer
            != (CaptureProducer::MediaService {
                service_id: source.clone(),
            })
    {
        return Err(Error::Protocol(
            "Start does not assign this media service for audio capture".into(),
        ));
    }

    verify_original_commit(policy, EventKind::RealmSettingsUpdate)?;
    if policy.commit.stream_ref != start.commit.stream_ref
        || policy.event.scope_ref != start.event.scope_ref
        || policy.commit.stream_position >= start.commit.stream_position
    {
        return Err(Error::Protocol(
            "Realm settings do not govern the Start commit".into(),
        ));
    }
    let update: RealmSettingsUpdatePayload =
        serde_json::from_value(serde_json::json!(policy.event.payload))
            .map_err(|e| Error::Protocol(format!("invalid Realm settings update: {e}")))?;
    update
        .validate()
        .map_err(|e| Error::Protocol(e.to_string()))?;
    let policy_payload = &update.settings.policy_components;
    if policy_payload.media_service_decryption_allowed != Some(true)
        || !update
            .settings
            .media_service
            .as_ref()
            .is_some_and(|service| {
                &service.service_id == source
                    && service
                        .foci
                        .iter()
                        .any(|focus| focus.focus_handle.as_str() == focus_handle)
            })
        || !update
            .settings
            .plaintext_visible_services
            .iter()
            .any(|service| {
                &service.service_id == source
                    && service
                        .expires_at
                        .is_none_or(|at| at > start.commit.committed_at)
                    && service
                        .data_classes
                        .contains(&arkret_wire::PlaintextDataClassKind::MediaPlaintext)
            })
    {
        return Err(Error::Protocol(
            "Realm settings forbid media service decryption".into(),
        ));
    }

    let key_ref = opening
        .capture_metadata
        .key_ref
        .as_ref()
        .ok_or_else(|| Error::Protocol("Start omits MLS group_state_ref".into()))?;
    if key_ref.group_state_ref
        != arkret_models_crypto::EncryptedAttachmentGroupStateRef::Event(
            mls_state.event.event_id.clone(),
        )
        || mls_state.commit.stream_ref != start.commit.stream_ref
        || mls_state.commit.stream_position >= start.commit.stream_position
    {
        return Err(Error::Protocol(
            "MLS group state original does not match Start key_ref".into(),
        ));
    }
    let expected_call_scope = arkret_wire::ScopeRef::Call {
        parent_scope: Box::new(start.event.scope_ref.clone()),
        call_id: opening.call_id.clone(),
    };
    let mls_epoch = match mls_state.event.kind {
        EventKind::MlsGenesis => {
            verify_original_commit(mls_state, EventKind::MlsGenesis)?;
            let genesis: MlsGenesisPayload =
                serde_json::from_value(serde_json::json!(mls_state.event.payload))
                    .map_err(|e| Error::Protocol(format!("invalid MlsGenesis payload: {e}")))?;
            genesis
                .validate()
                .map_err(|e| Error::Protocol(e.to_string()))?;
            if genesis.effective_scope() != &expected_call_scope
                && genesis.effective_scope() != &start.event.scope_ref
            {
                return Err(Error::Protocol(
                    "MLS Genesis effective_scope disagrees with Call recording scope".into(),
                ));
            }
            0
        }
        EventKind::MlsCommit => {
            verify_original_commit(mls_state, EventKind::MlsCommit)?;
            let commit: MlsCommitPayload =
                serde_json::from_value(serde_json::json!(mls_state.event.payload))
                    .map_err(|e| Error::Protocol(format!("invalid MlsCommit payload: {e}")))?;
            let governance = commit.governance_binding();
            if governance.effective_scope() != &expected_call_scope
                && governance.effective_scope() != &start.event.scope_ref
            {
                return Err(Error::Protocol(
                    "MLS Commit effective_scope disagrees with Call recording scope".into(),
                ));
            }
            governance.next_epoch()
        }
        _ => {
            return Err(Error::Protocol(
                "MLS group state original must be ak.mls.genesis or ak.mls.commit".into(),
            ));
        }
    };

    let binding = CaptureDekBinding {
        service_id: source.clone(),
        recipient_key_id: recipient_key_id.clone(),
        capture_kind: opening.capture_kind,
        scope_ref: start.event.scope_ref.clone(),
        call_id: opening.call_id,
        focus_handle: focus_handle.to_owned(),
        recording_id: opening.recording_id,
        start_event_id: start.event.event_id.clone(),
        start_commit_id: start.commit.commit_id.clone(),
        policy_revision: policy_payload.policy_revision,
        mls_epoch,
    };
    binding.associated_data()?;
    Ok(binding)
}

/// Authenticated single-segment DEK delivery envelope (`call-state.md` §5.3.1.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCaptureDekHandoff {
    pub sender_actor_id: ActorId,
    pub sender_verification_method: DidUrl,
    pub sealed_dek: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub signature: Base64UrlString,
}

#[derive(Serialize)]
struct HandoffSigningTranscript<'a> {
    context: &'static str,
    binding: &'a CaptureDekBinding,
    sealed_dek: &'a str,
    sender_actor_id: &'a ActorId,
    sender_verification_method: &'a DidUrl,
    #[serde(serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp")]
    expires_at: Timestamp,
}

impl SignedCaptureDekHandoff {
    pub fn signing_bytes(
        binding: &CaptureDekBinding,
        sealed_dek: &str,
        sender_actor_id: &ActorId,
        sender_verification_method: &DidUrl,
        expires_at: Timestamp,
    ) -> Result<Vec<u8>> {
        binding.associated_data()?;
        Ok(canonical_json_bytes(&HandoffSigningTranscript {
            context: HANDOFF_CONTEXT,
            binding,
            sealed_dek,
            sender_actor_id,
            sender_verification_method,
            expires_at,
        })?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_and_sign(
        binding: &CaptureDekBinding,
        recipient_public_key: &[u8; 32],
        dek: &[u8; 32],
        sender_actor_id: ActorId,
        sender_verification_method: DidUrl,
        expires_at: Timestamp,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        validate_sender_method(&sender_actor_id, &sender_verification_method)?;
        let expires_at = arkret_canonical::normalize_timestamp_canonical(expires_at);
        let sealed_dek = binding.seal(recipient_public_key, dek)?;
        let transcript = Self::signing_bytes(
            binding,
            &sealed_dek,
            &sender_actor_id,
            &sender_verification_method,
            expires_at,
        )?;
        let sig = signing_key.sign(&transcript);
        let signature = Base64UrlString::new(base64url_encode(sig.to_bytes()))
            .map_err(|e| Error::Protocol(e.to_string()))?;
        Ok(Self {
            sender_actor_id,
            sender_verification_method,
            sealed_dek,
            expires_at,
            signature,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_open(
        &self,
        binding: &CaptureDekBinding,
        sender_public_key_multibase: &str,
        recipient_private_key: &[u8; 32],
        committed_at: Timestamp,
        expected_deadline: Timestamp,
        now: Timestamp,
        dedup: &mut CaptureHandoffDeduplicator,
    ) -> Result<Zeroizing<[u8; 32]>> {
        validate_sender_method(&self.sender_actor_id, &self.sender_verification_method)?;
        if self.expires_at != expected_deadline
            || !arkret_wire::ProtocolTimeToleranceScenario::CaptureDek.accepts_window(
                committed_at,
                self.expires_at,
                now,
            )
        {
            return Err(Error::Protocol(
                "capture DEK handoff is outside the authorized Start window".into(),
            ));
        }
        let sender_key_bytes = decode_ed25519_multibase(sender_public_key_multibase)
            .map_err(|e| Error::Protocol(format!("invalid sender public key: {e}")))?;
        let verifying_key = arkret_signatures::native_ed25519_key(&sender_key_bytes)
            .map_err(|_| Error::Protocol("invalid Ed25519 sender verifying key".into()))?;
        let raw_sig = base64url_decode(self.signature.as_str().as_bytes())?;
        if raw_sig.len() != 64 || base64url_encode(&raw_sig) != self.signature.as_str() {
            return Err(Error::Protocol(
                "noncanonical Ed25519 signature encoding on capture DEK handoff".into(),
            ));
        }
        let sig_bytes: [u8; 64] = raw_sig
            .try_into()
            .map_err(|_| Error::Protocol("invalid signature length".into()))?;
        let signature = Signature::from_bytes(&sig_bytes);
        let transcript = Self::signing_bytes(
            binding,
            &self.sealed_dek,
            &self.sender_actor_id,
            &self.sender_verification_method,
            self.expires_at,
        )?;
        verifying_key
            .verify_strict(&transcript, &signature)
            .map_err(|_| {
                Error::Crypto("capture DEK handoff signature verification failed".into())
            })?;

        let dek = binding.open(recipient_private_key, &self.sealed_dek)?;
        dedup.accept(
            binding,
            &self.sender_actor_id,
            self.expires_at,
            &*dek,
            recipient_private_key,
        )?;
        Ok(dek)
    }
}

fn validate_sender_method(actor: &ActorId, method: &DidUrl) -> Result<()> {
    let (controller, fragment) = method
        .as_str()
        .split_once('#')
        .filter(|(_, fragment)| !fragment.is_empty() && !fragment.contains('#'))
        .ok_or_else(|| Error::Protocol("sender verification_method requires a fragment".into()))?;
    let controller_did =
        Did::new(controller.to_owned()).map_err(|e| Error::Protocol(e.to_string()))?;
    let controller_core =
        project_did_to_core_id(&controller_did).map_err(|e| Error::Protocol(e.to_string()))?;
    if actor.signing_principal_id() != Some(&controller_core) || fragment.is_empty() {
        return Err(Error::Protocol(
            "sender verification_method controller does not match sender_actor_id".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct DedupKey<'a> {
    call_id: &'a CallId,
    capture_kind: RecordingCaptureKind,
    recording_id: &'a CallRecordingId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    mls_epoch: u64,
}

/// Enforces `(call_id, capture_kind, recording_id, mls_epoch)` idempotency.
/// Exact retries with identical `(binding, sender, expires_at, dek)` succeed;
/// any divergent binding or DEK for the same 4-tuple is rejected.
#[derive(Default)]
pub struct CaptureHandoffDeduplicator {
    entries: BTreeMap<String, [u8; 32]>,
    dir: Option<PathBuf>,
}

impl CaptureHandoffDeduplicator {
    pub fn memory() -> Self {
        Self::default()
    }

    pub fn with_directory(dir: Option<&Path>) -> Result<Self> {
        if let Some(path) = dir {
            if !path.is_absolute()
                || !path.is_dir()
                || path
                    .symlink_metadata()
                    .map_err(|e| Error::Protocol(e.to_string()))?
                    .file_type()
                    .is_symlink()
            {
                return Err(Error::Protocol("invalid capture dedup directory".into()));
            }
        }
        Ok(Self {
            entries: BTreeMap::new(),
            dir: dir.map(Path::to_path_buf),
        })
    }

    pub fn accept(
        &mut self,
        binding: &CaptureDekBinding,
        sender: &ActorId,
        expires_at: Timestamp,
        dek: &[u8; 32],
        recipient_private_key: &[u8; 32],
    ) -> Result<()> {
        let key_bytes = canonical_json_bytes(&DedupKey {
            call_id: &binding.call_id,
            capture_kind: binding.capture_kind,
            recording_id: &binding.recording_id,
            mls_epoch: binding.mls_epoch,
        })?;
        let slot = arkret_canonical::canonical::sha256_hex(&key_bytes);

        let aad = binding.associated_data()?;
        let sender_bytes = canonical_json_bytes(&(
            sender,
            arkret_canonical::format_timestamp_canonical(expires_at),
        ))?;
        let mut hasher = Sha256::new();
        hasher.update(DEDUP_COMMITMENT_DOMAIN);
        hasher.update(recipient_private_key);
        hasher.update(&(aad.len() as u64).to_be_bytes());
        hasher.update(&aad);
        hasher.update(&(sender_bytes.len() as u64).to_be_bytes());
        hasher.update(&sender_bytes);
        hasher.update(dek);
        let mut commitment = [0_u8; 32];
        commitment.copy_from_slice(&hasher.finalize());

        if let Some(existing) = self.entries.get(&slot) {
            if existing != &commitment {
                return Err(Error::Protocol(
                    "conflicting capture DEK handoff for (call_id, capture_kind, recording_id, mls_epoch)"
                        .into(),
                ));
            }
            return Ok(());
        }

        if let Some(dir) = &self.dir {
            persist_commitment(dir, &format!("{slot}.dedup"), &commitment)?;
        }
        self.entries.insert(slot, commitment);
        Ok(())
    }
}

fn persist_commitment(dir: &Path, name: &str, commitment: &[u8; 32]) -> Result<()> {
    let mut salt = [0_u8; 16];
    getrandom::fill(&mut salt).map_err(|_| Error::Crypto("entropy unavailable".into()))?;
    let pending = dir.join(format!("{name}.{}.pending", u128::from_ne_bytes(salt)));
    let target = dir.join(name);
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&pending)
        .map_err(|e| Error::Protocol(e.to_string()))?;
    let written = file.write_all(commitment).and_then(|()| file.sync_all());
    drop(file);
    let published = written.and_then(|()| std::fs::hard_link(&pending, &target));
    let _ = std::fs::remove_file(&pending);
    match published {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut existing = [0_u8; 32];
            let mut reader =
                std::fs::File::open(&target).map_err(|e| Error::Protocol(e.to_string()))?;
            reader
                .read_exact(&mut existing)
                .map_err(|_| Error::Protocol("corrupt capture dedup record".into()))?;
            if reader
                .read(&mut [0_u8; 1])
                .map_err(|e| Error::Protocol(e.to_string()))?
                != 0
                || &existing != commitment
            {
                return Err(Error::Protocol(
                    "conflicting capture DEK handoff for (call_id, capture_kind, recording_id, mls_epoch)"
                        .into(),
                ));
            }
            Ok(())
        }
        Err(err) => Err(Error::Protocol(err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkret_canonical::ed25519_pubkey_to_did_key_multibase;
    use arkret_wire::{AccountId, EventId, RealmId, ScopeRef, StreamCommitId};

    fn sample_binding() -> CaptureDekBinding {
        let suffix = "AXhKITzz2LgqYwjEx7_O3gNJ1DFsB6563X_fKZ-Lqk1X";
        CaptureDekBinding {
            service_id: DidCoreId::new("ak:did_core:web:media.example").unwrap(),
            recipient_key_id: DidUrl::new("did:web:media.example#key-agreement").unwrap(),
            capture_kind: RecordingCaptureKind::Recording,
            scope_ref: ScopeRef::realm(RealmId::new(format!("ak:realm:{suffix}")).unwrap()),
            call_id: CallId::new(format!("ak:call:{suffix}")).unwrap(),
            focus_handle: "recording-focus".into(),
            recording_id: CallRecordingId::new("segment-1").unwrap(),
            start_event_id: EventId::new(format!("ak:event:{suffix}")).unwrap(),
            start_commit_id: StreamCommitId::new(format!("ak:stream_commit:{suffix}")).unwrap(),
            policy_revision: 2,
            mls_epoch: 0,
        }
    }

    #[test]
    fn hpke_handoff_round_trips_and_enforces_four_tuple_idempotency() {
        let service_seed = [21_u8; 32];
        let hpke_private = derive_key_agreement_private_key(&service_seed).unwrap();
        let hpke_public = hpke::x25519_public_key(&*hpke_private).unwrap();
        let multibase = encode_x25519_multikey_multibase(&hpke_public);
        assert_eq!(
            decode_x25519_multikey_multibase(&multibase).unwrap(),
            hpke_public
        );

        let sender_signing = SigningKey::from_bytes(&[33_u8; 32]);
        let sender_pub_mb =
            ed25519_pubkey_to_did_key_multibase(sender_signing.verifying_key().as_bytes());
        let sender_actor = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        let sender_method = DidUrl::new("did:web:alice.example#device-1").unwrap();

        let committed_at: Timestamp = "2026-12-20T12:00:00.000Z".parse().unwrap();
        let deadline = committed_at + jiff::SignedDuration::from_secs(30);
        let now = committed_at + jiff::SignedDuration::from_secs(5);

        let binding = sample_binding();
        let dek = [0x5a_u8; 32];
        let handoff = SignedCaptureDekHandoff::seal_and_sign(
            &binding,
            &hpke_public,
            &dek,
            sender_actor.clone(),
            sender_method.clone(),
            deadline,
            &sender_signing,
        )
        .unwrap();
        assert_eq!(handoff.sealed_dek.len(), 107);

        let dir = tempfile::tempdir().unwrap();
        let mut dedup = CaptureHandoffDeduplicator::with_directory(Some(dir.path())).unwrap();
        assert!(
            handoff
                .verify_and_open(
                    &binding,
                    &sender_pub_mb,
                    &hpke_private,
                    committed_at,
                    deadline,
                    committed_at + jiff::SignedDuration::from_secs(35),
                    &mut dedup
                )
                .is_err()
        );
        let opened = handoff
            .verify_and_open(
                &binding,
                &sender_pub_mb,
                &*hpke_private,
                committed_at,
                deadline,
                now,
                &mut dedup,
            )
            .unwrap();
        assert_eq!(*opened, dek);
        for (at, accepted) in [
            (
                committed_at - jiff::SignedDuration::from_millis(30_000),
                true,
            ),
            (
                committed_at - jiff::SignedDuration::from_millis(30_001),
                false,
            ),
            (deadline - jiff::SignedDuration::from_millis(1), true),
            (deadline, false),
            (deadline + jiff::SignedDuration::from_secs(5), false),
        ] {
            assert_eq!(
                handoff
                    .verify_and_open(
                        &binding,
                        &sender_pub_mb,
                        &hpke_private,
                        committed_at,
                        deadline,
                        at,
                        &mut dedup
                    )
                    .is_ok(),
                accepted
            );
        }

        // Exact retry under a fresh HPKE encapsulation of the same DEK and binding succeeds.
        let retry = SignedCaptureDekHandoff::seal_and_sign(
            &binding,
            &hpke_public,
            &dek,
            sender_actor.clone(),
            sender_method.clone(),
            deadline,
            &sender_signing,
        )
        .unwrap();
        let mut restarted_dedup =
            CaptureHandoffDeduplicator::with_directory(Some(dir.path())).unwrap();
        assert_eq!(
            *retry
                .verify_and_open(
                    &binding,
                    &sender_pub_mb,
                    &*hpke_private,
                    committed_at,
                    deadline,
                    now,
                    &mut restarted_dedup,
                )
                .unwrap(),
            dek
        );

        // Different DEK for the same (call_id, capture_kind, recording_id, mls_epoch) is rejected.
        let wrong_dek = SignedCaptureDekHandoff::seal_and_sign(
            &binding,
            &hpke_public,
            &[0x99_u8; 32],
            sender_actor.clone(),
            sender_method.clone(),
            deadline,
            &sender_signing,
        )
        .unwrap();
        assert!(
            wrong_dek
                .verify_and_open(
                    &binding,
                    &sender_pub_mb,
                    &*hpke_private,
                    committed_at,
                    deadline,
                    now,
                    &mut restarted_dedup,
                )
                .is_err()
        );

        // Different binding (policy_revision) for the same 4-tuple is rejected.
        let mut shifted_binding = binding.clone();
        shifted_binding.policy_revision += 1;
        let shifted = SignedCaptureDekHandoff::seal_and_sign(
            &shifted_binding,
            &hpke_public,
            &dek,
            sender_actor,
            sender_method,
            deadline,
            &sender_signing,
        )
        .unwrap();
        assert!(
            shifted
                .verify_and_open(
                    &shifted_binding,
                    &sender_pub_mb,
                    &*hpke_private,
                    committed_at,
                    deadline,
                    now,
                    &mut restarted_dedup,
                )
                .is_err()
        );
    }
}

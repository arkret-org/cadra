use super::*;

#[test]
fn verify_stream_rejects_changed_and_truncated_bodies() {
    use std::io::Seek;
    let mut file = tempfile::tempfile().unwrap();
    let body = vec![7u8; 65539];
    let digest = sha256_hex_from_slices(&[b"size", b"header", &body]);
    file.write_all(&body).unwrap();
    file.rewind().unwrap();
    verify_stream(&mut file, body.len(), b"size", b"header", &digest).unwrap();
    file.rewind().unwrap();
    file.write_all(b"x").unwrap();
    file.rewind().unwrap();
    assert!(verify_stream(&mut file, body.len(), b"size", b"header", &digest).is_err());
    file.set_len(65536).unwrap();
    file.rewind().unwrap();
    assert!(verify_stream(&mut file, body.len(), b"size", b"header", &digest).is_err());
}

use std::fs;

#[test]
fn ready_has_one_commit_point_and_is_bound_to_its_intent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let intent = "a".repeat(64);
    let other = "b".repeat(64);
    let target = path.join(format!("{intent}.ready"));
    let partial = path.join(format!("{intent}.ready.0.pending"));
    fs::write(&partial, b"partial").unwrap();
    assert!(recover_ready(path, &intent, None).is_err());
    assert!(publish_ready(path, &intent, || panic!("must not sign")).is_err());
    assert_eq!(fs::read(&partial).unwrap(), b"partial");
    fs::remove_file(partial).unwrap();
    let (handle, _) = publish_ready(path, &intent, || Ok(b"original".to_vec())).unwrap();
    assert_eq!(handle, arkret_canonical::canonical::sha256_hex(b"original"));
    assert!(publish_ready(path, &intent, || panic!("must not sign")).is_err());
    assert_eq!(read_record(&target, &intent).unwrap(), b"original");
    assert!(read_record(&target, &other).is_err());
    fs::write(&target, [0; 72]).unwrap();
    assert!(read_record(&target, &intent).is_err());
}

#[test]
fn interrupted_stage_cannot_block_or_replace_a_completed_intent() {
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).unwrap();
    let dir = std::env::temp_dir().join(format!("cadra-test-{}", u128::from_ne_bytes(salt)));
    fs::create_dir(&dir).unwrap();
    let stale = dir.join("test.intent.pending");
    fs::write(&stale, b"partial").unwrap();
    persist(&dir, "test.intent", b"complete").unwrap();
    persist(&dir, "test.intent", b"complete").unwrap();
    assert!(persist(&dir, "test.intent", b"conflict").is_err());
    let target = dir.join("test.intent");
    assert_eq!(fs::read(&target).unwrap(), b"complete");
    assert_eq!(fs::read(&stale).unwrap(), b"partial");
    fs::remove_dir_all(dir).unwrap();
}

// Public Start/Stop rows from call-current-fixture.json, capture_transcripts.
// This exercises the storage boundary, not Station authorization or upload.
fn prepare(root: &Path, phase: &str) {
    use arkret_crypto::call_recording::RecordingStreamEncoder;
    let outbox = root.join("outbox");
    fs::create_dir(&outbox).unwrap();
    let [start, stop]: [CommittedEventFullView; 2] = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/recording-start-stop.json"
    ))
    .unwrap();
    original(&start, EventKind::CallRecordingStart).unwrap();
    original(&stop, EventKind::CallState).unwrap();
    stop.commit.validate_successor_of(&start.commit).unwrap();
    let artifact: CallRecordingArtifact = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/recording-artifact.json"
    ))
    .unwrap();
    let random = || {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *seed).unwrap();
        seed
    };
    let encoder = RecordingStreamEncoder::fresh(
        *random(),
        artifact.encryption.context.clone(),
        artifact.encryption.key_ref.clone(),
        artifact.encryption.segment_bytes,
        artifact.media_type.clone(),
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let mut spool = crate::RecordingSpool::new(encoder, std::num::NonZeroUsize::new(4096).unwrap());
    spool.push(&[0x89; 1041]).unwrap();
    let frozen = spool.finish().unwrap();
    let source = DidCoreId::new("ak:did_core:web:media.example").unwrap();
    let upload = frozen
        .prepare_upload(artifact, stop.commit.commit_id.clone(), &source)
        .unwrap();
    let key = SigningKey::from_bytes(&random());
    let binding = serde_json::json!({
        "signing_public": arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes()),
        "signing_method":if phase=="wrong-method" { "did:web:media.example#other" } else { "did:web:media.example#recording" },
    });
    let intent = store(
        &outbox,
        binding,
        &start,
        &stop,
        upload.artifact(),
        frozen.ciphertext(),
    )
    .unwrap();
    let _lock = claim(&outbox, &intent).unwrap();
    persist(root, "intent", intent.as_bytes()).unwrap();
    if phase == "before" {
        power_cut("before");
        return;
    }
    publish_ready(&outbox, &intent, || {
        let signed = crate::delivery::ready::sign_for_recovery_test(
            upload.artifact().clone(),
            &start.commit,
            &stop.commit,
            &key,
        )?
        .into_event();
        let bytes = arkret_canonical::canonical_json_bytes(&signed)?;
        let digest = arkret_canonical::canonical::sha256_hex(&bytes);
        persist(root, "expected", digest.as_bytes())?;
        Ok(bytes)
    })
    .unwrap();
    power_cut("signed");
}

fn verify(root: &Path, phase: &str) {
    let outbox = root.join("outbox");
    let intent = fs::read_to_string(root.join("intent")).unwrap();
    if phase == "before" {
        let (_, (_, _, _, ciphertext)) = restore(&outbox, &intent).unwrap();
        assert!(!ciphertext.is_empty());
        assert!(!root.join("expected").exists());
        let lock = claim(&outbox, &intent).unwrap();
        assert!(claim(&outbox, &intent).is_err());
        drop(lock);
        // A storage claim is not a grant. This fixture's Stop has expired.
        assert!(check_times_expired(&outbox, &intent));
        return;
    }
    let expected = fs::read_to_string(root.join("expected")).unwrap();
    let target = outbox.join(format!("{intent}.ready"));
    assert_eq!(target.exists(), phase == "signed");
    assert!(claim(&outbox, &intent).is_err());
    assert!(publish_ready(&outbox, &intent, || panic!("must not sign")).is_err());
    assert!(recover_ready(&outbox, &intent, Some("mismatch")).is_err());
    assert_eq!(target.exists(), phase == "signed");
    recover_ready(&outbox, &intent, Some(&expected)).unwrap();
    let first = read_record(&target, &intent).unwrap();
    assert_eq!(arkret_canonical::canonical::sha256_hex(&first), expected);
    recover_ready(&outbox, &intent, Some(&expected)).unwrap();
    assert_eq!(read_record(&target, &intent).unwrap(), first);
    assert_eq!(outbox.read_dir().unwrap().count(), 2);
    assert!(claim(&outbox, &intent).is_err());
}

fn check_times_expired(outbox: &Path, intent: &str) -> bool {
    let (_, (_, stop, artifact, _)) = restore(outbox, intent).unwrap();
    check_times(
        stop.commit.committed_at,
        &artifact,
        stop.commit.committed_at + jiff::SignedDuration::from_secs(120),
    )
    .is_err()
}

pub(super) fn power_cut(phase: &str) {
    if std::env::var("CADRA_TEST_POWER_PHASE").as_deref() == Ok(phase) {
        println!("CADRA_TEST_POWER_CUT={phase}");
        std::io::stdout().flush().unwrap();
        if std::env::var_os("CADRA_TEST_SYNCED_EXIT").is_some() {
            std::process::exit(81);
        }
        std::thread::sleep(std::time::Duration::from_secs(120));
        panic!("missing external power cut");
    }
}

#[test]
#[ignore = "requires a disposable filesystem and an external power controller"]
fn power_loss_checkpoint() {
    let root = PathBuf::from(std::env::var_os("CADRA_TEST_POWER_DIR").unwrap());
    let phase = std::env::var("CADRA_TEST_POWER_PHASE").unwrap();
    let cut = phase.strip_prefix("verify-").unwrap_or(&phase);
    assert!(matches!(cut, "before" | "staged" | "signed"));
    if cut == phase {
        assert_eq!(root.read_dir().unwrap().count(), 0);
        prepare(&root, cut);
    } else {
        verify(&root, cut);
    }
}

#[test]
fn interrupted_ready_publication() {
    for phase in ["before", "staged", "signed"] {
        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "delivery::worker::outbox::persistence_tests::power_loss_checkpoint",
            ])
            .env("CADRA_TEST_POWER_DIR", dir.path())
            .env("CADRA_TEST_POWER_PHASE", phase)
            .env("CADRA_TEST_SYNCED_EXIT", "1")
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(81));
        verify(dir.path(), phase);
    }
}

#[test]
fn conflicting_stage_or_wrong_signing_method_blocks_recovery() {
    for phase in ["signed", "wrong-method"] {
        let dir = tempfile::tempdir().unwrap();
        prepare(dir.path(), phase);
        let outbox = dir.path().join("outbox");
        let intent = fs::read_to_string(dir.path().join("intent")).unwrap();
        let target = outbox.join(format!("{intent}.ready"));
        let original = fs::read(&target).unwrap();
        let stage = outbox.join(format!("{intent}.ready.1.pending"));
        if phase == "signed" {
            let mut changed = original[64..].to_vec();
            changed.push(b' ');
            let checksum = sha256_hex_from_slices(&[intent.as_bytes(), &changed]);
            fs::write(&stage, [checksum.as_bytes(), &changed].concat()).unwrap();
        } else {
            fs::rename(&target, &stage).unwrap();
        }
        let pending = fs::read(&stage).unwrap();
        assert!(recover_ready(&outbox, &intent, None).is_err());
        assert_eq!(fs::read(&stage).unwrap(), pending);
        assert!(claim(&outbox, &intent).is_err());
        if phase == "signed" {
            assert_eq!(fs::read(&target).unwrap(), original);
            fs::write(&stage, &original).unwrap();
            recover_ready(&outbox, &intent, None).unwrap();
            assert!(!stage.exists());
        } else {
            assert!(!target.exists());
        }
    }
}

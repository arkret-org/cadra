//! Private test peer for native capture interoperation.
use super::*;
use arkret_crypto::call_recording::RecordingStreamEncoder;
use arkret_models_collaboration::events_payloads::call::CallRecordingArtifact;
use arkret_models_collaboration::objects::capture_blob::CaptureBlobArtifact;
use arkret_signatures::http_signature::signing_key_from_seed;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// This peer receives only public routing information and a scoped TLS root.
/// It supplies its own assertion key. No Station secrets or database access.
#[tokio::test]
#[ignore = "launched by the Coland native capture transport test"]
async fn independent_coland_peer() {
    use std::io::Write;
    let env = |name| std::env::var(name).unwrap();
    let base = Url::parse(&env("CADRA_TEST_STATION")).unwrap();
    assert_eq!(base.host_str(), Some("127.0.0.1"));
    let endpoint = base
        .join(
            ServiceOperationId::EdgeCaptureBlobCommandUploadV1
                .descriptor()
                .http_path,
        )
        .unwrap();
    let did = arkret_wire::Did::new(env("CADRA_TEST_DID")).unwrap();
    let method = DidUrl::new(format!("{did}#capture")).unwrap();
    let source = arkret_wire::project_did_to_core_id(&did).unwrap();
    let key_agreement_method = DidUrl::new(format!("{did}#key-agreement")).unwrap();
    let mut seed = [0; 32];
    let rng = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().secure_random;
    rng.fill(&mut seed).unwrap();
    let key = signing_key_from_seed(&seed);
    let hpke_private = crate::handoff::derive_key_agreement_private_key(&seed).unwrap();
    let hpke_public = arkret_crypto::hpke::x25519_public_key(&*hpke_private).unwrap();
    println!(
        "CADRA_KEY_AGREEMENT={}",
        crate::handoff::encode_x25519_multikey_multibase(&hpke_public)
    );
    println!(
        "CADRA_PUBLIC={}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
    );
    std::io::stdout().flush().unwrap();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "go");
    let domain = env("CADRA_TEST_DOMAIN");
    let delivery = CaptureDelivery {
        source: &source,
        destination: &DidCoreId::new(env("CADRA_TEST_DESTINATION")).unwrap(),
        endpoint: &endpoint,
        source_domain: &domain,
        destination_domain: &domain,
        idempotency_key: "capture-transport",
    };
    let artifact: CallRecordingArtifact = serde_json::from_str(
        &include_str!("../../tests/fixtures/recording-artifact.json")
            .replace("ak:did_core:web:media.example", source.as_str()),
    )
    .unwrap();
    let mut segment = [0; 32];
    rng.fill(&mut segment).unwrap();
    let encoder = RecordingStreamEncoder::fresh(
        segment,
        artifact.encryption.context.clone(),
        artifact.encryption.key_ref.clone(),
        artifact.encryption.segment_bytes,
        artifact.media_type.clone(),
        arkret_canonical::canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let mut spool = crate::RecordingSpool::new(encoder, 4096.try_into().unwrap());
    spool.push(&[5; 1049]).unwrap();
    let frozen = spool.finish().unwrap();
    let upload = frozen
        .prepare_upload(
            artifact,
            arkret_wire::StreamCommitId::from_digest([1; 32]),
            &source,
        )
        .unwrap();
    let root =
        reqwest::Certificate::from_pem(&std::fs::read(env("SSL_CERT_FILE")).unwrap()).unwrap();
    let client = reqwest::Client::builder()
        .https_only(true)
        .pool_max_idle_per_host(0)
        .no_proxy()
        .add_root_certificate(root)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap();
    // Real signed requests cross TLS. An in-window request reaches the missing
    // grant (403), while out-of-window timestamps and exact replays stop at 401.
    for (offset, statuses) in [
        (-35, &[401u16][..]),
        (35, &[401][..]),
        (25, &[403, 401][..]),
    ] {
        let signed = delivery
            .sign(
                &upload,
                &method,
                &key,
                arkret_canonical::Timestamp::now().as_second() + offset,
            )
            .unwrap();
        for &expected in statuses {
            let mut post = client.post(endpoint.clone());
            for (name, value) in &signed.request.headers {
                post = post.header(name, value);
            }
            let response = post
                .body(signed.body.parts().concat())
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            eprintln!("Cadra TLS upload signed offset {offset:+}s observed HTTP {status}");
            assert_eq!(status, expected);
        }
    }
    let err = delivery
        .send_once(&client, &upload, frozen.ciphertext(), &method, &key)
        .await
        .unwrap_err();
    println!("Re-signed frozen request: {err}");
    assert!(err.to_string().contains("403"));
    if std::env::var_os("CADRA_TEST_SEGMENT").is_some() {
        println!("CADRA_WAITING");
        std::io::stdout().flush().unwrap();
        segment_peer(
            CaptureDelivery {
                idempotency_key: "accepted-segment",
                ..delivery
            },
            &client,
            &method,
            &key_agreement_method,
            &*hpke_private,
            &key,
        )
        .await;
    }
}

// An inherited private pipe binds this test child to the process that created
// the closed Realm, verified the original receipts and installed the MLS epoch.
// No public key-delivery endpoint or production authorization is implied.
async fn segment_peer(
    delivery: CaptureDelivery<'_>,
    client: &reqwest::Client,
    method: &DidUrl,
    key_agreement_method: &DidUrl,
    hpke_private: &[u8; 32],
    key: &SigningKey,
) {
    use arkret_models_collaboration::events_payloads::call::*;
    use arkret_wire::{CommittedEventFullView, EventKind, GrantId};
    use std::io::{BufRead, Read, Write};
    let mut input = std::io::stdin().lock();
    let mut line = String::new();
    input.read_line(&mut line).unwrap();
    let (
        start,
        policy,
        mls_state,
        sender_public_key_multibase,
        context,
        deadline,
        length,
        selection,
    ): (
        CommittedEventFullView,
        CommittedEventFullView,
        CommittedEventFullView,
        String,
        CallRecordingEncryptionContext,
        arkret_canonical::Timestamp,
        usize,
        [String; 3],
    ) = serde_json::from_str(&line).unwrap();
    assert_eq!(start.commit.event_ref, start.event.event_id);
    assert_eq!(start.event.kind, EventKind::CallRecordingStart);
    let opening: CallRecordingStartPayload =
        serde_json::from_value(serde_json::json!(start.event.payload)).unwrap();
    assert_eq!(opening.capture_kind, RecordingCaptureKind::Recording);
    assert_eq!(opening.mode, RecordingMode::AudioOnly);
    assert_eq!(
        opening.capture_producer,
        CaptureProducer::MediaService {
            service_id: delivery.source.clone()
        }
    );
    assert_eq!(
        context,
        CallRecordingEncryptionContext {
            scope_ref: start.event.scope_ref.clone(),
            call_id: opening.call_id.clone(),
            recording_id: opening.recording_id.clone(),
            recording_start_event_id: start.event.event_id.clone(),
            origin: CaptureOrigin::MediaService {
                focus_handle: "recording-focus".into(),
                media_service_id: delivery.source.clone()
            }
        }
    );
    let grant = GrantId::new(
        start
            .event
            .authorization_ref
            .as_ref()
            .unwrap()
            .as_str()
            .to_owned(),
    )
    .unwrap();
    assert!(
        length > 0
            && length <= 65536
            && arkret_wire::ProtocolTimeToleranceScenario::CaptureStart.accepts_window(
                start.commit.committed_at,
                deadline,
                arkret_canonical::Timestamp::now()
            )
    );
    let dek_binding = crate::handoff::reconstruct_verified_dek_binding(
        delivery.source,
        key_agreement_method,
        "recording-focus",
        &start,
        &policy,
        &mls_state,
    )
    .unwrap();
    let mut handoff_line = String::new();
    input.read_line(&mut handoff_line).unwrap();
    let handoff: crate::handoff::SignedCaptureDekHandoff =
        serde_json::from_str(&handoff_line).unwrap();
    let ledger = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let mut dedup =
        crate::handoff::CaptureHandoffDeduplicator::with_directory(ledger.path()).unwrap();
    let segment = handoff
        .verify_and_open(
            &dek_binding,
            &sender_public_key_multibase,
            hpke_private,
            start.commit.committed_at,
            deadline,
            arkret_canonical::Timestamp::now(),
            &mut dedup,
        )
        .unwrap();
    let mut audio = zeroize::Zeroizing::new(vec![0; length]);
    input.read_exact(&mut audio).unwrap();
    assert!(audio.starts_with(b"OggS") && arkret_canonical::Timestamp::now() < deadline);
    let encoder = RecordingStreamEncoder::fresh(
        *segment,
        context.clone(),
        opening.capture_metadata.key_ref.clone().unwrap(),
        262144,
        "audio/ogg".into(),
        arkret_canonical::canonical::DigestSuite::Sha256,
    )
    .unwrap();
    drop(segment);
    let track = serde_json::to_string(&selection).unwrap();
    let lease = crate::track::TrackLease {
        context: &context,
        metadata: &opening.capture_metadata,
        grant: &grant,
        track: &track,
        deadline,
    };
    let writer =
        crate::track::TrackWriter::new(encoder, 131072.try_into().unwrap(), lease).unwrap();
    let writer = writer.push(Some(lease), &track, &audio).unwrap();
    drop(audio);
    let frozen = writer.finish(Some(lease)).unwrap();
    assert!(arkret_canonical::Timestamp::now() < deadline);
    println!("CADRA_SEALED");
    std::io::stdout().flush().unwrap();
    line.clear();
    input.read_line(&mut line).unwrap();
    let stop: CommittedEventFullView = serde_json::from_str(&line).unwrap();
    assert_eq!(stop.commit.event_ref, stop.event.event_id);
    assert_eq!(stop.event.kind, EventKind::CallState);
    assert_eq!(stop.commit.stream_ref, start.commit.stream_ref);
    assert!(stop.commit.stream_position > start.commit.stream_position);
    assert_eq!(
        serde_json::json!(stop.event.payload),
        serde_json::json!({"call_id":opening.call_id,"recording_transition":{"recording_id":opening.recording_id,"from":"recording","to":"stopped"}})
    );
    let output = frozen.descriptor();
    let artifact = CallRecordingArtifact {
        schema: CallRecordingArtifact::SCHEMA.into(),
        scope_ref: start.event.scope_ref,
        call_id: opening.call_id,
        recording_id: opening.recording_id,
        recording_start_event_id: start.event.event_id.clone(),
        blob_ref: output.blob_ref().clone(),
        size_bytes: output.size_bytes(),
        duration_ms: 250,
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
    let upload = frozen
        .prepare_upload(artifact, stop.commit.commit_id.clone(), delivery.source)
        .unwrap();
    if std::env::var("CADRA_TEST_SEGMENT").unwrap() == "during" {
        use tokio_rustls::rustls::{
            self,
            pki_types::{CertificateDer, pem::PemObject},
        };
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(std::env::var("SSL_CERT_FILE").unwrap()).unwrap()
        {
            roots.add(cert.unwrap()).unwrap();
        }
        let config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let socket = tokio::net::TcpStream::connect((
            "127.0.0.1",
            delivery.endpoint.port_or_known_default().unwrap(),
        ))
        .await
        .unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect("127.0.0.1".try_into().unwrap(), socket)
            .await
            .unwrap();
        let signed = delivery
            .sign(
                &upload,
                method,
                key,
                arkret_canonical::Timestamp::now().as_second(),
            )
            .unwrap();
        let body = signed.body.parts().concat();
        let request = signed.request;
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            request.path,
            request.authority,
            body.len()
        );
        for (name, value) in request.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        tls.write_all(head.as_bytes()).await.unwrap();
        let split = body.len() - frozen.ciphertext().len() / 2;
        tls.write_all(&body[..split]).await.unwrap();
        tls.flush().await.unwrap();
        println!("CADRA_PARTIAL");
        std::io::stdout().flush().unwrap();
        line.clear();
        input.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "revoked");
        tls.write_all(&body[split..]).await.unwrap();
        tls.flush().await.unwrap();
        let mut status = [0; 12];
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tls.read_exact(&mut status),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&status, b"HTTP/1.1 403");
    } else {
        let first = delivery
            .send_once(client, &upload, frozen.ciphertext(), method, key)
            .await
            .unwrap();
        let retry = delivery
            .send_once(client, &upload, frozen.ciphertext(), method, key)
            .await
            .unwrap();
        assert_eq!(serde_json::json!(first), serde_json::json!(retry));
        println!("CADRA_RECEIPT={}", output.blob_ref());
        std::io::stdout().flush().unwrap();
        line.clear();
        input.read_line(&mut line).unwrap();
        let head: arkret_wire::StreamCommitId = serde_json::from_str(&line).unwrap();
        let signed = UploadedCapture::new(
            &upload,
            first,
            delivery.source,
            method,
            key,
            stop.commit.committed_at,
        )
        .sign_capture_ready(
            &start.commit,
            &stop.commit,
            key,
            |artifact, opening, closing| {
                let CaptureBlobArtifact::Recording(artifact) = artifact else {
                    return Err(WireError::Protocol("expected recording upload".into()));
                };
                if closing.commit_id != head
                    || closing.previous_commit_ref.as_ref() != Some(&opening.commit_id)
                    || artifact.blob_ref != *output.blob_ref()
                {
                    return Err(WireError::Protocol(
                        "isolated authorization cut changed".into(),
                    ));
                }
                Ok(())
            },
        )
        .unwrap();
        println!("CADRA_READY={}", serde_json::json!(signed.into_event()));
        std::io::stdout().flush().unwrap();
        line.clear();
        input.read_line(&mut line).unwrap();
        if line.trim() == "complete" {
            return;
        }
        let revoked: CommittedEventFullView = serde_json::from_str(&line).unwrap();
        assert_eq!(revoked.event.kind, EventKind::CapabilityRevoke);
        assert_eq!(revoked.commit.previous_commit_ref.as_ref(), Some(&head));
        let denied = UploadedCapture::new(
            &upload,
            retry,
            delivery.source,
            method,
            key,
            stop.commit.committed_at,
        )
        .sign_capture_ready(&start.commit, &stop.commit, key, |artifact, _, _| {
            let CaptureBlobArtifact::Recording(artifact) = artifact else {
                return Err(WireError::Protocol("expected recording upload".into()));
            };
            if revoked.event.payload["grant_id"]
                == serde_json::json!(artifact.recording_initiator_capability_ref)
            {
                return Err(WireError::Protocol("recording grant revoked".into()));
            }
            Ok(())
        });
        assert!(
            matches!(denied,Err(WireError::Protocol(reason)) if reason=="recording grant revoked")
        );
    }
    let err = delivery
        .send_once(client, &upload, frozen.ciphertext(), method, key)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("403"));
}

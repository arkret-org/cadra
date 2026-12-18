//! Exercise the real HTTPS writer and signature verifier. No success
//! receipt is synthesized by this negative transport test.
use super::*;
use arkret_crypto::call_recording::RecordingStreamEncoder;
use arkret_models_collaboration::events_payloads::call::CallRecordingArtifact;
use arkret_signatures::http_signature::{
    SignatureVerificationPolicy, signing_key_from_seed, verify_signed_http_message,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

#[tokio::test]
async fn signed_ciphertext_reaches_tls_peer_and_rejection_stays_a_failure() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let root = reqwest::Certificate::from_der(cert.cert.der()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let key = signing_key_from_seed(&[25; 32]);
    let public = key.verifying_key();
    let url = Url::parse(&format!(
        "https://localhost:{}/_arkret/edge/capture-blobs/upload",
        address.port()
    ))
    .unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .add_root_certificate(root)
        .resolve("localhost", address)
        .build()
        .unwrap();
    let config = ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let accept = TlsAcceptor::from(std::sync::Arc::new(config));
    let expected = url.clone();
    let peer = tokio::spawn(async move {
        let mut tls = accept
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let mut data = Vec::new();
        let pos = loop {
            assert_ne!(tls.read_buf(&mut data).await.unwrap(), 0);
            if let Some(pos) = data.windows(4).position(|b| b == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = std::str::from_utf8(&data[..pos]).unwrap();
        let mut lines = head.lines();
        assert_eq!(
            lines.next().unwrap(),
            format!("POST {} HTTP/1.1", expected.path())
        );
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(": "))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned()))
            .collect();
        let get = |key: &str| headers.iter().find(|(k, _)| k == key).unwrap().1.clone();
        let length: usize = get("content-length").parse().unwrap();
        while data.len() < pos + length {
            assert_ne!(tls.read_buf(&mut data).await.unwrap(), 0)
        }
        let body = &data[pos..];
        let policy = SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::ServiceToServiceV1,
            &["content-digest", "idempotency-key"],
        )
        .unwrap();
        verify_signed_http_message(
            "POST",
            expected.as_str(),
            &get("host"),
            expected.path(),
            headers,
            body,
            &public,
            &policy,
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        tls.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        body.to_vec()
    });
    let artifact: CallRecordingArtifact =
        serde_json::from_str(include_str!("../../tests/fixtures/recording-artifact.json")).unwrap();
    let encoder = RecordingStreamEncoder::fresh(
        [4; 32],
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
    let source = DidCoreId::new("ak:did_core:web:media.example").unwrap();
    let upload = frozen
        .prepare_upload(
            artifact,
            arkret_wire::StreamCommitId::from_digest([1; 32]),
            &source,
        )
        .unwrap();
    let delivery = CaptureDelivery {
        source: &source,
        destination: &DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        endpoint: &url,
        source_domain: "example",
        destination_domain: "example",
        idempotency_key: "capture-attempt",
    };
    let result = delivery
        .send_once(
            &client,
            &upload,
            &DidUrl::new("did:web:media.example#signing").unwrap(),
            &key,
        )
        .await;
    assert!(result.unwrap_err().to_string().contains("403"));
    assert_eq!(
        peer.await.unwrap(),
        upload.multipart().unwrap().parts().concat()
    );
}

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
    let mut seed = [0; 32];
    let rng = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().secure_random;
    rng.fill(&mut seed).unwrap();
    let key = signing_key_from_seed(&seed);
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
        .no_proxy()
        .add_root_certificate(root)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap();
    let signed = delivery
        .sign(&upload, &method, &key, chrono::Utc::now().timestamp())
        .unwrap();
    for expected in [403, 401] {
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
        let text = response.text().await.unwrap();
        println!("Coland POST {status} {text}");
        assert_eq!(status, expected);
    }
    let err = delivery
        .send_once(&client, &upload, &method, &key)
        .await
        .unwrap_err();
    println!("Re-signed frozen request: {err}");
    assert!(err.to_string().contains("403"));
}

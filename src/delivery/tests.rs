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
            arkret_canonical::Timestamp::now().as_second(),
        )
        .unwrap();
        let problem = serde_json::to_string(&arkret_wire::Problem::new(
            "capability_denied",
            403,
            "private context",
        ))
        .unwrap();
        tls.write_all(format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{problem}",problem.len()).as_bytes())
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
            frozen.ciphertext(),
            &DidUrl::new("did:web:media.example#signing").unwrap(),
            &key,
        )
        .await;
    let error = result.unwrap_err();
    assert!(!error.to_string().contains("private context"));
    assert!(
        matches!(error, UploadError::Rejected {status:403,problem_type:Some(t)} if t.ends_with("capability_denied"))
    );
    assert_eq!(
        peer.await.unwrap(),
        upload.multipart().unwrap().parts().concat()
    );
}

#[test]
fn reject_untrusted_or_inconsistent_problem_codes() {
    let problem = serde_json::to_vec(&arkret_wire::Problem::new(
        "capability_denied",
        403,
        "private",
    ))
    .unwrap();
    for bytes in [problem.as_slice(), b"not json", &[]] {
        assert!(matches!(
            rejection(409, bytes),
            UploadError::Rejected {
                status: 409,
                problem_type: None
            }
        ));
    }
}

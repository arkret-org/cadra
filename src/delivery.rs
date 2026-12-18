//! Construct a single upload attempt. The caller supplies the currently
//! verified governor endpoint and the independent producer credential.
//! No transport or credential lookup is performed by this module.
use arkret_canonical::{base64_standard_encode, canonical::sha256_bytes_from_slices};
use arkret_models_collaboration::objects::capture_blob::{CaptureBlobUpload, CaptureMultipart};
use arkret_signatures::http_signature::{
    HttpSignatureScenario, SignedRequestParts, sign_http_message_for_scenario,
};
use arkret_wire::{DidCoreId, DidUrl, Result, ServiceOperationId, WireError};
use ed25519_dalek::SigningKey;
use url::{Position, Url};

pub struct CaptureDelivery<'a> {
    pub source: &'a DidCoreId,
    pub destination: &'a DidCoreId,
    pub endpoint: &'a Url,
    pub source_domain: &'a str,
    pub destination_domain: &'a str,
    pub idempotency_key: &'a str,
}

pub struct SignedUpload<'a> {
    pub request: SignedRequestParts,
    pub body: CaptureMultipart<'a>,
}

impl CaptureDelivery<'_> {
    pub fn sign<'a>(
        &self,
        upload: &CaptureBlobUpload<'a>,
        key_id: &DidUrl,
        key: &SigningKey,
        created: i64,
    ) -> Result<SignedUpload<'a>> {
        upload.artifact().validate_service(self.source)?;
        let op = ServiceOperationId::EdgeCaptureBlobCommandUploadV1.descriptor();
        let url = self.endpoint;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.host().is_none()
            || url.path() != op.http_path
            || url.query().is_some()
            || url.fragment().is_some()
            || [
                self.source_domain,
                self.destination_domain,
                self.idempotency_key,
            ]
            .iter()
            .any(|v| v.is_empty() || !v.bytes().all(|c| c.is_ascii_graphic()))
        {
            return Err(WireError::Protocol(
                "invalid capture destination or delivery headers".into(),
            ));
        }
        let body = upload.multipart()?;
        let digest = format!(
            "sha-256=:{}:",
            base64_standard_encode(sha256_bytes_from_slices(&body.parts()))
        );
        let mut request = SignedRequestParts {
            method: op.http_method.into(),
            target_uri: url.as_str().into(),
            authority: url[Position::BeforeHost..Position::AfterPort].into(),
            path: op.http_path.into(),
            headers: vec![
                ("source-service-id".into(), self.source.as_str().into()),
                (
                    "destination-service-id".into(),
                    self.destination.as_str().into(),
                ),
                ("idempotency-key".into(), self.idempotency_key.into()),
                ("content-type".into(), body.content_type().into()),
                ("content-digest".into(), digest.clone()),
            ],
            body_digest: Some(digest),
        };
        let mut conditional = vec!["content-digest", "idempotency-key"];
        if self.source_domain != self.destination_domain {
            for (name, value) in [
                ("source-trust-domain", self.source_domain),
                ("destination-trust-domain", self.destination_domain),
            ] {
                conditional.push(name);
                request.headers.push((name.into(), value.into()));
            }
        }
        let signature = sign_http_message_for_scenario(
            &request,
            HttpSignatureScenario::ServiceToServiceV1,
            &conditional,
            "sig1",
            key_id.as_str(),
            created,
            key,
        )
        .map_err(|e| WireError::Protocol(e.to_string()))?;
        request
            .headers
            .push(("signature-input".into(), signature.signature_input_header));
        request
            .headers
            .push(("signature".into(), signature.signature_header));
        Ok(SignedUpload { request, body })
    }
}

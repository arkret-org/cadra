//! Construct a single upload attempt. The caller supplies the currently
//! verified governor endpoint and the independent producer credential.
//! Redirects, ambient proxies and automatic retries are disabled.
use arkret_canonical::{base64_standard_encode, canonical::sha256_bytes_from_slices};
use arkret_models_collaboration::objects::capture_blob::{CaptureBlobUpload, CaptureMultipart};
use arkret_signatures::http_signature::{
    HttpSignatureScenario, SignedRequestParts, sign_http_message_for_scenario,
};
use arkret_wire::{DidCoreId, DidUrl, Result, ServiceOperationId, WireError};
use ed25519_dalek::SigningKey;
use url::{Position, Url};

/// Bounded upload failure. Never retain remote detail, headers or raw bodies.
#[derive(Debug)]
pub enum UploadError {
    Protocol(WireError),
    Transport {
        timeout: bool,
        connect: bool,
    },
    Rejected {
        status: u16,
        problem_type: Option<String>,
    },
}

impl From<WireError> for UploadError {
    fn from(error: WireError) -> Self {
        Self::Protocol(error)
    }
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(error) => std::fmt::Display::fmt(error, f),
            Self::Transport { timeout, connect } => write!(
                f,
                "capture transport failure (timeout={timeout}, connect={connect})"
            ),
            Self::Rejected {
                status,
                problem_type,
            } => write!(
                f,
                "capture upload rejected ({status}): {}",
                problem_type.as_deref().unwrap_or("unclassified")
            ),
        }
    }
}

impl std::error::Error for UploadError {}

fn rejection(status: u16, bytes: &[u8]) -> UploadError {
    let problem_type = serde_json::from_slice::<arkret_wire::Problem>(bytes)
        .ok()
        .filter(|problem| problem.status == status)
        .map(|problem| problem.problem_type);
    UploadError::Rejected {
        status,
        problem_type,
    }
}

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

mod ready;
pub mod worker;
pub use ready::UploadedCapture;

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
        let controller = key_id
            .as_str()
            .split_once('#')
            .filter(|(_, fragment)| !fragment.is_empty())
            .ok_or_else(|| WireError::Protocol("missing service verification method".into()))?
            .0;
        let controller = arkret_wire::Did::new(controller)?;
        if arkret_wire::project_did_to_core_id(&controller)? != *self.source
            || self.source == self.destination
            || self.idempotency_key.len() > 512
            || url.scheme() != "https"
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

/// Attempt one delivery using a route established independently from the
/// current parent authority. A retry must repeat discovery and sign afresh.
impl CaptureDelivery<'_> {
    #[expect(
        clippy::too_many_arguments,
        reason = "The public upload API keeps discovery evidence, ciphertext and signing credentials separate."
    )]
    pub async fn upload(
        &self,
        upload: &CaptureBlobUpload<'_>,
        ciphertext: &bytes::Bytes,
        route: &arkret_models_identity::ServiceResolutionProjection,
        description: &arkret_models_discovery::ServiceDescribe,
        stopped_at: arkret_canonical::Timestamp,
        key_id: &DidUrl,
        key: &SigningKey,
    ) -> std::result::Result<UploadedCapture, UploadError> {
        use arkret_wire::{BindingKind, ServiceKind};
        let op = ServiceOperationId::EdgeCaptureBlobCommandUploadV1;
        description.validate_route_projection(route)?;
        let target = Url::parse(&route.base_url)
            .and_then(|base| base.join(op.descriptor().http_path))
            .map_err(|_| WireError::Protocol("invalid Station origin".into()))?;
        if description.service_kind != ServiceKind::Station
            || &route.service_id != self.destination
            || description.trust_domain.as_str() != self.destination_domain
            || &target != self.endpoint
            || !description.supports_operation_binding(op, BindingKind::HttpJson)
            || description
                .limits
                .blob_max_bytes
                .is_none_or(|limit| upload.artifact().commitment().1 > limit)
        {
            return Err(WireError::Protocol("unavailable capture upload route".into()).into());
        }
        let now = arkret_canonical::Timestamp::now();
        let remaining = jiff::SignedDuration::from_secs(120) - (now - stopped_at);
        if remaining <= jiff::SignedDuration::ZERO
            || !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent.accepts_at(stopped_at, now)
        {
            return Err(WireError::Protocol("capture outside finalization window".into()).into());
        }
        tokio::time::timeout(attempt_budget(stopped_at)?, async {
            let guard = arkret_egress_reqwest::EgressGuard::public_https();
            let locked = guard
                .lock_url_async(self.endpoint, op.as_str())
                .await
                .map_err(|_| WireError::Protocol("capture egress refused".into()))?;
            let client = locked
                .apply_to_client_builder(guard.apply_to_client_builder(reqwest::Client::builder()))
                .connect_timeout(std::time::Duration::from_secs(5))
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .build()
                .map_err(transport_error)?;
            let response = self
                .send_once(&client, upload, ciphertext, key_id, key)
                .await?;
            Ok(UploadedCapture::new(
                upload,
                response,
                self.source,
                key_id,
                key,
                stopped_at,
            ))
        })
        .await
        .map_err(|_| WireError::Protocol("capture finalization expired".into()))?
    }
    async fn send_once(
        &self,
        client: &reqwest::Client,
        upload: &CaptureBlobUpload<'_>,
        ciphertext: &bytes::Bytes,
        key_id: &DidUrl,
        key: &SigningKey,
    ) -> std::result::Result<
        arkret_models_collaboration::objects::blob::BlobUploadResponseBody,
        UploadError,
    > {
        let signed = self.sign(
            upload,
            key_id,
            key,
            arkret_canonical::Timestamp::now().as_second(),
        )?;
        let mut post = client.post(self.endpoint.clone());
        #[cfg(test)]
        let original_headers = signed.request.headers.clone();
        for (name, value) in signed.request.headers {
            post = post.header(name, value);
        }
        let parts = signed.body.parts();
        if !std::ptr::eq(parts[1], ciphertext.as_ref()) {
            return Err(WireError::Protocol("upload ciphertext owner changed".into()).into());
        }
        let length: usize = parts.iter().map(|part| part.len()).sum();
        let chunks = [
            bytes::Bytes::copy_from_slice(parts[0]),
            ciphertext.clone(),
            bytes::Bytes::copy_from_slice(parts[2]),
        ];
        let frames = futures_util::stream::iter(
            chunks
                .into_iter()
                .map(|chunk| Ok::<_, std::convert::Infallible>(http_body::Frame::data(chunk))),
        );
        let body = reqwest::Body::wrap(http_body_util::StreamBody::new(frames));
        let mut response = post
            .header(reqwest::header::CONTENT_LENGTH, length)
            .body(body)
            .send()
            .await
            .map_err(transport_error)?;
        let status = response.status();
        let media_type = response
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.split(';').next())
            .unwrap_or("")
            .trim();
        if status != reqwest::StatusCode::OK
            && !media_type.eq_ignore_ascii_case("application/problem+json")
        {
            return Err(rejection(status.as_u16(), &[]));
        }
        if status == reqwest::StatusCode::OK && !media_type.eq_ignore_ascii_case("application/json")
        {
            return Err(WireError::Protocol("invalid capture upload response type".into()).into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            if chunk.len() > 16384 - bytes.len() {
                if status != reqwest::StatusCode::OK {
                    return Err(rejection(status.as_u16(), &[]));
                }
                return Err(WireError::Protocol("oversized upload response".into()).into());
            }
            bytes.extend_from_slice(&chunk);
        }
        if status != reqwest::StatusCode::OK {
            return Err(rejection(status.as_u16(), &bytes));
        }
        let outcome = serde_json::from_slice(&bytes)
            .map_err(|_| WireError::Protocol("invalid capture upload response".into()))?;
        upload.check_response(&outcome)?;
        // The isolated integration peer exports only the signed ciphertext
        // exchange. Production builds have neither this switch nor this pipe.
        #[cfg(test)]
        if std::env::var_os("CADRA_TEST_TRACE_UPLOAD").is_some() {
            let encoded = |bytes: &[u8]| arkret_canonical::base64url_encode(bytes);
            let body = serde_json::json!({
                "artifact":upload.artifact(),
                "stopped_state_commit_id":upload.stopped_state_commit_id(),
                "content":encoded(parts[1]),
            });
            let headers = original_headers
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>();
            println!(
                "CADRA_EXCHANGE={}",
                serde_json::json!({
                    "wire":encoded(&parts.concat()),
                    "exchange":{
                        "operation_id":arkret_wire::ServiceOperationId::EdgeCaptureBlobCommandUploadV1,
                        "method":signed.request.method,
                        "url":signed.request.target_uri,
                        "explicit_request_headers":headers,
                        "request_body":body,
                        "request_json_base64url":encoded(&serde_json::to_vec(&body).unwrap()),
                        "response_status":status.as_u16(),
                        "response_body":outcome,
                        "decoded_response_bytes_base64url":encoded(&bytes),
                        "observed_at":arkret_canonical::Timestamp::now(),
                    }
                })
            );
        }
        Ok(outcome)
    }
}
fn attempt_budget(stopped_at: arkret_canonical::Timestamp) -> Result<std::time::Duration> {
    use std::time::Duration;
    let remaining =
        stopped_at + jiff::SignedDuration::from_secs(120) - arkret_canonical::Timestamp::now();
    Duration::try_from(remaining)
        .ok()
        .and_then(|left| left.checked_sub(Duration::from_secs(5)))
        .filter(|budget| !budget.is_zero())
        .map(|budget| budget.min(Duration::from_secs(30)))
        .ok_or_else(|| WireError::Protocol("capture upload budget exhausted".into()))
}

fn transport_error(error: reqwest::Error) -> UploadError {
    UploadError::Transport {
        timeout: error.is_timeout(),
        connect: error.is_connect(),
    }
}

#[cfg(test)]
mod interop_peer;
#[cfg(test)]
mod tests;

use super::*;
use arkret_models_discovery::ServiceDescribe;
use arkret_models_identity::VerifiedServiceRoute;

pub(super) enum UploadRoute {
    Local(reqwest::Client),
    Public(std::path::PathBuf),
}

impl UploadRoute {
    pub(super) fn load(base: &Url) -> WorkerResult<Self> {
        let ca = std::env::var_os("CADRA_TRUST_ROOT");
        let snapshot = std::env::var_os("CADRA_VERIFIED_ROUTE");
        match (ca, snapshot) {
            (Some(path), None) if base.host_str() == Some("127.0.0.1") => {
                let cert = reqwest::Certificate::from_pem(&std::fs::read(path)?)?;
                Ok(Self::Local(
                    reqwest::Client::builder()
                        .https_only(true)
                        .tls_certs_only([cert])
                        .no_proxy()
                        .pool_max_idle_per_host(0)
                        .redirect(reqwest::redirect::Policy::none())
                        .retry(reqwest::retry::never())
                        .connect_timeout(std::time::Duration::from_secs(5))
                        .build()?,
                ))
            }
            (None, Some(path)) if std::path::Path::new(&path).is_absolute() => {
                Ok(Self::Public(path.into()))
            }
            _ => Err("expected one trusted Station route".into()),
        }
    }

    pub(super) async fn send(
        &self,
        delivery: &CaptureDelivery<'_>,
        upload: &CaptureBlobUpload<'_>,
        ciphertext: &bytes::Bytes,
        method: &DidUrl,
        key: &SigningKey,
        stopped_at: Timestamp,
    ) -> WorkerResult<UploadedCapture> {
        match self {
            Self::Local(client) => {
                let response = tokio::time::timeout(
                    attempt_budget(stopped_at)?,
                    delivery.send_once(client, upload, ciphertext, method, key),
                )
                .await
                .map_err(|_| UploadError::Transport {
                    timeout: true,
                    connect: false,
                })??;
                Ok(UploadedCapture::new(
                    upload,
                    response,
                    delivery.source,
                    method,
                    key,
                    stopped_at,
                ))
            }
            Self::Public(path) => {
                // A trusted local supervisor publishes this pair atomically, never a remote peer.
                if !path.symlink_metadata()?.is_file() {
                    return Err("invalid route file".into());
                }
                let mut data = Vec::new();
                std::fs::File::open(path)?
                    .take(1048577)
                    .read_to_end(&mut data)?;
                if data.len() > 1048576 {
                    return Err("oversized route".into());
                }
                let (route, description): (VerifiedServiceRoute, ServiceDescribe) =
                    serde_json::from_slice(&data)?;
                if !route.is_routable_at(Timestamp::now()) {
                    return Err("route expired".into());
                }
                Ok(delivery
                    .upload(
                        upload,
                        ciphertext,
                        &route.projection,
                        &description,
                        stopped_at,
                        method,
                        key,
                    )
                    .await?)
            }
        }
    }
}

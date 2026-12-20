//! The sealer inherits the media pipe only after the key and registration
//! handshake. It receives no signing credential, route, or outbox handle.
use super::*;
use std::process::{Command, Stdio};

pub(super) async fn seal() -> WorkerResult<()> {
    let source = DidCoreId::new(std::env::var("CADRA_PRODUCER")?)?;
    let mut input = std::io::stdin().lock();
    let line = read_control(&mut input)?;
    if line.trim() == "abort" {
        println!("ABORT");
        return Ok(());
    }
    let (start, stop, artifact, bytes) =
        capture::capture(&mut input, &line, &source, Limits::load()?).await?;
    let header = arkret_canonical::canonical_json_bytes(&(start, stop, artifact))?;
    if header.len() > 1024 * 1024 {
        return Err("oversized capture metadata".into());
    }
    let mut out = std::io::stdout().lock();
    out.write_all(&(header.len() as u32).to_be_bytes())?;
    out.write_all(&header)?;
    out.write_all(&bytes)?;
    out.flush()?;
    Ok(())
}

struct Sealer(std::process::Child);
impl Drop for Sealer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn receive(source: &DidCoreId, limits: Limits) -> WorkerResult<Option<SealedCapture>> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--seal-track")
        .env_clear()
        .env("CADRA_PRODUCER", source.as_str())
        .env("CADRA_FOCUS", std::env::var("CADRA_FOCUS")?)
        .env("CADRA_CAPTURE_MAX_BYTES", limits.bytes.to_string())
        .env("CADRA_CAPTURE_MAX_MS", limits.duration_ms.to_string())
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for key in ["SystemRoot", "TEMP", "TMP", "TMPDIR"] {
        if let Some(path) = std::env::var_os(key) {
            command.env(key, path);
        }
    }
    let mut child = Sealer(command.spawn()?);
    let mut output = std::io::BufReader::new(child.0.stdout.take().ok_or("missing sealer output")?);
    println!("CADRA_WAITING");
    std::io::stdout().flush()?;
    match read_control(&mut output)?.trim() {
        "ABORT" => return Ok(None),
        "CADRA_SEALED" => {}
        _ => return Err("unexpected sealer response".into()),
    }
    println!("CADRA_SEALED");
    std::io::stdout().flush()?;
    let mut size = [0; 4];
    output.read_exact(&mut size)?;
    let len = u32::from_be_bytes(size) as usize;
    if len > 1024 * 1024 {
        return Err("oversized capture metadata".into());
    }
    let mut header = vec![0; len];
    output.read_exact(&mut header)?;
    let (start, stop, artifact): (
        CommittedEventFullView,
        CommittedEventFullView,
        CaptureBlobArtifact,
    ) = serde_json::from_slice(&header)?;
    let size = usize::try_from(artifact.commitment().1)?;
    if size > limits.bytes + ENCODING_BUDGET {
        return Err("oversized capture".into());
    }
    let bytes = crate::Spool::read(&mut output, size)?;
    if output.read(&mut [0; 1])? != 0 || !child.0.wait()?.success() {
        return Err("incomplete seal".into());
    }
    Ok(Some((start, stop, artifact, bytes)))
}

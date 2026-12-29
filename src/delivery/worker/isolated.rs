//! The sealer receives only the domain-separated X25519 `keyAgreement` secret
//! and framed track bytes over its anonymous pipe after registration completes.
//! It receives no Ed25519 signing credential, upload route, or outbox handle.
use super::*;
use std::process::{Command, Stdio};

pub(super) fn seal(timer: &Deadline) -> WorkerResult<()> {
    let source = DidCoreId::new(std::env::var("CADRA_PRODUCER")?)?;
    let recipient_key_id = DidUrl::new(std::env::var("CADRA_KEY_AGREEMENT_METHOD")?)?;
    let dedup_dir = dedup_directory()?;
    let mut input = std::io::stdin().lock();
    let mut hpke_private = Zeroizing::new([0_u8; 32]);
    input.read_exact(&mut *hpke_private)?;
    let line = read_control(&mut input)?;
    if line.trim() == "abort" {
        drop(hpke_private);
        println!("ABORT");
        return Ok(());
    }
    let (start, stop, artifact, bytes) = capture::capture(
        &mut input,
        &line,
        &source,
        &recipient_key_id,
        &hpke_private,
        &dedup_dir,
        timer,
        Limits::load()?,
    )?;
    drop(hpke_private);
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

pub(super) fn receive(
    input: &mut impl BufRead,
    source: &DidCoreId,
    recipient_key_id: &DidUrl,
    hpke_private: Zeroizing<[u8; 32]>,
    timer: &Deadline,
    limits: Limits,
) -> WorkerResult<Option<SealedCapture>> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--seal-track")
        .env_clear()
        .env("CADRA_PRODUCER", source.as_str())
        .env("CADRA_KEY_AGREEMENT_METHOD", recipient_key_id.as_str())
        .env("CADRA_FOCUS", std::env::var("CADRA_FOCUS")?)
        .env("CADRA_CAPTURE_MAX_BYTES", limits.bytes.to_string())
        .env("CADRA_CAPTURE_MAX_MS", limits.duration_ms.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command.env("CADRA_DEDUP_DIR", dedup_directory()?);
    for key in [
        "SystemRoot",
        "TEMP",
        "TMP",
        "TMPDIR",
        "CADRA_DEDUP_MAX_BYTES",
    ] {
        if let Some(path) = std::env::var_os(key) {
            command.env(key, path);
        }
    }
    let mut child = Sealer(command.spawn()?);
    let mut child_stdin = child.0.stdin.take().ok_or("missing sealer input")?;
    let mut output = std::io::BufReader::new(child.0.stdout.take().ok_or("missing sealer output")?);
    child_stdin.write_all(&*hpke_private)?;
    child_stdin.flush()?;
    drop(hpke_private);

    timer.arm(Duration::from_secs(15))?;
    println!("CADRA_WAITING");
    std::io::stdout().flush()?;

    let line = read_control(input)?;
    child_stdin.write_all(line.as_bytes())?;
    child_stdin.flush()?;
    if line.trim() == "abort" {
        drop(child_stdin);
        if read_control(&mut output)?.trim() != "ABORT" || !child.0.wait()?.success() {
            return Err("sealer abort failed".into());
        }
        return Ok(None);
    }

    let header = capture::CaptureControlHeader::parse(&line, limits)?;
    timer.until(
        header.delivery_deadline.min(header.media_deadline),
        Duration::from_secs(15),
    )?;
    let handoff_line = read_control(input)?;
    child_stdin.write_all(handoff_line.as_bytes())?;
    child_stdin.flush()?;
    if read_control(&mut output)?.trim() != "CADRA_ADMITTED" {
        return Err(WorkerExitReason::Authorization.into());
    }
    timer.until(header.media_deadline, header.budget())?;
    println!("CADRA_ADMITTED");
    std::io::stdout().flush()?;
    let frame = read_control(input)?;
    if frame.trim() == "abort" {
        return Ok(None);
    }
    let length = capture::media_length(&frame, limits)?;
    child_stdin.write_all(frame.as_bytes())?;

    let mut remaining = length;
    let mut buf = Zeroizing::new(vec![0_u8; 64 * 1024]);
    while remaining > 0 {
        let count = remaining.min(buf.len());
        input.read_exact(&mut buf[..count])?;
        child_stdin.write_all(&buf[..count])?;
        buf[..count].fill(0);
        remaining -= count;
    }
    child_stdin.flush()?;

    match read_control(&mut output)?.trim() {
        "ABORT" => return Ok(None),
        "CADRA_SEALED" => {}
        _ => return Err("unexpected sealer response".into()),
    }
    timer.arm(Duration::from_secs(15))?;
    println!("CADRA_SEALED");
    std::io::stdout().flush()?;

    let stop_line = read_control(input)?;
    child_stdin.write_all(stop_line.as_bytes())?;
    child_stdin.flush()?;
    drop(child_stdin);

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

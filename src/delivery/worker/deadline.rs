use super::*;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Blocking pipe reads, writes and native filesystem operations cannot be
/// cancelled by a Tokio timer. Each worker is dedicated to one job.
pub(super) struct Deadline(mpsc::Sender<Instant>);

impl Deadline {
    pub fn start() -> Self {
        let (tx, rx) = mpsc::channel();
        let mut end = Instant::now() + Duration::from_secs(15);
        std::thread::spawn(move || {
            loop {
                match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                    Ok(next) if Instant::now() < end => end = next,
                    Err(RecvTimeoutError::Disconnected) => break,
                    _ => std::process::exit(124),
                }
            }
        });
        Self(tx)
    }

    pub fn arm(&self, duration: Duration) -> WorkerResult<()> {
        if duration.is_zero() {
            return Err(WorkerExitReason::Expired.into());
        }
        self.0.send(Instant::now() + duration)?;
        if std::env::var_os("CADRA_SUPERVISED").is_some() {
            println!("CADRA_TIMEOUT_MS={}", duration.as_millis());
            std::io::stdout().flush()?;
        }
        Ok(())
    }

    pub fn until(&self, until: Timestamp, cap: Duration) -> WorkerResult<()> {
        let remaining =
            Duration::try_from(until - Timestamp::now()).map_err(|_| WorkerExitReason::Expired)?;
        self.arm(remaining.min(cap))
    }
}

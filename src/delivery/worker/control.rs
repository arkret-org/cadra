//! Bulk reads after registration. An OS read may contain both the length
//! line and raw audio. Erase consumed bytes as well as unread bytes on abort.
use std::io::{self, BufRead, Read};
use zeroize::{Zeroize, Zeroizing};

pub(super) struct BufferedPipe<R> {
    input: R,
    data: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
}

impl<R: Read> BufferedPipe<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            data: Zeroizing::new(vec![0; 16384]),
            start: 0,
            end: 0,
        }
    }
}

impl<R: Read> BufRead for BufferedPipe<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end {
            self.end = self.input.read(&mut self.data)?;
            self.start = 0;
        }
        Ok(&self.data[self.start..self.end])
    }

    fn consume(&mut self, amt: usize) {
        let next = self.end.min(self.start.saturating_add(amt));
        self.data[self.start..next].zeroize();
        self.start = next;
    }
}

impl<R: Read> Read for BufferedPipe<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || (self.start == self.end && buf.len() >= self.data.len()) {
            return self.input.read(buf);
        }
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delivery::worker::read_control;

    #[test]
    fn registration_does_not_steal_frames_and_bulk_reads_clear_audio() {
        let mut input = io::BufReader::with_capacity(1, &b"go\n4\n\0\n\xff!stop\n"[..]);
        assert_eq!(read_control(&mut input).unwrap(), "go\n");
        let mut pipe = BufferedPipe::new(input.into_inner());
        assert_eq!(read_control(&mut pipe).unwrap(), "4\n");
        assert!(pipe.input.is_empty());
        let mut sample = [0; 4];
        pipe.read_exact(&mut sample).unwrap();
        assert_eq!(&sample, b"\0\n\xff!");
        assert_eq!(&pipe.data[..6], &[0; 6]);
        assert_eq!(read_control(&mut pipe).unwrap(), "stop\n");
        assert!(read_control(&mut pipe).is_err());
    }

    #[test]
    fn unsigned_recovery_stops_at_retention_before_key_request() {
        use super::super::*;
        let mut recording: CallRecordingArtifact = serde_json::from_str(include_str!(
            "../../../tests/fixtures/recording-artifact.json"
        ))
        .unwrap();
        let stop = recording.created_at;
        let expiry = stop + jiff::SignedDuration::from_secs(5);
        recording.retention.retention_expires_at = Some(expiry);
        let artifact = CaptureBlobArtifact::Recording(Box::new(recording));
        assert!(check_times(stop, &artifact, stop).is_ok());
        assert!(check_times(stop, &artifact, expiry).is_err());
        assert!(check_times(stop, &artifact, stop + jiff::SignedDuration::from_secs(6)).is_err());
    }
}

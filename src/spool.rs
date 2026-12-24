//! Private, single-writer ciphertext storage. No plaintext or credentials.
use std::io::{Read, Write};

use super::{Error, NonZeroUsize, Result};

#[derive(Default)]
pub(crate) struct Spool {
    file: Option<std::fs::File>,
    len: usize,
}

fn io_error(_: std::io::Error) -> Error {
    Error::Protocol("private ciphertext spool unavailable".into())
}

// Admission is advisory. Other writers may consume space before write_all.
#[cfg(unix)]
fn check_budget(available: u128, requested: usize) -> Result<()> {
    if available < requested as u128 {
        return Err(Error::Protocol(
            "insufficient private ciphertext spool space".into(),
        ));
    }
    Ok(())
}

pub(crate) fn check_space(file: &std::fs::File, requested: usize) -> Result<()> {
    #[cfg(unix)]
    {
        let stat = rustix::fs::fstatvfs(file).map_err(|e| io_error(e.into()))?;
        check_budget(
            u128::from(stat.f_bavail) * u128::from(stat.f_frsize),
            requested,
        )?;
    }
    #[cfg(not(unix))]
    let _ = (file, requested);
    Ok(())
}

impl Spool {
    fn prepare(&mut self, limit: NonZeroUsize) -> Result<()> {
        if self.file.is_none() {
            let file = tempfile::tempfile().map_err(io_error)?;
            check_space(&file, limit.get())?;
            self.file = Some(file);
        }
        Ok(())
    }

    pub(crate) fn append(&mut self, limit: NonZeroUsize, chunk: &[u8]) -> Result<()> {
        if chunk.len() > limit.get().saturating_sub(self.len) {
            return Err(Error::Protocol(
                "recording ciphertext limit exceeded".into(),
            ));
        }
        if !chunk.is_empty() {
            self.prepare(limit)?;
            self.file
                .as_mut()
                .unwrap()
                .write_all(chunk)
                .map_err(io_error)?;
            self.len += chunk.len();
        }
        Ok(())
    }

    pub(crate) fn read(input: &mut impl Read, len: usize) -> Result<bytes::Bytes> {
        let limit =
            NonZeroUsize::new(len).ok_or_else(|| Error::Protocol("empty ciphertext".into()))?;
        let mut spool = Self::default();
        spool.prepare(limit)?;
        let mut buffer = [0; 65536];
        while spool.len < len {
            let n = (len - spool.len).min(buffer.len());
            input.read_exact(&mut buffer[..n]).map_err(io_error)?;
            spool.append(limit, &buffer[..n])?;
        }
        spool.freeze()
    }

    pub(crate) fn freeze(self) -> Result<bytes::Bytes> {
        let file = self
            .file
            .ok_or_else(|| Error::Protocol("empty ciphertext".into()))?;
        // SAFETY: the anonymous file is created here and is never shared, named by
        // a caller or cloned. This consumes its only writer. Only read-only bytes
        // escape, and no public outbox path is ever mapped.
        let view = unsafe { memmap2::Mmap::map(&file) }.map_err(io_error)?;
        Ok(bytes::Bytes::from_owner(view))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn insufficient_space_is_rejected_before_copying() {
        assert!(check_budget(4095, 4096).is_err());
        assert!(check_budget(4096, 4096).is_ok());
    }

    #[test]
    fn recovery_copies_exactly_the_bounded_ciphertext() {
        let bytes = vec![123u8; 65537];
        assert!(Spool::read(&mut &bytes[..65536], 65537).is_err());
        let mut input = bytes.as_slice();
        let recovered = Spool::read(&mut input, 65536).unwrap();
        assert_eq!(recovered, bytes[..65536]);
        assert_eq!(input, &[123]);
    }
}

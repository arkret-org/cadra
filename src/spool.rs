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

impl Spool {
    pub(crate) fn append(&mut self, limit: NonZeroUsize, chunk: &[u8]) -> Result<()> {
        if chunk.len() > limit.get().saturating_sub(self.len) {
            return Err(Error::Protocol(
                "recording ciphertext limit exceeded".into(),
            ));
        }
        if !chunk.is_empty() {
            if self.file.is_none() {
                self.file = Some(tempfile::tempfile().map_err(io_error)?);
            }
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

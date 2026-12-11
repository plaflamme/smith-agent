use std::io::{self, BufRead, Read};

use zeroize::{Zeroize, Zeroizing};

const DEFAULT_BUF_SIZE: usize = 8192;

/// A buffered reader analogous to [`std::io::BufReader`] whose internal heap
/// buffer is zeroized before refilling and when dropped.
pub struct ZeroizingBufReader<R> {
    inner: R,
    buf: Zeroizing<Box<[u8]>>,
    pos: usize,
    cap: usize,
}

impl<R> ZeroizingBufReader<R> {
    /// Creates a new `ZeroizingBufReader` with the default 8 KiB buffer capacity.
    #[must_use]
    pub fn new(inner: R) -> Self {
        Self::with_capacity(DEFAULT_BUF_SIZE, inner)
    }

    /// Creates a new `ZeroizingBufReader` with the specified buffer capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize, inner: R) -> Self {
        Self {
            inner,
            buf: Zeroizing::new(vec![0u8; capacity].into_boxed_slice()),
            pos: 0,
            cap: 0,
        }
    }

    /// Returns a reference to the internal buffer for testing.
    #[cfg(test)]
    fn raw_buf(&self) -> &[u8] {
        &self.buf
    }
}

impl<R: Read> Read for ZeroizingBufReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // Bypass the internal buffer when it is empty and the caller's slice is
        // at least as large as our internal buffer.
        if self.pos == self.cap && out.len() >= self.buf.len() {
            return self.inner.read(out);
        }

        let rem = self.fill_buf()?;
        let n = rem.len().min(out.len());
        out[..n].copy_from_slice(&rem[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<R: Read> BufRead for ZeroizingBufReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.cap {
            self.buf.zeroize();
            self.pos = 0;
            self.cap = 0;
            self.cap = self.inner.read(&mut self.buf)?;
        }
        Ok(&self.buf[self.pos..self.cap])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = self.pos.saturating_add(amt).min(self.cap);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Cursor, Read};

    use super::ZeroizingBufReader;

    #[test]
    fn reads_lines_and_zeroizes_buffer_on_refill() {
        let input = b"D 123456\nOK\n";
        let mut reader = ZeroizingBufReader::with_capacity(9, Cursor::new(input));

        let mut first = String::new();
        assert_eq!(reader.read_line(&mut first).unwrap(), 9);
        assert_eq!(first, "D 123456\n");
        assert_eq!(reader.raw_buf(), b"D 123456\n");

        // Refilling for the second line must zeroize the previous secret bytes
        // before reading the shorter second chunk.
        let mut second = String::new();
        assert_eq!(reader.read_line(&mut second).unwrap(), 3);
        assert_eq!(second, "OK\n");
        assert_eq!(&reader.raw_buf()[..3], b"OK\n");
        assert!(reader.raw_buf()[3..].iter().all(|&b| b == 0));

        // EOF refill zeroizes the entire buffer.
        let mut eof = String::new();
        assert_eq!(reader.read_line(&mut eof).unwrap(), 0);
        assert!(reader.raw_buf().iter().all(|&b| b == 0));
    }

    #[test]
    fn read_trait_handles_small_and_large_destinations() {
        let mut reader = ZeroizingBufReader::with_capacity(4, Cursor::new(b"abcdefghij"));

        let mut small = [0u8; 2];
        assert_eq!(reader.read(&mut small).unwrap(), 2);
        assert_eq!(&small, b"ab");

        let mut rest_of_buf = [0u8; 4];
        assert_eq!(reader.read(&mut rest_of_buf).unwrap(), 2);
        assert_eq!(&rest_of_buf[..2], b"cd");

        // Now internal buffer is empty; a >= capacity read bypasses it.
        let mut large = [0u8; 6];
        assert_eq!(reader.read(&mut large).unwrap(), 6);
        assert_eq!(&large, b"efghij");
    }
}

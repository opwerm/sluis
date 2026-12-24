//! The payload: the tar in chunks, each sealed with AES-256-GCM under its place in the archive. The framing is STREAM's (Hoang,
//! Reyhanitabar, Rogaway, Vizár 2015): the additional data of a chunk is its number and whether it is the last, so a chunk that is
//! left out, moved, repeated or taken from another archive does not open, and neither does an archive that is cut off between two
//! chunks. The nonce is not the counter: the library makes it and it stands before the chunk (ADR 0006).

use std::io::{self, BufReader, Read, Write};

use aws_lc_rs::aead::{Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::digest::{Context, SHA384};
use zeroize::Zeroizing;

use crate::CHUNK;
use crate::error::{Error, Result};
use crate::json::hex;

const TAG: usize = 16;
/// A whole chunk as the archive has it: nonce, ciphertext, tag.
const SEALED: usize = NONCE_LEN + CHUNK + TAG;
/// The most chunks of an archive: 2^32 random nonces under one key (SP 800-38D, section 8.3), 256 TiB.
const CHUNKS_MAX: u64 = 1 << 32;

/// What a chunk is bound to: its number from 0, and whether it is the last.
fn place(index: u64, last: bool) -> Aad<[u8; 9]> {
    let mut b = [0; 9];
    b[..8].copy_from_slice(&index.to_be_bytes());
    b[8] = u8::from(last);
    Aad::from(b)
}

/// Counts and digests every byte that is written.
pub struct Sink<W> {
    out: W,
    digest: Context,
    bytes: u64,
}

impl<W: Write> Sink<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            digest: Context::new(&SHA384),
            bytes: 0,
        }
    }

    pub fn put(&mut self, b: &[u8]) -> io::Result<()> {
        self.out.write_all(b)?;
        self.digest.update(b);
        self.bytes += b.len() as u64;
        Ok(())
    }

    /// Flushes, and gives the SHA-384 and the length of what was written.
    pub fn finish(mut self) -> io::Result<(String, u64)> {
        self.out.flush()?;
        Ok((hex(self.digest.finish().as_ref()), self.bytes))
    }
}

pub struct ChunkWriter<W> {
    out: Sink<W>,
    key: RandomizedNonceKey,
    buf: Zeroizing<Vec<u8>>,
    index: u64,
}

impl<W: Write> ChunkWriter<W> {
    pub fn new(out: Sink<W>, key: RandomizedNonceKey) -> Self {
        Self {
            out,
            key,
            buf: Zeroizing::new(Vec::with_capacity(CHUNK)),
            index: 0,
        }
    }

    pub fn put(&mut self, mut b: &[u8]) -> Result<()> {
        while !b.is_empty() {
            // A full chunk waits for the byte after it, which says that it is not the last.
            if self.buf.len() == CHUNK {
                self.seal(false)?;
            }
            let n = b.len().min(CHUNK - self.buf.len());
            self.buf.extend_from_slice(&b[..n]);
            b = &b[n..];
        }
        Ok(())
    }

    fn seal(&mut self, last: bool) -> Result<()> {
        if self.index >= CHUNKS_MAX {
            return Err(Error::Tar("is too large for one archive"));
        }
        let (nonce, tag) = self
            .key
            .seal_in_place_separate_tag(place(self.index, last), &mut self.buf)?;
        self.out.put(nonce.as_ref())?;
        self.out.put(&self.buf)?;
        self.out.put(tag.as_ref())?;
        self.buf.clear();
        self.index += 1;
        Ok(())
    }

    pub fn finish(mut self) -> Result<Sink<W>> {
        self.seal(true)?;
        Ok(self.out)
    }
}

/// Digests every byte that is read.
pub struct Source<R> {
    src: BufReader<R>,
    digest: Context,
    bytes: u64,
}

impl<R: Read> Source<R> {
    pub fn new(src: R) -> Self {
        Self {
            src: BufReader::new(src),
            digest: Context::new(&SHA384),
            bytes: 0,
        }
    }

    /// Reads until `buf` is full or the input ends, and gives the bytes read.
    fn fill(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            match self.src.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(m) => n += m,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.digest.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    /// A line without its newline; None when the input ends, or `max` bytes pass, before a newline.
    pub fn line(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        let mut b = [0];
        while out.len() < max {
            if self.fill(&mut b)? == 0 {
                return Ok(None);
            }
            if b[0] == b'\n' {
                return Ok(Some(out));
            }
            out.push(b[0]);
        }
        Ok(None)
    }

    /// The SHA-384 and the length of what was read.
    fn read_so_far(&self) -> (String, u64) {
        (hex(self.digest.clone().finish().as_ref()), self.bytes)
    }
}

/// The plaintext of the chunks. It never gives a byte of a chunk that was not opened.
pub struct ChunkReader<R> {
    src: Source<R>,
    key: RandomizedNonceKey,
    /// The next chunk as it was read, with the first byte of the one after it.
    sealed: Vec<u8>,
    held: usize,
    plain: Zeroizing<Vec<u8>>,
    pos: usize,
    index: u64,
    done: bool,
}

impl<R: Read> ChunkReader<R> {
    pub fn new(src: Source<R>, key: RandomizedNonceKey) -> Self {
        Self {
            src,
            key,
            sealed: vec![0; SEALED + 1],
            held: 0,
            plain: Zeroizing::new(Vec::with_capacity(CHUNK + TAG)),
            pos: 0,
            index: 0,
            done: false,
        }
    }

    /// Opens the next chunk; false after the last one.
    fn next(&mut self) -> Result<bool> {
        if self.done {
            return Ok(false);
        }
        let n = self.held + self.src.fill(&mut self.sealed[self.held..])?;
        // One byte past a whole chunk is there exactly when another chunk follows.
        let last = n <= SEALED;
        let end = n.min(SEALED);
        let refused = Error::Chunk(self.index);
        // No chunk is empty.
        if end <= NONCE_LEN + TAG || self.index >= CHUNKS_MAX {
            return Err(refused);
        }
        let Ok(nonce) = Nonce::try_assume_unique_for_key(&self.sealed[..NONCE_LEN]) else {
            return Err(refused);
        };
        self.plain.clear();
        self.plain.extend_from_slice(&self.sealed[NONCE_LEN..end]);
        self.pos = 0;
        let len = match self
            .key
            .open_in_place(nonce, place(self.index, last), &mut self.plain)
        {
            Ok(p) => p.len(),
            Err(_) => {
                self.plain.clear();
                return Err(refused);
            }
        };
        self.plain.truncate(len);
        self.index += 1;
        self.done = last;
        if !last {
            self.sealed[0] = self.sealed[SEALED];
            self.held = 1;
        }
        Ok(true)
    }

    /// Up to `max` of the next bytes, at least one, which stay until [`ChunkReader::consume`]; None at the end of the payload.
    pub fn peek(&mut self, max: usize) -> Result<Option<&[u8]>> {
        if self.pos == self.plain.len() && !self.next()? {
            return Ok(None);
        }
        let end = self.plain.len().min(self.pos.saturating_add(max));
        Ok(Some(&self.plain[self.pos..end]))
    }

    pub fn consume(&mut self, n: usize) {
        self.pos = self.plain.len().min(self.pos + n);
    }

    /// Fills `out`; false when the payload ends first.
    pub fn exact(&mut self, mut out: &mut [u8]) -> Result<bool> {
        while !out.is_empty() {
            let Some(b) = self.peek(out.len())? else {
                return Ok(false);
            };
            let n = b.len();
            let (head, rest) = out.split_at_mut(n);
            head.copy_from_slice(b);
            self.consume(n);
            out = rest;
        }
        Ok(true)
    }

    /// The SHA-384 and the length of the archive, once the payload was read to its end.
    pub fn archive(&self) -> (String, u64) {
        self.src.read_so_far()
    }
}

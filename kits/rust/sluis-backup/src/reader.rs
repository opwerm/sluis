use std::io::Read;

use aws_lc_rs::digest::{Context, SHA384};
use zeroize::Zeroizing;

use crate::Labels;
use crate::chunks::{ChunkReader, Source};
use crate::error::{Error, Result};
use crate::header::Header;
use crate::item::{Item, LINE_MAX};
use crate::json::hex;
use crate::key::Identity;
use crate::manifest::{MANIFEST_MAX, Manifest};
use crate::tar::{self, BLOCK};

/// Reads an archive and checks it as it goes.
pub struct Reader<R> {
    payload: ChunkReader<R>,
    header: Header,
    manifest: Manifest,
    /// The file that is read, as its place in the manifest, and where the reader is in it.
    file: usize,
    at: At,
    /// The first refusal ends the reading: what comes after it says nothing.
    state: State,
}

struct At {
    begun: bool,
    left: u64,
    items: u64,
    digest: Context,
    last: String,
}

impl At {
    fn new() -> Self {
        Self {
            begun: false,
            left: 0,
            items: 0,
            digest: Context::new(&SHA384),
            last: String::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Reading,
    Whole,
    Refused,
}

impl<R: Read> Reader<R> {
    /// Opens the archive `src`, written under `labels`, with `identity`, and reads its header and its manifest.
    ///
    /// # Errors
    ///
    /// Not an archive, one of another version, one that `identity` cannot open, or one that was changed.
    pub fn new(src: R, labels: &Labels, identity: &dyn Identity) -> Result<Self> {
        let mut src = Source::new(src);
        let (header, key) = Header::read(&mut src, labels, identity)?;
        let mut payload = ChunkReader::new(src, key.payload_key(labels, header.salt())?);

        let mut h = [0; BLOCK];
        if !payload.exact(&mut h)? {
            return Err(Error::Tar("ends before its manifest"));
        }
        let size = tar::size(&h)
            .filter(|s| *s <= MANIFEST_MAX)
            .ok_or(Error::Tar("does not begin with a manifest"))?;
        if h != tar::header("", tar::MANIFEST, size)? {
            return Err(Error::Tar("does not begin with a manifest"));
        }
        // At most MANIFEST_MAX.
        #[allow(clippy::cast_possible_truncation)]
        let mut b = vec![0; size as usize];
        if !payload.exact(&mut b)? {
            return Err(Error::Tar("ends within its manifest"));
        }
        zeros(&mut payload, tar::padding(size))?;
        let manifest = Manifest::parse(&b)?;
        if manifest.boundary != header.boundary() {
            return Err(Error::Manifest("names another boundary than the header"));
        }
        if manifest.recipients != header.fingerprints() {
            return Err(Error::Manifest("names other recipients than the header"));
        }
        Ok(Self {
            payload,
            header,
            manifest,
            file: 0,
            at: At::new(),
            state: State::Reading,
        })
    }

    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    #[must_use]
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The next item, in the order of the archive: by kind, then by address. None says that the archive is whole: every file has the
    /// count and the digest of the manifest, and nothing follows. Until then an item is authentic and the archive may still be
    /// refused.
    ///
    /// # Errors
    ///
    /// The archive is refused, and every later call is refused too.
    pub fn next_item(&mut self) -> Result<Option<Item>> {
        match self.state {
            State::Whole => return Ok(None),
            State::Refused => return Err(Error::Tar("was refused before")),
            State::Reading => {}
        }
        // A refusal below leaves this in place.
        self.state = State::Refused;
        let item = self.step()?;
        self.state = if item.is_some() {
            State::Reading
        } else {
            State::Whole
        };
        Ok(item)
    }

    fn step(&mut self) -> Result<Option<Item>> {
        while let Some(f) = self.manifest.files.get(self.file) {
            if !self.at.begun {
                let mut h = [0; BLOCK];
                let name = format!("{}.jsonl", f.kind);
                if !self.payload.exact(&mut h)?
                    || h != tar::header(&self.manifest.boundary, &name, f.bytes)?
                {
                    return Err(Error::Tar("is not the files of the manifest"));
                }
                self.at.begun = true;
                self.at.left = f.bytes;
            }
            if self.at.left > 0 {
                return self.line().map(Some);
            }
            let at = std::mem::replace(&mut self.at, At::new());
            let refuse = |rule| Error::File {
                kind: f.kind.clone(),
                rule,
            };
            if at.items != f.items {
                return Err(refuse("does not have the count of the manifest"));
            }
            if hex(at.digest.finish().as_ref()) != f.sha384 {
                return Err(refuse("does not have the digest of the manifest"));
            }
            zeros(&mut self.payload, tar::padding(f.bytes))?;
            self.file += 1;
        }
        zeros(&mut self.payload, tar::END.len())?;
        if self.payload.peek(1)?.is_some() {
            return Err(Error::Tar("has something after its end"));
        }
        Ok(None)
    }

    /// Reads the next line of the file that is begun and has bytes left.
    fn line(&mut self) -> Result<Item> {
        let kind = &self.manifest.files[self.file].kind;
        let refuse = |line, rule| Error::Item {
            kind: kind.clone(),
            line,
            rule,
        };
        let n = self.at.items + 1;
        let mut line = Zeroizing::new(Vec::new());
        loop {
            if self.at.left == 0 {
                return Err(refuse(n, "has no end"));
            }
            let max = usize::try_from(self.at.left)
                .unwrap_or(usize::MAX)
                .min(LINE_MAX + 1);
            let Some(b) = self.payload.peek(max)? else {
                return Err(Error::Tar("ends within a file"));
            };
            let end = b.iter().position(|c| *c == b'\n');
            let used = end.map_or(b.len(), |e| e + 1);
            line.extend_from_slice(&b[..end.unwrap_or(used)]);
            self.at.digest.update(&b[..used]);
            self.at.left -= used as u64;
            self.payload.consume(used);
            if line.len() > LINE_MAX {
                return Err(refuse(n, "is longer than 4 MiB"));
            }
            if end.is_some() {
                break;
            }
        }
        let item =
            Item::parse(&line, &self.manifest.boundary, kind).map_err(|rule| refuse(n, rule))?;
        if item.address <= self.at.last {
            return Err(refuse(n, "does not come after the item before it"));
        }
        self.at.last.clone_from(&item.address);
        self.at.items = n;
        Ok(item)
    }

    /// The SHA-384 and the size of the archive, once [`Reader::next_item`] returned None.
    #[must_use]
    pub fn archive(&self) -> Option<(String, u64)> {
        (self.state == State::Whole).then(|| self.payload.archive())
    }
}

fn zeros<R: Read>(payload: &mut ChunkReader<R>, n: usize) -> Result<()> {
    let mut b = [0; tar::END.len()];
    if !payload.exact(&mut b[..n])? || b[..n].iter().any(|c| *c != 0) {
        return Err(Error::Tar("has something else where zeros belong"));
    }
    Ok(())
}

/// An archive that was read to its end.
#[derive(Clone, Debug)]
pub struct Verified {
    /// The SHA-384 of the whole archive, in lower-case hex: what the audit fact `backup.completed` of a genuine one names. An
    /// archive says what its writer wrote; only this digest says that the backup job was the writer (REQ-BACKUP-009).
    pub sha384: String,
    pub bytes: u64,
    pub manifest: Manifest,
}

/// Reads the archive `src` to its end and checks all of it: every chunk, every item, and every count and digest of the manifest.
///
/// # Errors
///
/// As [`Reader::new`] and [`Reader::next_item`].
pub fn verify<R: Read>(src: R, labels: &Labels, identity: &dyn Identity) -> Result<Verified> {
    let mut r = Reader::new(src, labels, identity)?;
    while r.next_item()?.is_some() {}
    let (sha384, bytes) = r.payload.archive();
    Ok(Verified {
        sha384,
        bytes,
        manifest: r.manifest,
    })
}

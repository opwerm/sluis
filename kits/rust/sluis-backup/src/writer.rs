use std::io::{BufWriter, Read, Seek, SeekFrom, Write};

use aws_lc_rs::digest::{Context, SHA384};
use zeroize::Zeroizing;

use crate::chunks::{ChunkWriter, Sink};
use crate::error::{Error, Result};
use crate::header::{Header, Stanza};
use crate::item::{Item, valid_part};
use crate::json::{self, hex};
use crate::key::ArchiveKey;
use crate::manifest::{File, MANIFEST_MAX, Manifest};
use crate::tar::{self, FILE_MAX};
use crate::{CHUNK, FORMAT_VERSION};

/// What the manifest says of the archive that the writer cannot know.
#[derive(Clone, Debug)]
pub struct About {
    /// The release that writes the archive.
    pub release: String,
    /// The time the archive is of, as RFC 3339 in UTC.
    pub created_at: String,
    /// The SHA-384 of the config snapshot in force, in lower-case hex.
    pub config_digest: String,
    /// The version of the schemas of the kinds.
    pub schema_version: String,
}

/// An archive that was written: what `backup.completed` says of it.
#[derive(Clone, Debug)]
pub struct Sealed {
    /// The SHA-384 of the whole archive, in lower-case hex.
    pub sha384: String,
    /// The size of the whole archive.
    pub bytes: u64,
    pub manifest: Manifest,
}

/// Collects the items of an archive and writes it.
///
/// The kinds come sorted by their name in an address, and the items of a kind sorted by address. The manifest stands first in the
/// tar and holds the count and the digest of every file, so the items wait in the *spool*, a file that the caller opens: private to
/// the job, on a disk and not in memory, and gone after it. It holds the items as store@ does, not encrypted further.
pub struct Builder<S: Read + Write + Seek> {
    boundary: String,
    /// The kinds the archive must hold, sorted; the ones before `next` are done or in progress.
    kinds: Vec<String>,
    next: usize,
    spool: BufWriter<S>,
    start: u64,
    files: Vec<File>,
    open: Option<Open>,
}

/// The file that items are added to.
struct Open {
    kind: String,
    items: u64,
    bytes: u64,
    digest: Context,
    last: String,
}

impl<S: Read + Write + Seek> Builder<S> {
    /// An archive of `boundary`, which must hold every kind that the kind registry marks backed up, and no other
    /// (REQ-BACKUP-045).
    ///
    /// # Errors
    ///
    /// `boundary` is not the name of one, or the spool cannot be used.
    pub fn new(boundary: &str, spool: S) -> Result<Self> {
        let kinds = sluis_registry::kinds()
            .iter()
            .filter(|k| k.backed_up)
            .map(|k| k.segment.to_owned())
            .collect();
        Self::with_kinds(boundary, spool, kinds)
    }

    pub(crate) fn with_kinds(boundary: &str, mut spool: S, mut kinds: Vec<String>) -> Result<Self> {
        if !valid_part(boundary) {
            return Err(Error::Manifest("the boundary is not the name of one"));
        }
        kinds.sort();
        let start = spool.stream_position()?;
        Ok(Self {
            boundary: boundary.to_owned(),
            kinds,
            next: 0,
            spool: BufWriter::new(spool),
            start,
            files: Vec::new(),
            open: None,
        })
    }

    /// The kinds the archive must hold, in the order they are to come in.
    #[must_use]
    pub fn kinds(&self) -> &[String] {
        &self.kinds
    }

    /// Begins the file of `kind`, by its name in an address. A kind with no item has an empty file: the manifest then says that it
    /// was read and had none.
    ///
    /// # Errors
    ///
    /// The kind is not backed up, or is not the next one.
    pub fn kind(&mut self, kind: &str) -> Result<()> {
        let refuse = |rule| {
            Err(Error::File {
                kind: kind.to_owned(),
                rule,
            })
        };
        match self.kinds.binary_search_by(|k| k.as_str().cmp(kind)) {
            Err(_) => return refuse("the kind registry does not mark the kind backed up"),
            Ok(i) if i != self.next => return refuse("is not the next kind of the archive"),
            Ok(_) => {}
        }
        self.close();
        self.next += 1;
        self.open = Some(Open {
            kind: kind.to_owned(),
            items: 0,
            bytes: 0,
            digest: Context::new(&SHA384),
            last: String::new(),
        });
        Ok(())
    }

    /// Adds an item to the kind that was begun last.
    ///
    /// # Errors
    ///
    /// The item is of another boundary or kind, does not come after the one before it, or is outside the bounds of the format.
    pub fn item(&mut self, item: &Item) -> Result<()> {
        let Some(open) = self.open.as_mut() else {
            return Err(Error::Manifest("an item came before the first kind"));
        };
        let refuse = |open: &Open, rule| Error::Item {
            kind: open.kind.clone(),
            line: open.items + 1,
            rule,
        };
        let line = item
            .line(&self.boundary, &open.kind)
            .map_err(|rule| refuse(open, rule))?;
        let line = Zeroizing::new(line);
        if item.address <= open.last {
            return Err(refuse(open, "does not come after the item before it"));
        }
        let bytes = open.bytes + line.len() as u64 + 1;
        if bytes > FILE_MAX {
            return Err(refuse(open, "the file of the kind is larger than 8 GiB"));
        }
        self.spool.write_all(&line)?;
        self.spool.write_all(b"\n")?;
        open.digest.update(&line);
        open.digest.update(b"\n");
        open.bytes = bytes;
        open.items += 1;
        open.last.clone_from(&item.address);
        Ok(())
    }

    fn close(&mut self) {
        if let Some(o) = self.open.take() {
            self.files.push(File {
                bytes: o.bytes,
                items: o.items,
                kind: o.kind,
                sha384: hex(o.digest.finish().as_ref()),
            });
        }
    }

    /// Writes the archive to `out`, encrypted under `key`, with the wraps of `key` in its header.
    ///
    /// Nothing here checks that a wrap opens: whoever writes archives proves that with a restore.
    ///
    /// # Errors
    ///
    /// A kind is missing, a field is outside the bounds of the format, the spool is not what was written to it, or `out` failed.
    /// What `out` holds then is no archive.
    pub fn seal<W: Write>(
        mut self,
        about: About,
        key: ArchiveKey,
        recipients: Vec<Stanza>,
        out: W,
    ) -> Result<Sealed> {
        self.close();
        if let Some(missing) = self.kinds.get(self.next) {
            return Err(Error::File {
                kind: missing.clone(),
                rule: "the kind is backed up, and the archive has no file for it",
            });
        }
        let header = Header::new(&self.boundary, recipients)?;
        let manifest = Manifest {
            boundary: self.boundary,
            config_digest: about.config_digest,
            created_at: about.created_at,
            files: self.files,
            format_version: FORMAT_VERSION,
            recipients: header.fingerprints(),
            release: about.release,
            schema_version: about.schema_version,
        };
        manifest.check()?;
        let encoded = json::canonical(&manifest).ok_or(Error::Manifest("has no canonical form"))?;
        let size = encoded.len() as u64;
        if size > MANIFEST_MAX {
            return Err(Error::Manifest("is larger than 1 MiB"));
        }

        let mut sink = Sink::new(out);
        sink.put(&header.encode(&key)?)?;
        let mut w = ChunkWriter::new(sink, key.payload_key(header.salt())?);
        w.put(&tar::header("", tar::MANIFEST, size)?)?;
        w.put(&encoded)?;
        w.put(&tar::END[..tar::padding(size)])?;

        let mut spool = self
            .spool
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?;
        spool.seek(SeekFrom::Start(self.start))?;
        let mut buf = Zeroizing::new(vec![0; CHUNK]);
        for f in &manifest.files {
            let name = format!("{}.jsonl", f.kind);
            w.put(&tar::header(&manifest.boundary, &name, f.bytes)?)?;
            let mut digest = Context::new(&SHA384);
            let mut part = (&mut spool).take(f.bytes);
            loop {
                let n = part.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                digest.update(&buf[..n]);
                w.put(&buf[..n])?;
            }
            if part.limit() != 0 || hex(digest.finish().as_ref()) != f.sha384 {
                return Err(Error::File {
                    kind: f.kind.clone(),
                    rule: "the spool does not hold what was written to it",
                });
            }
            w.put(&tar::END[..tar::padding(f.bytes)])?;
        }
        w.put(&tar::END)?;
        let (sha384, bytes) = w.finish()?.finish()?;
        Ok(Sealed {
            sha384,
            bytes,
            manifest,
        })
    }
}

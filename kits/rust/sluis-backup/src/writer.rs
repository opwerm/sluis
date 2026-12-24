use std::collections::BTreeMap;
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
use crate::{CHUNK, FORMAT_VERSION, Labels};

/// What the manifest says of the archive that the writer cannot know.
#[derive(Clone, Debug)]
pub struct About {
    /// The release that writes the archive.
    pub release: String,
    /// When the reading of the store began, as RFC 3339 in UTC: everything acknowledged before it is in the archive.
    pub created_at: String,
    /// When the last item was read, in the same form and not before `created_at`.
    pub read_until: String,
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
/// The kinds are added in any order, each once, and the items of a kind sorted by address; the tar has the kinds sorted by their
/// name, whatever the order was. The manifest stands first in the tar and holds the count and the digest of every file, so the items
/// wait in the *spool*, a file that the caller opens: private to the job, on a disk and not in memory, and gone after it. It holds
/// the items as store@ does, not encrypted further.
pub struct Builder<S: Read + Write + Seek> {
    labels: Labels,
    boundary: String,
    /// The kinds the archive must hold, sorted.
    kinds: Vec<String>,
    spool: BufWriter<S>,
    /// Where the builder began in the spool, and how many bytes it has written since.
    start: u64,
    written: u64,
    /// The files of the kinds that are done, by kind, each with its offset from `start`.
    files: BTreeMap<String, (u64, File)>,
    open: Option<Open>,
}

/// The file that items are added to.
struct Open {
    kind: String,
    offset: u64,
    items: u64,
    bytes: u64,
    digest: Context,
    last: String,
}

impl<S: Read + Write + Seek> Builder<S> {
    /// An archive of `boundary` under `labels`, which must hold every kind of `kinds`, by its name in an address, and no other.
    /// sluis gives [`crate::sluis::LABELS`] and [`crate::sluis::backed_up_kinds`] (REQ-BACKUP-045).
    ///
    /// # Errors
    ///
    /// `boundary` is not the name of one, or the spool cannot be used.
    pub fn new(
        labels: Labels,
        boundary: &str,
        kinds: impl IntoIterator<Item = String>,
        mut spool: S,
    ) -> Result<Self> {
        if !valid_part(boundary) {
            return Err(Error::Manifest("the boundary is not the name of one"));
        }
        let mut kinds: Vec<String> = kinds.into_iter().collect();
        kinds.sort();
        kinds.dedup();
        let start = spool.stream_position()?;
        Ok(Self {
            labels,
            boundary: boundary.to_owned(),
            kinds,
            spool: BufWriter::new(spool),
            start,
            written: 0,
            files: BTreeMap::new(),
            open: None,
        })
    }

    /// The kinds the archive must hold, sorted.
    #[must_use]
    pub fn kinds(&self) -> &[String] {
        &self.kinds
    }

    /// Begins the file of `kind`, by its name in an address, and ends the one before. A kind with no item has an empty file: the
    /// manifest then says that it was read and had none.
    ///
    /// # Errors
    ///
    /// The kind is not one of the archive's, or was begun before.
    pub fn kind(&mut self, kind: &str) -> Result<()> {
        let refuse = |rule| {
            Err(Error::File {
                kind: kind.to_owned(),
                rule,
            })
        };
        if self
            .kinds
            .binary_search_by(|k| k.as_str().cmp(kind))
            .is_err()
        {
            return refuse("is not one of the kinds of the archive");
        }
        if self.files.contains_key(kind) || self.open.as_ref().is_some_and(|o| o.kind == kind) {
            return refuse("was added before");
        }
        self.close();
        self.open = Some(Open {
            kind: kind.to_owned(),
            offset: self.written,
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
        self.written += line.len() as u64 + 1;
        open.digest.update(&line);
        open.digest.update(b"\n");
        open.bytes = bytes;
        open.items += 1;
        open.last.clone_from(&item.address);
        Ok(())
    }

    fn close(&mut self) {
        if let Some(o) = self.open.take() {
            let file = File {
                bytes: o.bytes,
                items: o.items,
                kind: o.kind.clone(),
                sha384: hex(o.digest.finish().as_ref()),
            };
            self.files.insert(o.kind, (o.offset, file));
        }
    }

    /// Writes the archive to `out`, encrypted under `key`, with the wraps of `key` in its header.
    ///
    /// Nothing here checks that a wrap opens: whoever writes archives proves that with a restore.
    ///
    /// # Errors
    ///
    /// A kind is missing, a field is outside the bounds of the format, `read_until` is earlier than `created_at`, the spool is not
    /// what was written to it, or `out` failed. What `out` holds then is no archive.
    pub fn seal<W: Write>(
        mut self,
        about: About,
        key: ArchiveKey,
        recipients: Vec<Stanza>,
        out: W,
    ) -> Result<Sealed> {
        self.close();
        if let Some(missing) = self.kinds.iter().find(|k| !self.files.contains_key(*k)) {
            return Err(Error::File {
                kind: missing.clone(),
                rule: "the kind is backed up, and the archive has no file for it",
            });
        }
        let header = Header::new(&self.boundary, recipients)?;
        // By kind, as the manifest and the tar have them; the spool has them in the order they were added.
        let (offsets, files): (Vec<u64>, Vec<File>) = self.files.into_values().unzip();
        let manifest = Manifest {
            boundary: self.boundary,
            config_digest: about.config_digest,
            created_at: about.created_at,
            files,
            format_version: FORMAT_VERSION,
            read_until: about.read_until,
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
        sink.put(&header.encode(&self.labels, &key)?)?;
        let mut w = ChunkWriter::new(sink, key.payload_key(&self.labels, header.salt())?);
        w.put(&tar::header("", tar::MANIFEST, size)?)?;
        w.put(&encoded)?;
        w.put(&tar::END[..tar::padding(size)])?;

        let mut spool = self
            .spool
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?;
        let mut buf = Zeroizing::new(vec![0; CHUNK]);
        for (f, offset) in manifest.files.iter().zip(offsets) {
            let name = format!("{}.jsonl", f.kind);
            w.put(&tar::header(&manifest.boundary, &name, f.bytes)?)?;
            spool.seek(SeekFrom::Start(self.start + offset))?;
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

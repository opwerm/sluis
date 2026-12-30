//! The files of the console's pages (ADR 0027, contracts.md "The API of the console"). The console front serves them at the root of the
//! console's host, from a directory that the unit names.
//!
//! **Everything is read once, at the start, into a closed table.** A request is one look into it: no path of a request is ever opened, joined
//! or decoded, so there is no way out of the directory and nothing to list. A path that is not in the table gives the page, because a
//! page has addresses of its own (`/people`, `/callback`); below `/assets/` it gives nothing. A bundle that is changed on the disk is
//! served after a restart.
//!
//! **What is not a file of a bundle stops the start:** a link, a file of a type that is not in [`kind_of`], a second page, a file or a
//! bundle over its limit, and a directory without the page. The files come from a package of sluis, so each of these is a fault of the
//! installation, and half a console is worse than none.

use std::collections::HashMap;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use anyhow::{Context as _, bail};
use bytes::Bytes;

/// The page: every address that is no other file.
const PAGE: &str = "/index.html";
/// Where the build puts the files that the page loads. No page has an address below it.
const ASSETS: &str = "/assets/";
/// The most of a bundle: files, directories below each other, and bytes. The memory of the unit holds it all.
const FILES_MAX: usize = 256;
const DEPTH_MAX: usize = 4;
const BYTES_MAX: u64 = 8 << 20;

/// `O_NOFOLLOW` and `O_NONBLOCK`: a link is refused also when it took the place of a file after the listing, and a pipe does not hold the
/// start.
#[allow(clippy::cast_possible_wrap)] // the flags are small constants
const OPEN_FLAGS: i32 =
    (rustix::fs::OFlags::NOFOLLOW.bits() | rustix::fs::OFlags::NONBLOCK.bits()) as i32;

/// A file as it is sent.
#[derive(Clone, Debug)]
pub(crate) struct File {
    pub body: Bytes,
    pub content_type: &'static str,
    /// The name holds the hash of the content, so whoever has the file never needs to ask again.
    pub hashed: bool,
}

/// The bundle, by the path of the address.
pub(crate) struct Bundle {
    files: HashMap<String, File>,
    page: File,
}

/// The media type of a file, by its extension: the whole list of what a bundle may hold. A page is `index.html` and no other.
fn kind_of(name: &str) -> Option<&'static str> {
    Some(match name.rsplit_once('.')?.1 {
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => return None,
    })
}

/// Whether a name ends in the hash of the content: `<name>-<16 hexadecimal digits or more>.<extension>`, as the build of the pages
/// writes it.
fn is_hashed(name: &str) -> bool {
    name.rsplit_once('.')
        .and_then(|(stem, _)| stem.rsplit_once('-'))
        .is_some_and(|(_, h)| {
            h.len() >= 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// A name that is the same in a path of an address and on the disk: nothing in it is escaped, and it does not begin with a dot.
fn is_plain(name: &str) -> bool {
    !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl Bundle {
    /// Reads the bundle of a directory.
    ///
    /// # Errors
    ///
    /// What the module text says; the error names the file.
    pub(crate) fn load(dir: &Path) -> anyhow::Result<Self> {
        let mut files = HashMap::new();
        let mut left = BYTES_MAX;
        read_dir(dir, "", 0, &mut files, &mut left)?;
        let page = files
            .remove(PAGE)
            .with_context(|| format!("{}: no index.html", dir.display()))?;
        Ok(Self { files, page })
    }

    /// The file of a path, or the page. `None` below [`ASSETS`] for what is not there: a page of an older bundle asks for its script by
    /// a name that is gone, and with the page in the place of the script the browser would say nothing that helps.
    pub(crate) fn get(&self, path: &str) -> Option<&File> {
        self.files
            .get(path)
            .or_else(|| (!path.starts_with(ASSETS)).then_some(&self.page))
    }
}

fn read_dir(
    dir: &Path,
    prefix: &str,
    depth: usize,
    files: &mut HashMap<String, File>,
    left: &mut u64,
) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| dir.display().to_string())? {
        let entry = entry.with_context(|| dir.display().to_string())?;
        let at = entry.path();
        let Some(name) = entry
            .file_name()
            .to_str()
            .filter(|n| is_plain(n))
            .map(str::to_owned)
        else {
            bail!("{}: not a name of a bundle", at.display());
        };
        let path = format!("{prefix}/{name}");
        // The type of the entry itself: a link is a link here, wherever it points.
        let kind = entry
            .file_type()
            .with_context(|| at.display().to_string())?;
        if kind.is_dir() {
            if depth + 1 >= DEPTH_MAX {
                bail!("{}: too deep", at.display());
            }
            read_dir(&at, &path, depth + 1, files, left)?;
            continue;
        }
        if !kind.is_file() {
            bail!("{}: neither a file nor a directory", at.display());
        }
        let content_type = if path == PAGE {
            "text/html; charset=utf-8"
        } else {
            kind_of(&name).with_context(|| format!("{}: not a type of a bundle", at.display()))?
        };
        if files.len() >= FILES_MAX {
            bail!("{}: more than {FILES_MAX} files", dir.display());
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_FLAGS)
            .open(&at)
            .with_context(|| at.display().to_string())?;
        let mut body = Vec::new();
        // One byte more than is left says that the limit is passed.
        file.take(*left + 1)
            .read_to_end(&mut body)
            .with_context(|| at.display().to_string())?;
        *left = left
            .checked_sub(body.len() as u64)
            .with_context(|| format!("{}: more than {BYTES_MAX} bytes", dir.display()))?;
        let hashed = path != PAGE && is_hashed(&name);
        files.insert(
            path,
            File {
                body: Bytes::from(body),
                content_type,
                hashed,
            },
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("index.html"), "<!doctype html>").unwrap();
        fs::create_dir(d.path().join("assets")).unwrap();
        fs::write(d.path().join("assets/console-0123456789abcdef.js"), "1").unwrap();
        fs::write(d.path().join("licences.txt"), "MIT").unwrap();
        d
    }

    fn refused(d: &tempfile::TempDir) -> String {
        format!(
            "{:#}",
            Bundle::load(d.path()).err().expect("the bundle was taken")
        )
    }

    #[test]
    fn a_path_is_a_file_of_the_table_or_the_page() {
        let d = dir();
        let b = Bundle::load(d.path()).unwrap();
        let js = b.get("/assets/console-0123456789abcdef.js").unwrap();
        assert_eq!(
            (js.content_type, js.hashed, &js.body[..]),
            ("text/javascript; charset=utf-8", true, &b"1"[..])
        );
        let txt = b.get("/licences.txt").unwrap();
        assert_eq!(
            (txt.content_type, txt.hashed),
            ("text/plain; charset=utf-8", false)
        );
        for path in [
            "/",
            "/index.html",
            "/callback",
            "/people/workforce%2Fbob",
            "/assets",
            "//licences.txt",
            "/../../etc/passwd",
            "licences.txt",
            "*",
        ] {
            let f = b.get(path).unwrap();
            assert_eq!(
                (f.content_type, f.hashed, &f.body[..]),
                ("text/html; charset=utf-8", false, &b"<!doctype html>"[..]),
                "{path}"
            );
        }
        for path in [
            "/assets/console-fedcba9876543210.js",
            "/assets/",
            "/assets/../licences.txt",
            "/assets/%2e%2e/licences.txt",
            "/assets//console-0123456789abcdef.js",
        ] {
            assert!(b.get(path).is_none(), "{path}");
        }
    }

    #[test]
    fn a_link_stops_the_start() {
        let out = tempfile::tempdir().unwrap();
        fs::write(out.path().join("a.txt"), "secret").unwrap();
        for (to, at) in [
            (out.path().join("a.txt"), "b.txt"),
            (out.path().to_path_buf(), "more"),
            ("licences.txt".into(), "assets/c.txt"),
            ("nowhere".into(), "d.txt"),
        ] {
            let d = dir();
            symlink(to, d.path().join(at)).unwrap();
            assert!(
                refused(&d).contains("neither a file nor a directory"),
                "{at}"
            );
        }
        let d = dir();
        fs::remove_file(d.path().join("index.html")).unwrap();
        symlink("licences.txt", d.path().join("index.html")).unwrap();
        assert!(refused(&d).contains("neither"));
    }

    #[test]
    fn what_is_no_bundle_stops_the_start() {
        let d = dir();
        fs::remove_file(d.path().join("index.html")).unwrap();
        assert!(refused(&d).contains("no index.html"));
        assert!(Bundle::load(Path::new("/nowhere/at/all")).is_err());
        for (name, why) in [
            ("console.js.map", "not a type"),
            ("other.html", "not a type"),
            ("assets/index.html", "not a type"),
            ("noextension", "not a type"),
            (".hidden.txt", "not a name"),
            ("a b.txt", "not a name"),
            ("a%2fb.txt", "not a name"),
        ] {
            let d = dir();
            fs::write(d.path().join(name), "x").unwrap();
            assert!(refused(&d).contains(why), "{name}");
        }
        let d = dir();
        fs::create_dir_all(d.path().join("a/b/c/d")).unwrap();
        assert!(refused(&d).contains("too deep"));
        let d = dir();
        fs::write(
            d.path().join("big.txt"),
            vec![b'x'; usize::try_from(BYTES_MAX).unwrap()],
        )
        .unwrap();
        assert!(refused(&d).contains("bytes"));
        let d = dir();
        for i in 0..FILES_MAX {
            fs::write(d.path().join(format!("{i}.txt")), "x").unwrap();
        }
        assert!(refused(&d).contains("files"));
    }

    #[test]
    fn only_a_name_with_a_hash_is_kept_for_ever() {
        for (name, want) in [
            ("console-0123456789abcdef.js", true),
            ("icon-light-0123456789abcdef.svg", true),
            ("console-0123456789abcde.js", false),
            ("console-0123456789ABCDEF.js", false),
            ("console-third-party-lic.txt", false),
            ("0123456789abcdef.js", false),
            ("console.js", false),
        ] {
            assert_eq!(is_hashed(name), want, "{name}");
        }
    }
}

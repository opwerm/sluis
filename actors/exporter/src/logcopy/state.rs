//! `log-copy.json` in exporter@'s state directory: what the copy of the audit log has sent. With `log-copy.sending`,
//! the [`Journal`] of the copy under way, it is all the copy knows of the destination, which it never lists or reads. An
//! object that is at the destination and in neither is not the copy's, so a state that is lost stops the copy there. The
//! journal also keeps the stop: until `log-copy.json` is removed, nothing more is sent.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::backup::state::{read, replace};

const STATE: &str = "log-copy.json";
const TEMPORARY: &str = "log-copy.json.tmp";
const SENDING: &str = "log-copy.sending";
const SENDING_TEMPORARY: &str = "log-copy.sending.tmp";
/// The form of the state whose copy records every object before it sends it. A file without it is of an earlier release.
pub const VERSION: u32 = 1;

/// A size of a log and its root, in lower-case hexadecimal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Point {
    pub size: u64,
    pub root: String,
}

/// What is known of one log.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// The origin line of its checkpoints.
    pub origin: String,
    /// The last checkpoint that was copied whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copied: Option<Point>,
    /// The checkpoint a copy is sending towards, written **before** the first object of it is sent: a log that no longer
    /// leads through it has forked, even if the copy never finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Point>,
}

/// `log-copy.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// [`VERSION`]; 0 when the file is of an earlier release.
    #[serde(default)]
    pub version: u32,
    /// The state came from an earlier release, which saved the paths of `sent` only now and then: a segment or
    /// quarantine object that is at the destination counts as sent, until a copy is complete.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub adopt_beside: bool,
    /// By log id.
    #[serde(default)]
    pub logs: BTreeMap<String, Cursor>,
    /// The paths of the segments and quarantine objects that were sent.
    #[serde(default)]
    pub sent: BTreeSet<String>,
    /// When the last copy that left nothing behind ended, in seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<u64>,
}

/// The state; the default when there is no file yet.
///
/// # Errors
///
/// The file cannot be read or is not the copy's. No copy is made then: it would forget what tells a fork.
pub fn load(dir: &Path) -> io::Result<State> {
    match read(&dir.join(STATE))? {
        None => Ok(State {
            version: VERSION,
            ..State::default()
        }),
        Some(text) => serde_json::from_slice(&text)
            .map_err(|_| io::Error::other("log-copy.json is not the copy's")),
    }
}

/// Replaces the state.
///
/// # Errors
///
/// The file cannot be written.
pub fn save(dir: &Path, state: &State) -> io::Result<()> {
    replace(dir, STATE, TEMPORARY, &serde_json::to_vec(state)?)
}

/// Whether there is a state.
///
/// # Errors
///
/// The folder cannot be read.
pub fn exists(dir: &Path) -> io::Result<bool> {
    dir.join(STATE).try_exists()
}

/// A line of the journal that starts with it is not a path: it says that the copy stopped, why and at which object.
const STOP: char = '!';

/// The paths of the objects that the copy under way began to send, one to a line, each written and synced **before** its
/// object goes. It is what tells an object of this copy, sent and not recorded, from one that something else put there.
pub struct Journal {
    dir: std::path::PathBuf,
    paths: HashSet<String>,
    file: File,
}

impl Journal {
    /// The journal of the copy that did not finish, or an empty one. Without `log-copy.json`, which is saved before the
    /// first object of any copy goes, a journal is a leftover of a state that was removed, and is dropped.
    ///
    /// # Errors
    ///
    /// The file cannot be read or written.
    pub fn open(dir: &Path) -> io::Result<Self> {
        if !exists(dir)? {
            Self::clear(dir)?;
        }
        let text = read(&dir.join(SENDING))?.unwrap_or_default();
        let text = String::from_utf8_lossy(&text);
        // A line that was not ended was not synced before a send, so its object did not go.
        let paths = text
            .split_inclusive('\n')
            .filter_map(|l| l.strip_suffix('\n'))
            .map(str::to_owned)
            .collect();
        Self::write(dir, paths)
    }

    fn write(dir: &Path, paths: HashSet<String>) -> io::Result<Self> {
        let text: String = paths.iter().flat_map(|p| [p.as_str(), "\n"]).collect();
        replace(dir, SENDING, SENDING_TEMPORARY, text.as_bytes())?;
        let file = OpenOptions::new()
            .append(true)
            .mode(0o600)
            .open(dir.join(SENDING))?;
        Ok(Self {
            dir: dir.to_owned(),
            paths,
            file,
        })
    }

    /// Records the paths, and says whether any of them is new.
    ///
    /// # Errors
    ///
    /// The file cannot be written.
    pub fn add(&mut self, paths: impl IntoIterator<Item = String>) -> io::Result<bool> {
        let mut text = String::new();
        for p in paths {
            if !self.paths.contains(&p) {
                text.push_str(&p);
                text.push('\n');
                self.paths.insert(p);
            }
        }
        if text.is_empty() {
            return Ok(false);
        }
        self.file.write_all(text.as_bytes())?;
        self.file.sync_data()?;
        Ok(true)
    }

    /// Records that the copy stopped at `object`. The line stays as long as the journal does.
    ///
    /// # Errors
    ///
    /// The file cannot be written.
    pub fn stop(&mut self, why: &str, object: &str) -> io::Result<()> {
        self.add([format!("{STOP}{why} {object}")]).map(|_| ())
    }

    /// Why the copy stopped and at which object, when it did.
    #[must_use]
    pub fn stopped(&self) -> Option<(&str, &str)> {
        let line = self.paths.iter().find_map(|p| p.strip_prefix(STOP))?;
        Some(line.split_once(' ').unwrap_or((line, "")))
    }

    /// Makes every later append fail.
    #[cfg(test)]
    pub(crate) fn unwritable(&mut self) {
        self.file = File::open(self.dir.join(SENDING)).expect("the journal");
    }

    /// Takes a path out again: the destination said that this copy did not put its object there.
    ///
    /// # Errors
    ///
    /// The file cannot be written.
    pub fn forget(&mut self, path: &str) -> io::Result<()> {
        let mut paths = std::mem::take(&mut self.paths);
        paths.remove(path);
        *self = Self::write(&self.dir, paths)?;
        Ok(())
    }

    /// Removes the journal: `log-copy.json` records all of it.
    ///
    /// # Errors
    ///
    /// The file cannot be removed.
    pub fn clear(dir: &Path) -> io::Result<()> {
        match std::fs::remove_file(dir.join(SENDING)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

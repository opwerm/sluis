//! The job's files in `--state-dir`: `job-state.json`, what the job must not forget, and `work/`, what a run holds while it
//! runs. No kind of the store holds either.
//!
//! The job never lists or reads the destination (REQ-BACKUP-052), so `job-state.json` is all it knows of earlier runs:
//!
//! - `pending`: an archive whose end is not announced yet. It is written **before** the create, so that a run that dies
//!   anywhere after it is finished by the next one. Until the destination has said that it holds the archive
//!   (`stored`), the sealed file [`ARCHIVE`] stays in `work/` and is sent again under the same name.
//! - `last`: the last archive that was stored, which says when the next one is due. A state that is lost costs one
//!   archive more.
//!
//! The file is replaced whole: a temporary file, synced, renamed, and the directory synced.
//!
//! `sluis` (`cli/sluis/evidencebackup.go`) and `deploy/boards/boards.sh` read `last` and `pending.path` too. The form is pinned
//! by `tests/testdata/exporter/job-state.json`, which a test here and one of the CLI read.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const STATE: &str = "job-state.json";
const TEMPORARY: &str = "job-state.json.tmp";
const WORK: &str = "work";
/// The sealed archive in `work/`.
pub const ARCHIVE: &str = "archive";

/// What `backup.completed` says of an archive.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The id of the archive.
    pub id: String,
    /// The path of the object at the destination.
    pub path: String,
    pub started_at: u64,
    pub ended_at: u64,
    pub bytes: u64,
    /// The SHA-384 of the archive, in lower-case hexadecimal.
    pub sha384: String,
    /// The items of each kind, by the name of the kind.
    pub kinds: Vec<(String, u64)>,
    /// The names of the recipients, as the archive's header has them: the labels of the pairs.
    pub recipients: Vec<String>,
    /// The destination said that it holds the archive: only the fact is left to say.
    #[serde(default)]
    pub stored: bool,
}

/// The last archive that was stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Last {
    /// When its run began, in seconds since the epoch.
    pub at: u64,
    /// The path of the object at the destination.
    pub path: String,
}

/// `job-state.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Record>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<Last>,
}

/// The directory of the job.
#[derive(Clone, Debug)]
pub struct Dir(PathBuf);

impl Dir {
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self(state_dir)
    }

    /// The state; the default when there is no file yet.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or is not the job's. A run does not start then: it could forget an archive that is not
    /// announced.
    pub fn load(&self) -> io::Result<State> {
        let Some(text) = read(&self.0.join(STATE))? else {
            return Ok(State::default());
        };
        serde_json::from_slice(&text)
            .map_err(|_| io::Error::other("job-state.json is not the job's"))
    }

    /// Replaces the state.
    ///
    /// # Errors
    ///
    /// The file cannot be written.
    pub fn save(&self, state: &State) -> io::Result<()> {
        replace(&self.0, STATE, TEMPORARY, &serde_json::to_vec(state)?)
    }

    /// Removes what a run that did not end left: every file of `work/` and a half-written state. The one file that is
    /// kept is the [`ARCHIVE`] of a pending archive that is not stored yet: it is still to be sent. It is kept too when
    /// the state cannot be read.
    ///
    /// # Errors
    ///
    /// The directory cannot be made or read, or a leftover cannot be removed.
    pub fn clean(&self) -> io::Result<()> {
        let work = self.0.join(WORK);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&work)?;
        let sending = self
            .load()
            .map_or(true, |s| s.pending.is_some_and(|p| !p.stored));
        for entry in std::fs::read_dir(&work)? {
            let entry = entry?;
            if !(sending && entry.file_name() == ARCHIVE) {
                std::fs::remove_file(entry.path())?;
            }
        }
        match std::fs::remove_file(self.0.join(TEMPORARY)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// A new file of a run, read and written, for this user alone.
    ///
    /// # Errors
    ///
    /// The file cannot be made.
    pub fn work(&self, name: &str) -> io::Result<File> {
        private(&self.0.join(WORK).join(name))
    }

    /// The bytes of the sealed [`ARCHIVE`].
    ///
    /// # Errors
    ///
    /// The file is not there, or cannot be read.
    pub fn archive(&self) -> io::Result<Vec<u8>> {
        std::fs::read(self.0.join(WORK).join(ARCHIVE))
    }

    /// Makes the names in `work/` durable.
    ///
    /// # Errors
    ///
    /// The directory cannot be synced.
    pub fn sync_work(&self) -> io::Result<()> {
        File::open(self.0.join(WORK))?.sync_all()
    }
}

/// The bytes of a state file, or `None` when there is none.
pub(crate) fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut text = Vec::new();
    match File::open(path) {
        Ok(mut f) => f.read_to_end(&mut text)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(Some(text))
}

/// Replaces `dir/name` whole: the temporary file, synced, renamed, and the directory synced.
pub(crate) fn replace(dir: &Path, name: &str, temporary: &str, data: &[u8]) -> io::Result<()> {
    let tmp = dir.join(temporary);
    let mut f = private(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, dir.join(name))?;
    File::open(dir)?.sync_all()
}

fn private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sluis` and `boards-key-check` read this file by its field names, and the Go test of the CLI reads the same test file.
    #[test]
    fn the_state_file_keeps_the_form_that_its_other_readers_read() {
        let text = include_str!("../../../../tests/testdata/exporter/job-state.json");
        let state: State = serde_json::from_str(text).expect("the test file is a state");
        assert!(state.pending.is_some() && state.last.is_some());
        assert_eq!(
            serde_json::to_string(&state).expect("a state is written"),
            text.trim_end()
        );
    }
}

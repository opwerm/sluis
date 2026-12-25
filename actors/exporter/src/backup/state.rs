//! The job's files in `--state-dir`: `job-state.json`, what the job must not forget, and `work/`, what a run holds while it
//! runs. No kind of the store holds either.
//!
//! `job-state.json` says two things that the destination cannot:
//!
//! - `pending`: an archive whose end is not announced yet. It is written **before** the create, so that a run that dies
//!   between the create and the audit fact is finished by the next one: the object is compared, and the fact says what is
//!   there. It never says that a run succeeded.
//! - `rejected`: paths that never count as a backup: an object whose digest was not the archive's (the port has no
//!   delete, so it stays), and the path of a run that was said to have failed with no object there, which a driver may
//!   still store.
//!
//! The file is replaced whole: a temporary file, synced, renamed, and the directory synced.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const STATE: &str = "job-state.json";
const TEMPORARY: &str = "job-state.json.tmp";
const WORK: &str = "work";

/// The most rejected objects that are remembered; the newest are kept.
const REJECTED_MAX: usize = 1000;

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
    /// The thumbprints of the recipients.
    pub recipients: Vec<String>,
}

/// `job-state.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Record>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<String>,
}

impl State {
    /// Remembers that the object at `path` is not a backup.
    pub fn reject(&mut self, path: &str) {
        self.rejected.push(path.to_owned());
        let extra = self.rejected.len().saturating_sub(REJECTED_MAX);
        self.rejected.drain(..extra);
    }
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
        let mut text = Vec::new();
        match File::open(self.0.join(STATE)) {
            Ok(mut f) => f.read_to_end(&mut text)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => return Err(e),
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
        let tmp = self.0.join(TEMPORARY);
        let mut f = private(&tmp)?;
        f.write_all(&serde_json::to_vec(state)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, self.0.join(STATE))?;
        File::open(&self.0)?.sync_all()
    }

    /// Removes what a run that did not end left: every file of `work/` and a half-written state. The job's files are
    /// unnamed once a run is over, so whatever is there is a leftover.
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
        for entry in std::fs::read_dir(&work)? {
            std::fs::remove_file(entry?.path())?;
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

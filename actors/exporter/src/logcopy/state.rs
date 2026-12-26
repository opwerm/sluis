//! `log-copy.json` in exporter@'s state directory: what the copy of the audit log has sent. It is all the copy knows of
//! the destination, which it never lists or reads. A state that is lost costs sending everything again.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::backup::state::{read, replace};

const STATE: &str = "log-copy.json";
const TEMPORARY: &str = "log-copy.json.tmp";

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
        None => Ok(State::default()),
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

//! `indexer`: the audit search index's only writer (ADR 0028, "Search and the index").
//!
//! It follows each audit log of its boundary by signed checkpoint, indexes only the entries a verified
//! checkpoint covers, and writes them to the index through the `index` port. See [`follow`] for the
//! pass, [`note`] and [`merkle`] for what it verifies, and [`entry`] for what the writer made: all three are the log kit,
//! `sluis-log`, and [`row`] makes the index's row of a record.

pub mod columns;
pub mod config;
pub mod follow;
pub mod ports;
pub mod row;
pub mod run;

pub use sluis_log::{entry, merkle, note};

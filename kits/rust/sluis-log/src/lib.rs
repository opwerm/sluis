//! An audit log as its writer makes it (ADR 0029, "Tiled log"), for whoever reads one: [`note`] is the signed checkpoint,
//! [`merkle`] the tree, [`entry`] the entry bundles and the records in them, and [`copy`] the check of a downloaded copy.
//!
//! The kit reads and verifies. It opens no record and calls no service.

pub mod copy;
pub mod entry;
pub mod merkle;
pub mod note;

/// A seeded generator for the property tests: a fixed seed makes a failure repeatable.
#[cfg(test)]
mod testrng;

//! store@'s part of the signed config (ADR 0005, "Configuration loading"; ADR 0066).
//!
//! The state block reads, verifies, types and swaps the documents (atoom 0032). store@ keeps what is sluis's: the rules of a set
//! ([`rules`], the block's config-set hook, with [`slotplan`], the step-up rule of `stepup` and the KV names of `kvnames`), the offline check that
//! `sluis config check` runs ([`offline`]) and `sluis config explain` ([`explain`]).

pub mod explain;
mod kvnames;
pub mod offline;
pub mod rules;
pub mod slotplan;
mod stepup;

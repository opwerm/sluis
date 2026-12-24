//! `kv`: versioned static secrets in stores that no tenant owns (ADR 0047, 0081, 0085).
//!
//! Every call goes the same way, and each step has to say yes:
//!
//! 1. **The token.** The caller of the socket is `entry`; who asks is the bearer of an access token of this boundary for the
//!    audience `kv`. The actor checks it against the token keys that store@ holds, without those that are revoked ([`token`]).
//! 2. **policy.** It decides on the store, the path and the action, and its allow comes with a sealed grant that names the store.
//! 3. **key@.** It seals and opens under the store's own data key, and only with a grant that names that store: a second check
//!    that does not depend on the first.
//! 4. **The audit record.** A call that policy allowed has a durable record before its answer leaves, whatever the answer is.
//!    A refusal is recorded as far as that is possible.
//!
//! No value, no name inside a value and no length of one is in a log line, an error or a record.

pub mod audit;
pub mod config;
pub mod json;
pub mod names;
pub mod page;
pub mod ports;
pub mod run;
pub mod secrets;
pub mod service;
pub mod table;
pub mod token;

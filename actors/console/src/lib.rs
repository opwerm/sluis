//! `console`: the operator API of the small console (ADR 0111, ADR 0027), `sluis.console.v2alpha1`.
//!
//! `entry` serves the console's host: the files of the pages, and the API under `/api/`, which it passes on to this actor. No page
//! and no HTML comes from here (REQ-UX-033).
//!
//! The console decides nothing about a person. For each call it
//!
//! 1. refuses what no page of its own host sent ([`checks`]);
//! 2. hands the browser's cookie to `session` and gets a token of the operator, for minutes, or who the operator is ([`owner`]);
//! 3. calls `session` with that token, and `session` and `policy` decide;
//! 4. gives the answer in the words of the contract ([`people`]), or one of its few reasons ([`refuse`]).
//!
//! It keeps nothing between two calls but the declaration of its own client, for seconds ([`config`]). A token is in no log, no
//! error, no answer and no cache.

pub mod checks;
pub mod config;
pub mod owner;
pub mod people;
pub mod refuse;
pub mod run;
pub mod service;
pub mod signin;

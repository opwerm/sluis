//! `entry`: the only actor that speaks HTTP to the outside (ADR 0002 "Work actors", ADR 0003
//! "Listeners").
//!
//! A forwarder (the edge connector, or the harness's reverse proxy) ends TLS and passes each
//! request to `entry`'s Unix socket. Behind a declared edge the connector has a socket of its own,
//! which serves only the routes that may be reached from the internet (`routes.rs`, ADR 0061). `entry` parses it against the closed parameter lists of the
//! contracts, refuses anything unknown with one fixed answer per status, and calls the actor that
//! owns the step through its typed client: `session` for `/authorize`, `/callback` and the code and
//! refresh grants of `/token`, `exchange` for the token-exchange grant (PLAN.md D-10), `kv` for the calls of `KvService`
//! (ADR 0081) and `session` for those of `SessionsService` (ADR 0098) and `PersonsService` (ADR 0099). It serves the
//! discovery document and the key set from the kinds `Boundary` and `SigningRing` (D-7). The audit front
//! (`--front audit`, ADR 0028) is the same executable with one route, the reader's `Search`. The console front (`--front console`,
//! ADR 0111) serves the files of the console's pages from memory, and its API, which `console` answers.
//!
//! `entry` holds no key, no secret and no state beyond a few seconds of public documents, makes no
//! outbound connection but to the sockets of the actors the call graph allows, and sets no cookie. The one state it writes is
//! the token bucket of a limit (ADR 0036, `limit.rs`): a count and a time under a keyed hash, never an address.

mod audit;
mod bundle;
mod console;
mod discovery;
mod handler;
mod headers;
mod ids;
mod known;
mod kv;
mod limit;
mod pages;
mod params;
mod refusals;
mod refuse;
mod routes;
mod search;
mod serve;
mod sessions;

pub use routes::Front;
#[cfg(feature = "test-identities")]
pub use serve::serve_with;
pub use serve::{Config, Outside, Sockets, check_console, serve};

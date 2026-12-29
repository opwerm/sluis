//! policy: the decision point (ADR 0007).
//!
//! It evaluates the reviewed Cedar policy against the schema of sluis, and for an allow has key@
//! seal a grant for the asker. It holds no key and no data of its own, writes no kind and has no
//! network. The caller is known from the transport only.
//!
//! - [`engine`] compiles the four layers into one checked Cedar set and evaluates a request.
//! - [`decide`] turns the facts of an asker into a Cedar request and finds a person's grant names.
//! - [`kv`] turns the store and the path of a KV action into the entities a rule can name.
//! - [`program`] decides on the keys of a program, for the workloads that the configuration lists.
//! - [`mint`] decides whether a program may have a short-lived key for a target.
//! - [`grant`] and [`service`] make the grant, have it sealed, audit the decision and answer.
//! - [`stack`] runs the build and each evaluation of Cedar on a thread with a stack of its own.
//! - [`source`] reads the config kinds through store@ and reloads them; [`run`] is the command line.
pub mod audit;
pub mod decide;
pub mod engine;
pub mod grant;
pub mod kv;
pub mod mint;
pub mod node_root;
pub mod program;
pub mod run;
pub mod schema;
pub mod service;
pub mod source;
pub mod stack;
pub mod vocab;

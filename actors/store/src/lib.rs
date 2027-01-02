//! store@: the only holder of storage credentials (ADR 0005), and the host of atoom's state block (ADR 0066).
//!
//! It starts one instance of the block for its boundary over the four bindings of the bootstrap file, plugs sluis's rules into
//! the block's hooks ([`host`]), and serves the block's `atoom.state.v1alpha1.StateService` and, until step S6 of ADR 0066,
//! `sluis.store.v2alpha1.StoreService` mapped onto it ([`bridge`]). It never seals or opens a value.
//!
//! [`restore`] is the other command of the binary: it runs once, with store@ stopped.

pub mod against;
pub mod audit;
pub mod bootstrap;
pub mod bridge;
pub mod config;
pub mod grant;
pub mod host;
pub mod install;
pub mod maintenance;
pub mod messages;
pub mod owner;
pub mod restore;
pub mod run;
pub mod yaml;

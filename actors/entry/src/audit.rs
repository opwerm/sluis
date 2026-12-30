//! The audit of every request (ADR 0028 "Four pieces"; 0030 "The class mapping").
//!
//! One record per request, answered or refused, through the emitter of the kit; past a rate, refusals of the console front that no limit
//! has admitted share one ([`crate::refusals`]). The record names
//! the route, the method class, the HTTP status and a closed reason. It never holds a path, a
//! query, a header, a cookie or a parameter value: those come from outside and `entry` does not
//! repeat them. The correlation id of the request is in `metadata.correlation_uid`.
//!
//! `entry` has no credential or administrative change to record, so it uses the non-blocking
//! `emit`: the transport has accepted the record when the answer leaves. A failed emit is logged
//! with its Connect code and does not turn an answer into a refusal; the spool is the durable
//! buffer, and a down spool is an alarm, not a reason to stop the edge.

use std::time::Duration;

use serde_json::{Map, Value};
use sluis_audit::{Action, Config, Emitter, Event, Status};

/// OCSF class 6003, API Activity.
const API_ACTIVITY: u32 = 6003;

/// What the audit record says about a request.
pub(crate) struct Request<'a> {
    /// `src_endpoint.name`: the peer on the socket, by its registry name (the forwarder, or `unknown`). Never an address.
    pub caller: &'a str,
    pub route: &'a str,
    pub method: &'a http::Method,
    pub status: u16,
    /// Empty when the request was answered.
    pub reason: &'a str,
    /// `grant_type` of a token request, when it is one of the closed list; otherwise empty.
    pub grant: &'a str,
    /// The number of parameters of an authorization request that were read and ignored; never their names.
    pub ignored: Option<usize>,
    /// The record is of this many refusals of one kind, which had none of their own in a window of this length ([`crate::refusals`]).
    pub more: Option<(u64, Duration)>,
    pub correlation: &'a str,
}

pub(crate) struct Auditor {
    emitter: Emitter,
}

impl Auditor {
    pub(crate) fn new(cfg: Config) -> anyhow::Result<Self> {
        let emitter =
            Emitter::new(cfg).map_err(|e| anyhow::anyhow!("audit emitter: {}", e.code.as_str()))?;
        Ok(Self { emitter })
    }

    pub(crate) async fn request(&self, r: Request<'_>) {
        let (activity_id, activity_name) =
            if r.method == http::Method::GET || r.method == http::Method::HEAD {
                (2, "") // Read
            } else if r.method == http::Method::POST {
                (1, "") // Create
            } else {
                (99, "Other")
            };
        let mut sluis = Map::new();
        sluis.insert("route".into(), Value::from(r.route));
        sluis.insert("http_status".into(), Value::from(r.status));
        if !r.grant.is_empty() {
            sluis.insert("grant_type".into(), Value::from(r.grant));
        }
        if let Some(n) = r.ignored {
            sluis.insert("ignored_parameters".into(), Value::from(n));
        }
        if let Some((n, window)) = r.more {
            sluis.insert("suppressed".into(), Value::from(n));
            sluis.insert("window_s".into(), Value::from(window.as_secs()));
        }
        let ev = Event {
            action: Action {
                name: format!("entry.{}", r.route),
                class_uid: API_ACTIVITY,
                activity_id,
                activity_name: activity_name.into(),
            },
            status: if r.status < 400 {
                Status::Success
            } else {
                Status::Failure
            },
            status_code: r.reason.into(),
            caller: r.caller.into(),
            // The route is the operation: a closed word of the route table, never a path, a query or a parameter value.
            operation: r.route.into(),
            product_object: sluis,
            correlation_id: Some(r.correlation.into()),
            ..Event::default()
        };
        if let Err(e) = self.emitter.emit(ev).await {
            tracing::warn!(code = e.code.as_str(), route = r.route, "audit emit failed");
        }
    }
}

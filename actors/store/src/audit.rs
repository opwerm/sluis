//! What store@ tells the audit log: `store.start` and every refusal.
//!
//! store@ does not audit writes: the actor that owns a write audits its own action. An emit that
//! fails never fails the call. The facts go through the trait [`AuditSink`]; [`EmitterSink`] is the
//! real one, over the emitter of `sluis-audit`, and the tests use a recording sink.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// One fact for the audit log. A field value is a closed word or a name of the registry; never a
/// value of an item and never an id (an id can be a keyed hash).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    /// `metadata.event_code`: `store.start`, `store.refused`, `store.reload` or `store.reload.refused`.
    pub action: &'static str,
    /// A refusal is a failure; a start is a success.
    pub failure: bool,
    /// The closed reason of a refusal (`status_code`); empty on success.
    pub reason: String,
    /// `unmapped.sluis` fields, in order.
    pub fields: Vec<(&'static str, String)>,
    /// The config documents in force that a start or a reload names (`unmapped.sluis.documents`): for each kind,
    /// its `seq` and the SHA-384 of its payload. One object with a member for each kind, not a string joined from
    /// them, because a record string holds 1024 bytes and a set of documents does not. There is one document of a
    /// kind, so the object has at most as many members as there are config kinds. Empty for every other fact.
    pub documents: Vec<atoom_blocks_state::hooks::Loaded>,
    /// `metadata.correlation_uid`: the correlation id of the call being served, when there is one.
    pub correlation_id: Option<String>,
}

/// Where audit facts go.
pub trait AuditSink: Send + Sync + 'static {
    /// Emits without waiting for durability. An `Err` is logged and counted by the caller.
    fn emit(&self, event: AuditEvent) -> impl Future<Output = Result<(), String>> + Send;
}

/// How long an emit may hold up an answer, unless [`Auditor::with_timeout`] says otherwise.
const EMIT_TIMEOUT: Duration = Duration::from_millis(500);

/// A sink plus the count of facts it failed to take.
pub struct Auditor<A> {
    sink: A,
    failed: AtomicU64,
    timeout: Duration,
}

impl<A: AuditSink> Auditor<A> {
    #[must_use]
    pub fn new(sink: A) -> Self {
        Self {
            sink,
            failed: AtomicU64::new(0),
            timeout: EMIT_TIMEOUT,
        }
    }

    /// Holds an emit up for `timeout` instead of the default. A test of what an emit does (not of what happens when it
    /// is slow) sets it long: the default is a limit on what a caller waits for the audit log, and a process that the
    /// machine does not run for half a second would otherwise fail the test with a fact "lost".
    #[cfg(feature = "test-audit-timeout")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Emits a fact. A failed or slow emit is logged and counted, and the call still answers
    /// (ADR 0028: blocking emits are for credential changes, which store@ does not make).
    pub async fn emit(&self, event: AuditEvent) {
        let action = event.action;
        match tokio::time::timeout(self.timeout, self.sink.emit(event)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => self.failure(action, &e),
            Err(_) => self.failure(action, "timeout"),
        }
    }

    fn failure(&self, action: &str, why: &str) {
        let n = self.failed.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::error!(action, why, failed_total = n, "audit emit failed");
    }

    /// The facts that could not be emitted since start.
    #[must_use]
    pub fn failed(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }
}

/// OCSF's API Activity class (6003) for a refused call, and Application Lifecycle (6002) for the start and the
/// reloads (0030 "The class mapping"). Activity 99, Other, needs a name; Start is activity 3 and needs none.
const CLASS_API_ACTIVITY: u32 = 6003;
const CLASS_APPLICATION_LIFECYCLE: u32 = 6002;
const ACTIVITY_OTHER: u32 = 99;
const ACTIVITY_START: u32 = 3;

/// The emitter of `sluis-audit`, inside this process, over the emit socket of the audit transport.
pub struct EmitterSink(pub sluis_audit::Emitter);

impl EmitterSink {
    /// The OCSF event of a fact. Status is set explicitly: the library defaults to success.
    #[must_use]
    pub fn event(e: AuditEvent) -> sluis_audit::Event {
        let (class_uid, activity_id, name) = match e.action {
            "store.start" => (CLASS_APPLICATION_LIFECYCLE, ACTIVITY_START, ""),
            "store.reload" => (CLASS_APPLICATION_LIFECYCLE, ACTIVITY_OTHER, "Reload"),
            "store.reload.refused" => (CLASS_APPLICATION_LIFECYCLE, ACTIVITY_OTHER, "Refuse"),
            _ => (CLASS_API_ACTIVITY, ACTIVITY_OTHER, "Refuse"),
        };
        // A refused call is API Activity: its source is the caller the transport named (the fact says `unknown` when it could
        // not) and its operation is the verb, or `unknown` for a refusal before a verb is known (0030, "The OCSF attributes a
        // class requires").
        let (caller, operation) = if class_uid == CLASS_API_ACTIVITY {
            let field = |k: &str| {
                e.fields
                    .iter()
                    .find(|(n, v)| *n == k && !v.is_empty())
                    .map(|(_, v)| v.clone())
            };
            (
                field("caller").unwrap_or_else(|| "unknown".to_owned()),
                field("verb").unwrap_or_else(|| "unknown".to_owned()),
            )
        } else {
            (String::new(), String::new())
        };
        sluis_audit::Event {
            caller,
            operation,
            action: sluis_audit::Action {
                name: e.action.to_owned(),
                class_uid,
                activity_id,
                activity_name: name.to_owned(),
            },
            status: if e.failure {
                sluis_audit::Status::Failure
            } else {
                sluis_audit::Status::Success
            },
            status_code: e.reason,
            product_object: {
                let mut m: serde_json::Map<String, serde_json::Value> = e
                    .fields
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), serde_json::Value::String(v)))
                    .collect();
                if !e.documents.is_empty() {
                    m.insert("documents".to_owned(), documents_object(&e.documents));
                }
                m
            },
            correlation_id: e.correlation_id,
            // No Subject: a refusal names the calling actor in `unmapped.sluis`, never a person.
            // Tenant stays empty: the record belongs to the operator's own tenant (0029).
            ..sluis_audit::Event::default()
        }
    }
}

/// The documents of a fact as one object: `{"<Kind>": {"seq": n, "sha384": "<hex>"}}`. `seq` is a revision the process counts
/// from 1 (a config trusted by its source has no sequence number in its document), far below 2^53, so it is a JSON number the
/// record takes.
fn documents_object(documents: &[atoom_blocks_state::hooks::Loaded]) -> serde_json::Value {
    serde_json::Value::Object(
        documents
            .iter()
            .map(|d| {
                (
                    d.kind.clone(),
                    serde_json::json!({ "seq": d.seq, "sha384": d.sha384 }),
                )
            })
            .collect(),
    )
}

impl AuditSink for EmitterSink {
    /// Non-blocking: store@ makes no credential change, and blocking emits are for those (0028).
    async fn emit(&self, event: AuditEvent) -> Result<(), String> {
        self.0
            .emit(Self::event(event))
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn emitter() -> sluis_audit::Emitter {
        sluis_audit::Emitter::new(sluis_audit::Config {
            actor: "store".into(),
            boundary: "dev".into(),
            release: "0.0.0".into(),
            transport_socket: "/nonexistent/emit.sock".into(),
            key_socket: None,
            now: None,
        })
        .unwrap()
    }

    /// verifies: REQ-AUDIT-188
    #[tokio::test]
    async fn a_refusal_is_an_ocsf_record_the_emitter_accepts() {
        let ev = AuditEvent {
            action: "store.refused",
            failure: true,
            reason: "grant".into(),
            fields: vec![
                ("caller", "session".into()),
                ("kind", "Person".into()),
                ("verb", "create".into()),
                ("code", "permission_denied".into()),
            ],
            documents: Vec::new(),
            correlation_id: Some("req-1".into()),
        };
        let (bytes, uid) = emitter().record(EmitterSink::event(ev)).await.unwrap();
        let r: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(r["class_uid"], 6003);
        assert_eq!(r["activity_id"], 99);
        assert_eq!(r["activity_name"], "Refuse");
        assert_eq!(r["status_id"], 2, "a refusal is a failure, set explicitly");
        assert_eq!(r["status_code"], "grant");
        assert_eq!(r["metadata"]["event_code"], "store.refused");
        assert_eq!(r["metadata"]["correlation_uid"], "req-1");
        assert_eq!(r["metadata"]["uid"], uid);
        assert_eq!(r["actor"]["user"]["uid"], "store@dev");
        assert_eq!(r["unmapped"]["sluis"]["caller"], "session");
        assert_eq!(r["unmapped"]["sluis"]["verb"], "create");
        // API Activity of OCSF: the verb is the operation and the caller the transport named is the source.
        assert_eq!(r["api"], serde_json::json!({"operation": "create"}));
        assert_eq!(r["src_endpoint"], serde_json::json!({"name": "session"}));
        assert!(r.get("user").is_none(), "no person is named");
    }

    /// verifies: REQ-AUDIT-188
    #[tokio::test]
    async fn a_refusal_before_a_verb_or_for_a_peer_with_no_name_says_unknown() {
        let ev = AuditEvent {
            action: "store.refused",
            failure: true,
            reason: "rule".into(),
            fields: vec![
                ("caller", "unknown".into()),
                ("code", "permission_denied".into()),
            ],
            documents: Vec::new(),
            correlation_id: None,
        };
        let (bytes, _) = emitter().record(EmitterSink::event(ev)).await.unwrap();
        let r: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(r["api"]["operation"], "unknown");
        assert_eq!(r["src_endpoint"]["name"], "unknown");
    }

    #[tokio::test]
    async fn the_start_is_a_success_named_start() {
        let ev = AuditEvent {
            action: "store.start",
            failure: false,
            reason: String::new(),
            fields: vec![("boundary", "dev".into()), ("durable", "rqlite".into())],
            documents: Vec::new(),
            correlation_id: None,
        };
        let (bytes, _) = emitter().record(EmitterSink::event(ev)).await.unwrap();
        let r: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        // A start is Application Lifecycle / 3 Start, which names itself (0030 "The OCSF attributes a class requires").
        assert_eq!(
            (
                r["class_uid"].as_i64(),
                r["activity_id"].as_i64(),
                r["status_id"].as_i64()
            ),
            (Some(6002), Some(3), Some(1))
        );
        assert!(r.get("activity_name").is_none() && r.get("status_code").is_none());
        assert_eq!(r["application"], serde_json::json!({"name": "store"}));
        assert_eq!(r["metadata"]["profiles"], serde_json::json!(["host"]));
    }

    /// verifies: REQ-AUDIT-188
    #[tokio::test]
    async fn a_reload_and_a_refused_reload_are_application_lifecycle() {
        for (action, failure, reason, name, status, fields) in [
            (
                "store.reload",
                false,
                "",
                "Reload",
                1,
                vec![("boundary", "dev".to_owned())],
            ),
            (
                "store.reload.refused",
                true,
                "config",
                "Refuse",
                2,
                vec![("boundary", "dev".to_owned()), ("why", "a rule".to_owned())],
            ),
        ] {
            let ev = AuditEvent {
                action,
                failure,
                reason: reason.into(),
                fields,
                documents: Vec::new(),
                correlation_id: None,
            };
            let (bytes, _) = emitter().record(EmitterSink::event(ev)).await.unwrap();
            let r: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                (r["class_uid"].as_i64(), r["activity_id"].as_i64()),
                (Some(6002), Some(99)),
                "{action}"
            );
            assert_eq!(r["activity_name"], name);
            assert_eq!(r["status_id"], status);
            assert_eq!(r["application"]["name"], "store");
            assert_eq!(r["metadata"]["profiles"], serde_json::json!(["host"]));
        }
    }

    /// verifies: REQ-DATA-085
    ///
    /// A set has one document of each config kind, so the fact of a start or a reload names at most as many documents as
    /// there are config kinds. The fact for every kind at the largest seq, each with a full digest, is one record the
    /// emitter takes, and it fills less than half of the largest record: the registry can grow to more than twice its
    /// kinds before this fails, and then the fact must be split. The joined string it replaces was refused at 1024
    /// bytes, which ten documents already pass.
    #[tokio::test]
    async fn the_fact_naming_every_config_kind_is_one_record_the_emitter_takes() {
        let documents: Vec<atoom_blocks_state::hooks::Loaded> = sluis_registry::kinds()
            .iter()
            .filter(|k| k.class == sluis_registry::Class::Config)
            .map(|k| atoom_blocks_state::hooks::Loaded {
                kind: k.name.to_owned(),
                seq: (1 << 53) - 1,
                sha384: "f".repeat(96),
            })
            .collect();
        assert!(documents.len() >= 30, "{} kinds", documents.len());
        let ev = AuditEvent {
            action: "store.start",
            failure: false,
            reason: String::new(),
            fields: vec![("boundary", "dev".into())],
            documents: documents.clone(),
            correlation_id: None,
        };
        let (bytes, _) = emitter().record(EmitterSink::event(ev)).await.unwrap();
        assert!(
            bytes.len() < sluis_audit::RECORD_MAX / 2,
            "{} bytes for {} kinds",
            bytes.len(),
            documents.len()
        );
        let r: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let named = r["unmapped"]["sluis"]["documents"].as_object().unwrap();
        assert_eq!(named.len(), documents.len());
        assert_eq!(named["Boundary"]["seq"], (1u64 << 53) - 1);
        assert_eq!(named["Boundary"]["sha384"], "f".repeat(96));
    }
}

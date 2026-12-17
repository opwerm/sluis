#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! The declarations that `tools/gen/registry` writes from `docs/architecture/kinds.yaml` (ADR 0066, step S2): atoom's state block
//! starts with sluis's and audit's over `store/memory`, with a plain document for every config kind, and `Describe` lists every
//! kind of the registry once, declared by its owner. Nothing of store@ is in the way: this is the declaration the block accepts
//! before store@ hosts it (step S3).

mod config_support;

use std::collections::BTreeMap;

use atoom_blocks_state::atoom::state::v1alpha1::{
    Class, Declaration, DescribeRequest, PayloadForm, StateServiceClient,
};
use atoom_blocks_state::files::parse_declaration;
use atoom_blocks_state::hooks::{Allow, Call, Refusal, Rules, Verb};
use atoom_blocks_state::{Binding, ConfigBinding, Options, start};
use atoom_store_memory::MemoryEngine;
use config_support::put;
use futures::future::BoxFuture;
use sluis_registry::declaration::{AUDIT, CONFIG_DESCRIPTORS, SLUIS};

/// The header the test names its caller in, and the one caller the rules allow, for `Describe` only.
const CALLER_HEADER: &str = "x-declaration-test-caller";
const CALLER: &str = "describer";

/// The kinds that carry `owned_by: audit` in kinds.yaml, which audit declares (ADR 0066, Q4 A).
const AUDIT_KINDS: [&str; 4] = ["Meter", "AuditLog", "AuditWitnesses", "AuditCatalogue"];

/// The rules of the test: `Describe` by [`CALLER`], and nothing else.
struct DescribeOnly;

impl Rules for DescribeOnly {
    fn check<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<Allow, Refusal>> {
        Box::pin(async move {
            if call.verb == Verb::Describe && call.caller == CALLER {
                Ok(Allow::Any)
            } else {
                Err(Refusal::denied("declaration-test"))
            }
        })
    }
}

/// A declaration as the file holds it, with the descriptor set given to each kind that names a message, as a host does.
fn declaration(text: &str) -> Declaration {
    let mut d =
        parse_declaration(text.as_bytes()).expect("the declaration is the JSON atoom reads");
    for k in &mut d.kinds {
        if !k.message.is_empty() {
            k.message_descriptors = CONFIG_DESCRIPTORS.to_vec();
        }
    }
    d
}

#[tokio::test(flavor = "multi_thread")]
async fn the_state_block_starts_with_the_declarations_of_sluis_and_audit() {
    let sluis = declaration(SLUIS);
    let audit = declaration(AUDIT);
    assert_eq!(sluis.name, "sluis");
    assert_eq!(audit.name, "audit");

    // A plain document for every config kind: an empty mapping of items, or for an opaque kind a Cedar text.
    let dir = tempfile::tempdir().unwrap();
    let mut config = 0;
    for k in sluis.kinds.iter().chain(&audit.kinds) {
        if k.class.as_known() != Some(Class::CLASS_CONFIG) {
            continue;
        }
        let payload: &[u8] = if k.payload.as_known() == Some(PayloadForm::PAYLOAD_FORM_OPAQUE) {
            b"forbid(principal, action, resource);\n"
        } else {
            b"{}"
        };
        put(dir.path(), &k.segment, payload);
        config += 1;
    }
    assert_eq!(
        config,
        sluis_registry::kinds()
            .iter()
            .filter(|k| k.class == sluis_registry::Class::Config)
            .count()
    );
    let source = atoom_socket::in_process(
        atoom_source_file::service::Service(atoom_source_file::Dir::open(dir.path()).unwrap())
            .router(),
    );

    let opts = Options::new("dev", DescribeOnly, |ctx| {
        ctx.headers()
            .get(CALLER_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    })
    .declare(sluis)
    .declare(audit)
    // store/memory is lossy; the test binds it to the durable class on purpose, as atoom's kit does.
    .durable(
        Binding::new(atoom_socket::in_process(MemoryEngine::new().router()))
            .allow_lossy_for_durable(),
    )
    .temp(Binding::new(atoom_socket::in_process(
        MemoryEngine::new().router(),
    )))
    .config(ConfigBinding::trusted_source(source.clone()))
    .secrets(source);
    let block = Box::pin(start(opts))
        .await
        .unwrap_or_else(|e| panic!("the block refused the declarations: {e}"));

    // Every kind with a message is typed: the descriptor set holds it and its rules compile.
    for k in block.registry().kinds() {
        let declared = k.declaration();
        assert_eq!(
            k.message(),
            (!declared.message.is_empty()).then_some(declared.message.as_str()),
            "{}",
            k.name
        );
    }
    assert_eq!(
        block.registry().by_segment("boundary").unwrap().message(),
        Some("sluis.config.v2alpha1.Boundary")
    );

    let client = atoom_socket::in_process(block.router());
    let rpc = StateServiceClient::new(
        client.transport(),
        client.config().with_default_header(CALLER_HEADER, CALLER),
    );
    let described = rpc
        .describe(DescribeRequest::default())
        .await
        .expect("Describe")
        .into_owned();

    // Every kind of the registry once, in its order within each declaration, declared by its owner.
    let mut by_name = BTreeMap::new();
    for d in &described.kinds {
        let k = d.kind.as_option().expect("a described kind");
        assert!(
            by_name
                .insert(k.name.clone(), (d.declared_by.clone(), k.segment.clone()))
                .is_none(),
            "{} is described twice",
            k.name
        );
    }
    let registry = sluis_registry::kinds();
    assert_eq!(by_name.len(), registry.len());
    for k in registry {
        let (owner, segment) = by_name
            .get(k.name)
            .unwrap_or_else(|| panic!("{} is not described", k.name));
        let want = if AUDIT_KINDS.contains(&k.name) {
            "audit"
        } else {
            "sluis"
        };
        assert_eq!(owner, want, "{}", k.name);
        assert_eq!(segment, k.segment, "{}", k.name);
    }
    let order: Vec<&str> = described
        .kinds
        .iter()
        .map(|d| d.kind.as_option().unwrap().name.as_str())
        .collect();
    let want: Vec<&str> = registry
        .iter()
        .filter(|k| !AUDIT_KINDS.contains(&k.name))
        .chain(registry.iter().filter(|k| AUDIT_KINDS.contains(&k.name)))
        .map(|k| k.name)
        .collect();
    assert_eq!(order, want);

    // Any other call is the host's to refuse: the rules of the test allow Describe only.
    let other = StateServiceClient::new(client.transport(), client.config());
    assert!(other.describe(DescribeRequest::default()).await.is_err());
}

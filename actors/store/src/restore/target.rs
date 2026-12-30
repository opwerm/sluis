//! What the restore reads of its target.
//!
//! The config is loaded by atoom's state block, hosted here, so that it is checked by the same code and the same rules as
//! store@ loads it, and so that the config digest is taken of the same bytes as the backup job takes it of. No call is made
//! on the block: the hook that checks the set keeps what the plan needs. Loading writes nothing and needs neither key@ nor
//! the audit transport.
//!
//! Whether the target is empty is asked of the store port: a listing of the block narrows some kinds to the caller's own
//! ids.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use atoom_blocks_state::hooks::{ConfigSet, Snapshot};
use atoom_blocks_state::{Binding, ConfigBinding, Options, StartError, start};
use buffa::Message as _;
use connectrpc::error::ErrorCode;
use sluis_backup::pair::PairRecipient;
use sluis_kit::Client;
use sluis_kit::cli::Refused;
use sluis_proto::atoom::store::v1alpha1::{
    CapabilitiesRequest, DriverItem, ItemServiceClient, QueryRequest, QueryResponse,
};
use sluis_proto::sluis::config::v2alpha1 as pb;

use super::rules::{self, RestoreRules};
use crate::config::rules::{SINGLETON_ID, SetRules};
use crate::host::{self, SluisValues};

/// How long a driver may take to answer.
const ANSWER: Duration = Duration::from_secs(10);
/// The page of a read of everything.
const PAGE: i32 = 100;
/// The role of the backup recovery key in a `BackupPlan`.
const RECOVERY: &str = "recovery";

/// The config of the target, as far as a restore depends on it. A recipient is the label of its pair, and the data key wraps
/// for it stand under that label.
#[derive(Clone, Debug)]
pub struct TargetConfig {
    /// The recipients of the `KeyPlan`, sorted.
    pub recipients: Vec<String>,
    /// The nodes of the `KeyPlan`: its `node_keys` that are no backup recovery key.
    pub nodes: BTreeSet<String>,
    /// The backup recovery keys, of the `BackupPlan` and of the `KeyPlan`.
    pub recovery: BTreeSet<String>,
    /// The `recovery_keys` of the `KeyPlan`: the pairs that key@ can be told to take wraps of during a restore.
    pub restorers: BTreeSet<String>,
    /// Whether the target has a `BackupPlan`. Without one, no recovery key can be told from a node's.
    pub has_backup_plan: bool,
    /// The names of the KV stores.
    pub kv_stores: BTreeSet<String>,
    /// As the backup job writes it into a manifest ([`sluis_backup::sluis::config_digest`]).
    pub digest: String,
}

/// The target of a restore.
pub struct Target {
    pub boundary: String,
    pub durable: Client,
    pub temp: Client,
    pub config: TargetConfig,
}

/// The config set check of store@, which also keeps what it passed.
struct Keep {
    rules: SetRules,
    seen: Arc<Mutex<Option<Result<TargetConfig, String>>>>,
}

impl ConfigSet for Keep {
    fn check(&self, snapshot: &Snapshot) -> Result<(), String> {
        self.rules.check(snapshot)?;
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(read(snapshot));
        Ok(())
    }
}

/// The labels of public pairs, as a plan lists them in `list`.
fn labels<'a>(
    list: &str,
    keys: impl IntoIterator<Item = &'a Vec<u8>>,
) -> Result<BTreeSet<String>, String> {
    keys.into_iter()
        .map(|key| {
            PairRecipient::from_bytes(key)
                .map(|pair| pair.label().to_owned())
                .map_err(|_| format!("a key of {list} is not a public pair"))
        })
        .collect()
}

fn read(snapshot: &Snapshot) -> Result<TargetConfig, String> {
    let one = |segment: &str| {
        snapshot
            .items(segment)
            .and_then(|i| i.get(SINGLETON_ID))
            .map(Vec::as_slice)
    };
    let boundary = one("boundary").ok_or("there is no Boundary")?;
    let keys = match one("key-plan") {
        Some(b) => pb::KeyPlan::decode_from_slice(b).map_err(|_| "the KeyPlan does not decode")?,
        None => pb::KeyPlan::default(),
    };
    let backup = one("backup-plan");
    let mut recovery = match backup {
        Some(b) => {
            let plan = pb::BackupPlan::decode_from_slice(b)
                .map_err(|_| "the BackupPlan does not decode")?;
            let keys = plan.recipients.iter().filter(|r| r.role == RECOVERY);
            labels("recipients in the BackupPlan", keys.map(|r| &r.public_key))?
        }
        None => BTreeSet::new(),
    };
    let has_backup_plan = !recovery.is_empty();
    // The two plans may name different recovery keys while one is replaced. Neither is a node.
    let restorers = labels("recovery_keys in the KeyPlan", &keys.recovery_keys)?;
    recovery.extend(restorers.iter().cloned());
    let mut nodes = labels("node_keys in the KeyPlan", &keys.node_keys)?;
    nodes.retain(|label| !recovery.contains(label));
    let mut recipients = keys.recipients;
    recipients.sort_unstable();
    Ok(TargetConfig {
        recipients,
        nodes,
        recovery,
        restorers,
        has_backup_plan,
        kv_stores: snapshot
            .items("kv-store")
            .map(|i| i.keys().cloned().collect())
            .unwrap_or_default(),
        digest: sluis_backup::sluis::config_digest(boundary, backup.unwrap_or_default()),
    })
}

/// The options of the block of the command for a plan: the declarations, [`RestoreRules`], store@'s values hook and the
/// four bindings. `config_set` is what checks the loaded set.
///
/// # Errors
///
/// A declaration that cannot be read.
pub fn options(
    boundary: &str,
    durable: Binding,
    temp: Binding,
    config: Client,
    secrets: Client,
    config_set: impl ConfigSet,
) -> anyhow::Result<Options> {
    hosted(
        RestoreRules::PLAN,
        boundary,
        durable,
        temp,
        config,
        secrets,
        config_set,
    )
}

/// [`options`] with the rules of an apply, which add `Restore` and the writes of `MaintenanceMode`.
///
/// # Errors
///
/// A declaration that cannot be read.
pub fn apply_options(
    boundary: &str,
    durable: Binding,
    temp: Binding,
    config: Client,
    secrets: Client,
) -> anyhow::Result<Options> {
    let set = SetRules::new(boundary);
    hosted(
        RestoreRules::APPLY,
        boundary,
        durable,
        temp,
        config,
        secrets,
        set,
    )
}

fn hosted(
    rules: RestoreRules,
    boundary: &str,
    durable: Binding,
    temp: Binding,
    config: Client,
    secrets: Client,
    config_set: impl ConfigSet,
) -> anyhow::Result<Options> {
    let mut o = Options::new(boundary, rules, rules::identify)
        .values(SluisValues)
        .config_set(config_set)
        .durable(durable)
        .temp(temp)
        .config(ConfigBinding::new(config))
        .secrets(secrets);
    for d in host::declarations().map_err(|e| anyhow!("declarations: {e}"))? {
        o = o.declare(d);
    }
    Ok(o)
}

/// Loads the config of the target.
///
/// # Errors
///
/// [`Refused`] for a config that store@ would not load; it names the kind alone, because a reason of the block may name an
/// item. Any other error for a driver or a source that did not answer.
pub async fn load(
    boundary: &str,
    durable: Binding,
    temp: Binding,
    config: Client,
    secrets: Client,
) -> anyhow::Result<TargetConfig> {
    let seen = Arc::new(Mutex::new(None));
    let keep = Keep {
        rules: SetRules::new(boundary),
        seen: Arc::clone(&seen),
    };
    let o = options(boundary, durable, temp, config, secrets, keep)?;
    match Box::pin(start(o)).await {
        Ok(_) => {}
        Err(StartError::Config(c)) if c.unreachable => bail!("the config source did not answer"),
        Err(StartError::Config(c)) => {
            let at = c.kind.unwrap_or_else(|| "the set".into());
            return Err(Refused(format!(
                "the target's config does not load ({at}); `sluis config check` says why"
            ))
            .into());
        }
        Err(e @ StartError::Store { .. }) => bail!("{e}"),
        Err(e) => return Err(Refused(format!("state block: {e}")).into()),
    }
    let read = seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .context("the config set was not checked")?;
    read.map_err(|why| Refused(format!("the target's config: {why}")).into())
}

/// Whether the store behind `client` holds any item of `boundary`.
///
/// An item past its expiry is not shown by a driver, swept or not, so it does not count: it is absent to every read
/// of the store port. The port does not say that an empty page is the last, and a driver may leave out what has expired after
/// it cut the page, so a page with a token for the next counts as an item: the restore refuses rather than assumes.
///
/// # Errors
///
/// The driver did not answer.
pub async fn holds_any(client: &Client, boundary: &str, class: &str) -> anyhow::Result<bool> {
    let request = QueryRequest {
        prefix: format!("{boundary}/").into_bytes(),
        page_size: 1,
        linearizable: true,
        ..QueryRequest::default()
    };
    let client = ItemServiceClient::new(client.transport(), client.config());
    let answer = tokio::time::timeout(ANSWER, client.query(request))
        .await
        .map_err(|_| anyhow!("the {class} store did not answer in time"))?
        .map_err(|e| anyhow!("the {class} store did not answer ({})", e.code.as_str()))?;
    Ok(shows_an_item(&answer.into_owned()))
}

/// Whether the driver behind `client` says that it serves `Restore`: its host turned the call on.
///
/// # Errors
///
/// The driver did not answer.
pub async fn serves_restore(client: &Client) -> anyhow::Result<bool> {
    let client = ItemServiceClient::new(client.transport(), client.config());
    let answer = tokio::time::timeout(ANSWER, client.capabilities(CapabilitiesRequest::default()))
        .await
        .map_err(|_| anyhow!("the durable store did not answer in time"))?;
    match answer {
        Ok(r) => Ok(r.into_owned().restore),
        // A driver from before `Capabilities` offers no Restore.
        Err(e) if e.code == ErrorCode::Unimplemented => Ok(false),
        Err(e) => Err(anyhow!(
            "the durable store did not answer ({})",
            e.code.as_str()
        )),
    }
}

/// Every item of `boundary` that the store behind `client` holds and has not expired, page after page.
///
/// # Errors
///
/// The driver did not answer, or gave the same page token twice.
pub async fn everything(
    client: &Client,
    boundary: &str,
    class: &str,
) -> anyhow::Result<Vec<DriverItem>> {
    let client = ItemServiceClient::new(client.transport(), client.config());
    let mut request = QueryRequest {
        prefix: format!("{boundary}/").into_bytes(),
        page_size: PAGE,
        linearizable: true,
        ..QueryRequest::default()
    };
    let mut items = Vec::new();
    loop {
        let page = tokio::time::timeout(ANSWER, client.query(request.clone()))
            .await
            .map_err(|_| anyhow!("the {class} store did not answer in time"))?
            .map_err(|e| anyhow!("the {class} store did not answer ({})", e.code.as_str()))?
            .into_owned();
        items.extend(page.items);
        if page.next_page_token.is_empty() {
            return Ok(items);
        }
        if page.next_page_token == request.page_token {
            bail!("the {class} store does not end its listing");
        }
        request.page_token = page.next_page_token;
    }
}

fn shows_an_item(page: &QueryResponse) -> bool {
    !page.items.is_empty() || !page.next_page_token.is_empty()
}

#[cfg(test)]
mod tests {
    use sluis_proto::atoom::store::v1alpha1::DriverItem;

    use super::*;

    /// verifies: REQ-BACKUP-067
    #[test]
    fn an_empty_page_with_more_to_come_is_not_an_empty_store() {
        let mut page = QueryResponse::default();
        assert!(!shows_an_item(&page));
        page.next_page_token = b"next".to_vec();
        assert!(shows_an_item(&page));
        page.next_page_token.clear();
        page.items.push(DriverItem::default());
        assert!(shows_an_item(&page));
    }
}

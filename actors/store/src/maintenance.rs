//! Whether a restore holds the store closed: the item `MaintenanceMode`, read once when store@ starts (ADR 0005, "Rules").
//!
//! It is read from the durable driver itself, not through the block, because the rules that need the answer are built
//! before the block is. Once is enough: the item changes only while store@ is stopped.

use connectrpc::error::ErrorCode;
use sluis_kit::Client;
use sluis_proto::atoom::store::v1alpha1::{ItemGetRequest, ItemServiceClient};

use crate::messages;

/// Whether every write is to be refused. No item is normal service.
///
/// # Errors
///
/// The code of a driver that did not give the item or say there is none. The caller must not serve: it does not know
/// whether a restore is half done.
pub async fn closed(durable: &Client, boundary: &str) -> Result<bool, String> {
    let item = item(durable, boundary).await?;
    Ok(item.is_some_and(|value| !messages::maintenance_open(&value)))
}

/// The bytes of the item, or None when there is none.
///
/// # Errors
///
/// As [`closed`].
pub async fn item(durable: &Client, boundary: &str) -> Result<Option<Vec<u8>>, String> {
    Ok(stored(durable, boundary).await?.map(|(value, _)| value))
}

/// The item with the version the store gave it, which a change of it names.
///
/// # Errors
///
/// As [`closed`].
pub async fn stored(durable: &Client, boundary: &str) -> Result<Option<(Vec<u8>, u64)>, String> {
    let request = ItemGetRequest {
        key: atoom_blocks_state::address::key(
            boundary,
            "",
            messages::MAINTENANCE_KIND,
            messages::MAINTENANCE_ID,
        ),
        // A follower may not have the item yet.
        linearizable: true,
        ..ItemGetRequest::default()
    };
    match ItemServiceClient::new(durable.transport(), durable.config())
        .get(request)
        .await
    {
        Ok(r) => match r.into_owned().item.into_option() {
            Some(item) => Ok(Some((item.value, item.version))),
            None => Err("the reply holds no item".into()),
        },
        Err(e) if e.code == ErrorCode::NotFound => Ok(None),
        Err(e) => Err(e.code.as_str().to_owned()),
    }
}

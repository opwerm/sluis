//! The name of the boundary in the configuration against the one `exporter@` was started with (REQ-BACKUP-122). The
//! name is in the name, the header and the key wrap of every archive, so there is no way past another one.

use std::path::Path;

use buffa::Message as _;
use sluis_kit::dial;
use sluis_proto::sluis::config::v2alpha1::Boundary;
use sluis_proto::sluis::store::v2alpha1::{GetRequest, StoreServiceClient};
use sluis_proto::sluis::r#type::v2alpha1::Address;

/// Why the configuration cannot be served.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// store@ did not give this document, and why: a later attempt may.
    Unread { document: &'static str, why: String },
    /// It names another boundary: what the operator is told.
    Other(String),
}

fn unread(why: &str) -> Fault {
    Fault::Unread {
        document: "Boundary",
        why: why.to_owned(),
    }
}

/// Holds the value of the `Boundary` item to `serves`.
pub(crate) fn check(value: &[u8], serves: &str) -> Result<(), Fault> {
    let named = Boundary::decode_from_slice(value)
        .map_err(|_| unread("it does not decode"))?
        .name;
    if named == serves {
        return Ok(());
    }
    Err(Fault::Other(format!(
        "the Boundary of the configuration is named {named:?}, and this exporter@ serves {serves:?}: start it with \
         --boundary {named:?}, or correct the name in the Boundary"
    )))
}

/// Reads the `Boundary` from store@ and holds it to `serves`.
pub(crate) async fn served(store: &Path, serves: &str) -> Result<(), Fault> {
    let store = dial(store);
    let answer = StoreServiceClient::new(store.transport(), store.config())
        .get(GetRequest {
            address: Address {
                kind: "boundary".into(),
                id: "default".into(),
                ..Address::default()
            }
            .into(),
            ..GetRequest::default()
        })
        .await
        .map_err(|e| unread(e.code.as_str()))?
        .into_owned();
    check(&answer.item.value, serves)
}

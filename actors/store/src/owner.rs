//! Which boundary a store belongs to: the owner item of the durable and of the temp store.
//!
//! Its key is outside every boundary (a boundary's name starts with a letter), so it is an item of no kind: no listing
//! shows it, no archive holds it, and it does not count when a restore asks whether its target is empty. store@ and
//! `store restore apply` create it at the driver before any other write, only if it is absent. It is never changed and
//! never expires. Another name there is refused, and there is no way past it.
//!
//! A store without the item, which is a new one or one of an earlier release, is looked at once: a key outside the
//! boundary refuses it.

use std::time::Duration;

use buffa::Message as _;
use connectrpc::error::ErrorCode;
use sluis_kit::Client;
use sluis_proto::atoom::store::v1alpha1::{
    Condition, ItemGetRequest, ItemServiceClient, Put, QueryRequest, TransactRequest,
    condition::Expect,
};
use sluis_proto::sluis::store::v2alpha1::StoreOwner;

/// The key of the owner item.
pub const KEY: &[u8] = b"_sluis/owner";
/// How long a driver may take to answer one call.
const ANSWER: Duration = Duration::from_secs(5);
/// The same for `store check`: a container's health check has 5 seconds for all of it.
const ANSWER_OF_CHECK: Duration = Duration::from_secs(2);
/// The page of the look at a store without the item.
const PAGE: i32 = 2;

/// Why a store is not taken.
#[derive(Debug)]
pub enum Fault {
    /// It belongs to another boundary: what the operator is told. No later attempt passes.
    Refused(String),
    /// A driver did not answer, so whose store it is is not known: a later attempt may pass.
    Unanswered(String),
}

/// What a store that is not refused says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// The item names this boundary.
    Own,
    /// There is no item, and no key outside this boundary.
    Nobody,
}

/// A store with the class it serves, for the words of a refusal.
struct Store<'a> {
    client: &'a Client,
    class: &'static str,
    /// How long its driver may take to answer one call.
    answer: Duration,
}

impl Store<'_> {
    fn items(&self) -> ItemServiceClient<sluis_kit::Transport> {
        ItemServiceClient::new(self.client.transport(), self.client.config())
    }

    fn silent(&self, why: &str) -> Fault {
        Fault::Unanswered(format!("the {} store did not answer ({why})", self.class))
    }

    /// The name the owner item holds, or `None` when there is none.
    async fn owner(&self) -> Result<Option<String>, Fault> {
        let request = ItemGetRequest {
            key: KEY.to_vec(),
            // A follower may not have the item yet.
            linearizable: true,
            ..ItemGetRequest::default()
        };
        let items = self.items();
        match tokio::time::timeout(self.answer, items.get(request)).await {
            Err(_) => Err(self.silent("timed out")),
            Ok(Err(e)) if e.code == ErrorCode::NotFound => Ok(None),
            Ok(Err(e)) => Err(self.silent(e.code.as_str())),
            Ok(Ok(r)) => {
                let item = r
                    .into_owned()
                    .item
                    .into_option()
                    .ok_or_else(|| self.silent("the reply holds no item"))?;
                // An item that does not decode names no boundary, so it is not this one's.
                let name = StoreOwner::decode_from_slice(&item.value)
                    .map(|o| o.boundary)
                    .unwrap_or_default();
                Ok(Some(name))
            }
        }
    }

    /// The first key after `from`, in the order of the keys, that is not the owner item's.
    async fn first_key(&self, from: Vec<u8>) -> Result<Option<Vec<u8>>, Fault> {
        let mut request = QueryRequest {
            page_size: PAGE,
            page_token: from,
            linearizable: true,
            ..QueryRequest::default()
        };
        let items = self.items();
        loop {
            let page = tokio::time::timeout(self.answer, items.query(request.clone()))
                .await
                .map_err(|_| self.silent("timed out"))?
                .map_err(|e| self.silent(e.code.as_str()))?
                .into_owned();
            if let Some(item) = page.items.into_iter().find(|i| i.key != KEY) {
                return Ok(Some(item.key));
            }
            if page.next_page_token.is_empty() {
                return Ok(None);
            }
            // A page may be empty and still go on: what has expired is left out of it.
            if page.next_page_token == request.page_token {
                return Err(self.silent("the listing does not end"));
            }
            request.page_token = page.next_page_token;
        }
    }

    // Neither message advises to empty the store: the data in it may be another installation's, and alive.

    /// The owner item names another boundary.
    fn of_another(&self, theirs: &str, ours: &str) -> Fault {
        Fault::Refused(format!(
            "the {} store belongs to the boundary {theirs:?}, and this program serves {ours:?}: delete nothing from \
             it; correct the name, or point this program at a store of its own",
            self.class
        ))
    }

    /// There is no owner item, and the store holds a key of another boundary. It may hold this one's too.
    fn with_keys_of(&self, theirs: &str, ours: &str) -> Fault {
        Fault::Refused(format!(
            "the {} store holds keys of {theirs:?}, and this program serves {ours:?}: delete nothing from it; a store \
             serves one boundary, so correct the name, or give each boundary a store of its own",
            self.class
        ))
    }

    /// Whose the store is. It writes nothing.
    async fn inspect(&self, boundary: &str) -> Result<Held, Fault> {
        match self.owner().await? {
            Some(name) if name == boundary => return Ok(Held::Own),
            Some(name) => return Err(self.of_another(&name, boundary)),
            None => {}
        }
        // Not a listing of the store: all keys of a boundary lie together, so a key of another one is the first key of
        // the store or the first one after them (`~` sorts after every character that may follow `<boundary>/`).
        //
        // The second query starts from a page token that no page gave. That rests on the token being the last key: so it
        // is in atoom's memory, rqlite, DynamoDB and PostgreSQL drivers, but the item service declares the token opaque
        // and does not promise it. With a driver that made tokens otherwise, the query would be refused (no answer, so
        // no start) or start elsewhere and miss a key. atoom is asked for the promise; until then the tests over rqlite
        // in tests/owner.rs hold it, and CI runs them for real.
        let own = format!("{boundary}/");
        for from in [Vec::new(), format!("{own}~").into_bytes()] {
            if let Some(key) = self.first_key(from).await?
                && !key.starts_with(own.as_bytes())
            {
                let text = String::from_utf8_lossy(&key);
                let theirs = text.split('/').next().unwrap_or_default();
                return Err(self.with_keys_of(theirs, boundary));
            }
        }
        Ok(Held::Nobody)
    }

    /// Creates the item, only if it is absent. When another created it first, it is read and held to `boundary`.
    async fn create(&self, boundary: &str) -> Result<(), Fault> {
        let request = TransactRequest {
            conditions: vec![Condition {
                key: KEY.to_vec(),
                expect: Some(Expect::Absent(true)),
                ..Condition::default()
            }],
            puts: vec![Put {
                key: KEY.to_vec(),
                value: StoreOwner {
                    boundary: boundary.to_owned(),
                    ..StoreOwner::default()
                }
                .encode_to_vec(),
                ..Put::default()
            }],
            ..TransactRequest::default()
        };
        let items = self.items();
        match tokio::time::timeout(self.answer, items.transact(request)).await {
            Err(_) => Err(self.silent("timed out")),
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) if e.code == ErrorCode::Aborted => match self.owner().await? {
                Some(name) if name == boundary => Ok(()),
                Some(name) => Err(self.of_another(&name, boundary)),
                None => Err(self.silent("the owner item was neither written nor found")),
            },
            Ok(Err(e)) => Err(self.silent(e.code.as_str())),
        }
    }
}

fn both<'a>(durable: &'a Client, temp: &'a Client) -> [Store<'a>; 2] {
    [
        Store {
            client: durable,
            class: "durable",
            answer: ANSWER,
        },
        Store {
            client: temp,
            class: "temporary",
            answer: ANSWER,
        },
    ]
}

/// Holds both stores to `boundary` and writes nothing.
///
/// # Errors
///
/// [`Fault`].
pub async fn inspect(durable: &Client, temp: &Client, boundary: &str) -> Result<(), Fault> {
    for store in both(durable, temp) {
        store.inspect(boundary).await?;
    }
    Ok(())
}

/// [`inspect`] for `store check`: both stores are looked at, at once and with a short wait, so that a silent one does not
/// hide what the other says.
///
/// # Errors
///
/// [`Fault`]; a refusal of either store comes before the silence of the other.
pub async fn check(durable: &Client, temp: &Client, boundary: &str) -> Result<(), Fault> {
    let [durable, temp] = both(durable, temp).map(|store| Store {
        answer: ANSWER_OF_CHECK,
        ..store
    });
    match tokio::join!(durable.inspect(boundary), temp.inspect(boundary)) {
        (Err(refused @ Fault::Refused(_)), _) | (_, Err(refused @ Fault::Refused(_))) => {
            Err(refused)
        }
        (Err(silent), _) | (_, Err(silent)) => Err(silent),
        (Ok(_), Ok(_)) => Ok(()),
    }
}

/// Makes both stores the ones of `boundary`: both are looked at before either is written, and the durable one is written
/// first, so that of two boundaries that start at once the one that loses it writes nothing.
///
/// # Errors
///
/// [`Fault`].
pub async fn take(durable: &Client, temp: &Client, boundary: &str) -> Result<(), Fault> {
    let stores = both(durable, temp);
    let mut held = Vec::with_capacity(stores.len());
    for store in &stores {
        held.push(store.inspect(boundary).await?);
    }
    for (store, held) in stores.iter().zip(held) {
        if held == Held::Nobody {
            store.create(boundary).await?;
        }
    }
    Ok(())
}

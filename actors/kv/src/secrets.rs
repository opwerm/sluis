//! The stored side of a secret: the ids that hide its path, the two sealed kinds, and the one write that changes them together
//! (ADR 0047 "Storage and encryption").
//!
//! Every call that opens or seals carries the grant of the call, which names the one store. What key@ opens is compared with what
//! was asked for: the store, the path and the version are inside the envelope too.

use buffa::Message;
use connectrpc::ConnectError;
use connectrpc::error::ErrorCode;
use sluis_proto::atoom::common::v1alpha1::IndexEntry;
use sluis_proto::sluis::key::v2alpha1::{MacRequest, OpenItem, OpenRequest, SealRequest};
use sluis_proto::sluis::kv::v2alpha1::{KvSecret, KvVersion};
use sluis_proto::sluis::store::v2alpha1::{
    Consistency, GetRequest, Item, ListRequest, Operation, Verb, WriteRequest,
};
use sluis_proto::sluis::r#type::v2alpha1::Address;

use crate::names;
use crate::ports::{CALL, Ports, down, failed, integrity};

/// The key purpose of both kinds.
const PURPOSE: &str = "secret";
const SECRET: &str = "kv-secret";
const VERSION: &str = "kv-version";
/// The declared index of `KvSecret`: one entry for each folder above the path.
const BY_ANCESTOR: &str = "by_ancestor";
/// The secrets of one page of a listing: what key@ opens at once.
pub const PAGE: usize = 64;

/// The labels of the keyed hashes, one for each use of the key purpose `mac`.
const PATH_LABEL: &str = "sluis-kv-path-v1";
const FOLDER_LABEL: &str = "sluis-kv-folder-v1";
/// The label of the tag of a page token ([`crate::page`]).
pub const PAGE_LABEL: &str = "sluis-kv-page-v1";
/// The length of a keyed hash: HMAC-SHA384.
const MAC: usize = 48;

/// A secret of a store and where it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub store: String,
    pub path: String,
    /// `<store>.<h>`.
    id: String,
}

/// A secret as it is stored.
#[derive(Clone, Debug)]
pub struct Stored {
    pub secret: KvSecret,
    /// The version of the item, which a change has to name.
    item: u64,
    /// The index entries, which a change has to give again.
    indexes: Vec<IndexEntry>,
}

/// Why a write did not happen.
#[derive(Debug)]
pub enum Refused {
    /// Another write was first: read again.
    Conflict,
    /// store@ or key@ failed.
    Failed(ConnectError),
}

impl From<ConnectError> for Refused {
    fn from(e: ConnectError) -> Self {
        Self::Failed(e)
    }
}

/// The two kinds of `kv` in store@.
#[derive(Clone)]
pub struct Secrets {
    ports: Ports,
}

async fn within<T>(
    what: &str,
    call: impl Future<Output = Result<T, ConnectError>>,
) -> Result<T, ConnectError> {
    tokio::time::timeout(CALL, call)
        .await
        .map_err(|_| down(what))?
}

fn address(kind: &str, id: &str) -> Address {
    Address {
        kind: kind.into(),
        id: id.into(),
        ..Address::default()
    }
}

/// Base32 of RFC 4648 in lower case and without padding: the characters an id may have, and the same id for the same hash.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut held, mut bits) = (0u32, 0u32);
    for b in bytes {
        held = (held << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[(held >> bits & 31) as usize]));
        }
        held &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[(held << (5 - bits) & 31) as usize]));
    }
    out
}

/// The input of a keyed hash of a name in a store. The name of a store holds no zero byte, so two pairs never give one input.
fn hashed(store: &str, name: &str) -> Vec<u8> {
    [store.as_bytes(), &[0], name.as_bytes()].concat()
}

impl Secrets {
    #[must_use]
    pub fn new(ports: Ports) -> Self {
        Self { ports }
    }

    /// A keyed hash under this boundary's `mac` key.
    ///
    /// # Errors
    ///
    /// `unavailable` when key@ does not answer.
    pub async fn mac(&self, label: &str, input: Vec<u8>) -> Result<Vec<u8>, ConnectError> {
        let req = MacRequest {
            purpose: "mac".into(),
            label: label.into(),
            input,
            ..MacRequest::default()
        };
        let mac = within("keys", self.ports.keys.mac(req))
            .await
            .map_err(|e| failed("keys", &e))?
            .into_owned()
            .mac;
        if mac.len() == MAC {
            Ok(mac)
        } else {
            Err(down("keys"))
        }
    }

    /// Where the secret of a path is kept.
    ///
    /// # Errors
    ///
    /// As [`Secrets::mac`].
    pub async fn place(&self, store: &str, path: &str) -> Result<Place, ConnectError> {
        let h = self.mac(PATH_LABEL, hashed(store, path)).await?;
        Ok(Place {
            store: store.to_owned(),
            path: path.to_owned(),
            id: format!("{store}.{}", base32(&h)),
        })
    }

    /// The value of [`BY_ANCESTOR`] for a folder.
    ///
    /// # Errors
    ///
    /// As [`Secrets::mac`].
    pub async fn folder(&self, store: &str, folder: &str) -> Result<Vec<u8>, ConnectError> {
        self.mac(FOLDER_LABEL, hashed(store, folder)).await
    }

    async fn get(&self, kind: &str, id: &str) -> Result<Option<Item>, ConnectError> {
        let req = GetRequest {
            address: address(kind, id).into(),
            consistency: Consistency::LINEARIZABLE.into(),
            ..GetRequest::default()
        };
        match within("store", self.ports.store.get(req)).await {
            Ok(r) => match r.into_owned().item.into_option() {
                Some(item) => Ok(Some(item)),
                None => Err(down("store")),
            },
            Err(e) if e.code == ErrorCode::NotFound => Ok(None),
            Err(e) => Err(failed("store", &e)),
        }
    }

    /// Opens envelopes of one kind. The address is the one that was read, so an envelope that was moved does not open.
    async fn open(
        &self,
        kind: &str,
        items: impl Iterator<Item = (String, Vec<u8>)>,
        grant: &[u8],
    ) -> Result<Vec<Vec<u8>>, ConnectError> {
        let items: Vec<OpenItem> = items
            .map(|(id, envelope)| OpenItem {
                purpose: PURPOSE.into(),
                address: address(kind, &id).into(),
                envelope,
                ..OpenItem::default()
            })
            .collect();
        let n = items.len();
        let req = OpenRequest {
            items,
            grant: grant.to_vec(),
            ..OpenRequest::default()
        };
        let plain = within("keys", self.ports.keys.open(req))
            .await
            .map_err(|e| failed("keys", &e))?
            .into_owned()
            .plaintexts;
        if plain.len() == n {
            Ok(plain)
        } else {
            Err(down("keys"))
        }
    }

    async fn open_one<M: Message + Default>(
        &self,
        kind: &str,
        id: &str,
        envelope: Vec<u8>,
        grant: &[u8],
    ) -> Result<M, ConnectError> {
        let plain = self
            .open(kind, std::iter::once((id.to_owned(), envelope)), grant)
            .await?;
        plain
            .first()
            .and_then(|b| M::decode_from_slice(b).ok())
            .ok_or_else(|| integrity(kind))
    }

    /// The secret at a place; `None` when there is none.
    ///
    /// # Errors
    ///
    /// `unavailable` when store@ or key@ fails; `internal` when what is stored there is about something else.
    pub async fn load(&self, at: &Place, grant: &[u8]) -> Result<Option<Stored>, ConnectError> {
        let Some(item) = self.get(SECRET, &at.id).await? else {
            return Ok(None);
        };
        let secret: KvSecret = self.open_one(SECRET, &at.id, item.value, grant).await?;
        if secret.store != at.store || secret.path != at.path {
            return Err(integrity(SECRET));
        }
        Ok(Some(Stored {
            secret,
            item: item.version,
            indexes: item.indexes,
        }))
    }

    /// The value of one version, byte for byte; `None` when it is gone.
    ///
    /// # Errors
    ///
    /// As [`Secrets::load`].
    pub async fn value(
        &self,
        at: &Place,
        version: u64,
        grant: &[u8],
    ) -> Result<Option<Vec<u8>>, ConnectError> {
        let id = format!("{}.{version}", at.id);
        let Some(item) = self.get(VERSION, &id).await? else {
            return Ok(None);
        };
        let v: KvVersion = self.open_one(VERSION, &id, item.value, grant).await?;
        if v.store != at.store || v.path != at.path || v.version != version {
            return Err(integrity(VERSION));
        }
        Ok(Some(v.data))
    }

    async fn seal(
        &self,
        kind: &str,
        id: &str,
        m: &impl Message,
        grant: &[u8],
    ) -> Result<Vec<u8>, ConnectError> {
        let req = SealRequest {
            purpose: PURPOSE.into(),
            address: address(kind, id).into(),
            plaintext: m.encode_to_vec(),
            grant: grant.to_vec(),
            ..SealRequest::default()
        };
        let sealed = within("keys", self.ports.keys.seal(req))
            .await
            .map_err(|e| failed("keys", &e))?
            .into_owned()
            .envelope;
        if sealed.is_empty() {
            return Err(down("keys"));
        }
        Ok(sealed)
    }

    /// Writes a version: the secret with its new table, the value, and the removal of the values in `removed`, all or none.
    ///
    /// # Errors
    ///
    /// [`Refused::Conflict`] when the secret is not any more what `before` says, and [`Refused::Failed`] otherwise.
    pub async fn write(
        &self,
        at: &Place,
        before: Option<&Stored>,
        after: &KvSecret,
        data: &[u8],
        removed: &[u64],
        grant: &[u8],
    ) -> Result<(), Refused> {
        let version = KvVersion {
            store: at.store.clone(),
            path: at.path.clone(),
            version: after.current_version,
            data: data.to_vec(),
            ..KvVersion::default()
        };
        let version_id = format!("{}.{}", at.id, after.current_version);
        let indexes = async {
            match before {
                Some(b) => Ok(b.indexes.clone()),
                None => self.indexes(at).await,
            }
        };
        let (secret, value, indexes) = tokio::try_join!(
            self.seal(SECRET, &at.id, after, grant),
            self.seal(VERSION, &version_id, &version, grant),
            indexes,
        )?;
        let mut operations = vec![
            Operation {
                verb: if before.is_some() {
                    Verb::UPDATE
                } else {
                    Verb::CREATE
                }
                .into(),
                address: address(SECRET, &at.id).into(),
                value: secret,
                if_version: before.map_or(0, |b| b.item),
                indexes,
                ..Operation::default()
            },
            Operation {
                verb: Verb::CREATE.into(),
                address: address(VERSION, &version_id).into(),
                value,
                ..Operation::default()
            },
        ];
        operations.extend(removed.iter().map(|n| Operation {
            verb: Verb::DELETE.into(),
            address: address(VERSION, &format!("{}.{n}", at.id)).into(),
            ..Operation::default()
        }));
        let req = WriteRequest {
            operations,
            ..WriteRequest::default()
        };
        match within("store", self.ports.store.write(req)).await {
            Ok(_) => Ok(()),
            Err(e)
                if matches!(
                    e.code,
                    ErrorCode::Aborted | ErrorCode::AlreadyExists | ErrorCode::NotFound
                ) =>
            {
                Err(Refused::Conflict)
            }
            Err(e) => Err(Refused::Failed(failed("store", &e))),
        }
    }

    async fn indexes(&self, at: &Place) -> Result<Vec<IndexEntry>, ConnectError> {
        let mut out = Vec::new();
        for folder in names::ancestors(&at.path) {
            out.push(IndexEntry {
                name: BY_ANCESTOR.into(),
                value: self.folder(&at.store, folder).await?,
                ..IndexEntry::default()
            });
        }
        Ok(out)
    }

    /// One page of the secrets below a folder, at any depth: their paths, and the token of the next page. `folder` is the value of
    /// [`Secrets::folder`].
    ///
    /// # Errors
    ///
    /// As [`Secrets::load`].
    pub async fn below(
        &self,
        store: &str,
        folder: &[u8],
        page_token: String,
        grant: &[u8],
    ) -> Result<(Vec<String>, String), ConnectError> {
        let req = ListRequest {
            kind: SECRET.into(),
            index: BY_ANCESTOR.into(),
            index_value: folder.to_vec(),
            page_size: i32::try_from(PAGE).unwrap_or(i32::MAX),
            page_token,
            // A listing right after a write shows it.
            consistency: Consistency::LINEARIZABLE.into(),
            ..ListRequest::default()
        };
        let res = within("store", self.ports.store.list(req))
            .await
            .map_err(|e| failed("store", &e))?
            .into_owned();
        if res.items.is_empty() {
            return Ok((Vec::new(), res.next_page_token));
        }
        let items = res
            .items
            .into_iter()
            .map(|i| (i.address.id.clone(), i.value));
        let mut paths = Vec::new();
        for b in self.open(SECRET, items, grant).await? {
            let s = KvSecret::decode_from_slice(&b).map_err(|_| integrity(SECRET))?;
            if s.store != store {
                return Err(integrity(SECRET));
            }
            paths.push(s.path);
        }
        Ok((paths, res.next_page_token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_lower_case_base32_without_padding() {
        for (plain, coded) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(base32(plain.as_bytes()), coded);
        }
        assert_eq!(base32(&[0xff; MAC]).len(), 77);
    }

    #[test]
    fn the_input_of_a_hash_keeps_the_store_and_the_name_apart() {
        assert_ne!(hashed("a", "b/c"), hashed("a", "b"));
        assert_ne!(hashed("ab", "c"), hashed("a", "bc"));
    }
}

//! The stored side of a secret: the ids that hide its path, the two sealed kinds, and the one write that changes them together
//! (ADR 0047 "Storage and encryption").
//!
//! Every change of a secret or of one of its values also writes the item of the secret, at the version that was read. So of two
//! changes at once one is refused and reads again, and no row ever stands for a value that another change removed. That holds over
//! the end of a secret too: its item stays for a while ([`table::buried`]), and its version goes on.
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
use crate::table::{self, PRUNE_MAX};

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
/// The start of an envelope, in clear (ADR 0006): the format, the code of the purpose `secret`, and the generation of the key.
const HEAD: [u8; 2] = [0x01, 0x07];
/// The bytes of values that a rewrap writes at once. One value may be larger than a quarter of it.
const REWRAP_BYTES: usize = 1 << 20;

/// A secret of a store and where it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub store: String,
    pub path: String,
    /// `<store>.<h>`.
    id: String,
}

/// What is stored at a place.
#[derive(Clone, Debug, Default)]
pub struct Stored {
    /// `None` when there is no secret: there never was one, or it was destroyed.
    pub secret: Option<KvSecret>,
    /// The version of the item, which a change has to name; 0 when there is no item.
    item: u64,
    /// The index entries, which a change has to give again.
    indexes: Vec<IndexEntry>,
    /// The generation of the key that the item is sealed under.
    generation: u32,
}

/// What a rewrap found and did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rewrapped {
    /// The versions that hold a value.
    pub seen: u32,
    /// Those that were under an older generation.
    pub moved: u32,
}

impl Place {
    /// The id of the value of a version.
    fn version(&self, n: u64) -> String {
        format!("{}.{n}", self.id)
    }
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

/// The generation of the key that an envelope of the two kinds is sealed under. The header is in clear, and key@ takes no envelope
/// whose header was changed.
fn generation(envelope: &[u8]) -> Option<u32> {
    let rest = envelope.strip_prefix(&HEAD)?;
    rest.first_chunk().map(|g| u32::from_be_bytes(*g))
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

    /// What is at a place.
    ///
    /// # Errors
    ///
    /// `unavailable` when store@ or key@ fails; `internal` when what is stored there is about something else.
    pub async fn load(&self, at: &Place, grant: &[u8]) -> Result<Stored, ConnectError> {
        let Some(item) = self.get(SECRET, &at.id).await? else {
            return Ok(Stored::default());
        };
        let generation = generation(&item.value).ok_or_else(|| integrity(SECRET))?;
        let secret: KvSecret = self.open_one(SECRET, &at.id, item.value, grant).await?;
        if secret.store != at.store || secret.path != at.path {
            return Err(integrity(SECRET));
        }
        Ok(Stored {
            secret: (!table::is_buried(&secret)).then_some(secret),
            item: item.version,
            indexes: item.indexes,
            generation,
        })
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
        let Some(item) = self.get(VERSION, &at.version(version)).await? else {
            return Ok(None);
        };
        let v = self.open_version(at, version, item.value, grant).await?;
        Ok(Some(v.data))
    }

    async fn open_version(
        &self,
        at: &Place,
        version: u64,
        envelope: Vec<u8>,
        grant: &[u8],
    ) -> Result<KvVersion, ConnectError> {
        let id = at.version(version);
        let v: KvVersion = self.open_one(VERSION, &id, envelope, grant).await?;
        if v.store != at.store || v.path != at.path || v.version != version {
            return Err(integrity(VERSION));
        }
        Ok(v)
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

    /// Changes a secret: its item, the value `data` of its current version when there is a new one, and the removal of the values in
    /// `removed`, all or none. What [`table::buried`] gives ends the secret.
    ///
    /// # Errors
    ///
    /// [`Refused::Conflict`] when the secret is not any more what `before` says, and [`Refused::Failed`] otherwise.
    pub async fn write(
        &self,
        at: &Place,
        before: &Stored,
        after: &KvSecret,
        data: Option<&[u8]>,
        removed: &[u64],
        grant: &[u8],
    ) -> Result<(), Refused> {
        let value = async {
            let Some(data) = data else { return Ok(None) };
            let version = KvVersion {
                store: at.store.clone(),
                path: at.path.clone(),
                version: after.current_version,
                data: data.to_vec(),
                ..KvVersion::default()
            };
            let id = at.version(after.current_version);
            let value = self.seal(VERSION, &id, &version, grant).await?;
            Ok(Some(Operation {
                verb: Verb::CREATE.into(),
                address: address(VERSION, &id).into(),
                value,
                ..Operation::default()
            }))
        };
        let buried = table::is_buried(after);
        let indexes = async {
            if buried {
                Ok(Vec::new())
            } else if before.secret.is_some() {
                Ok(before.indexes.clone())
            } else {
                self.indexes(at).await
            }
        };
        let (secret, value, indexes) =
            tokio::try_join!(self.seal(SECRET, &at.id, after, grant), value, indexes)?;
        let mut operations = vec![Operation {
            verb: if before.item > 0 {
                Verb::UPDATE
            } else {
                Verb::CREATE
            }
            .into(),
            address: address(SECRET, &at.id).into(),
            value: secret,
            if_version: before.item,
            ttl: buried.then(|| table::BURIED_FOR.into()).into(),
            indexes,
            ..Operation::default()
        }];
        operations.extend(value);
        operations.extend(removed.iter().map(|n| Operation {
            verb: Verb::DELETE.into(),
            address: address(VERSION, &at.version(*n)).into(),
            ..Operation::default()
        }));
        self.commit(operations).await.map(|_| ())
    }

    /// Writes all of the operations or none, and gives the items as they were written.
    async fn commit(&self, operations: Vec<Operation>) -> Result<Vec<Item>, Refused> {
        let req = WriteRequest {
            operations,
            ..WriteRequest::default()
        };
        match within("store", self.ports.store.write(req)).await {
            Ok(r) => Ok(r.into_owned().items),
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

    /// The generation that key@ seals under now, for the store of `at`. It is learnt from a seal, whose envelope goes nowhere.
    ///
    /// # Errors
    ///
    /// `unavailable` when key@ fails.
    pub async fn newest(&self, at: &Place, grant: &[u8]) -> Result<u32, ConnectError> {
        let sealed = self
            .seal(SECRET, &at.id, &KvSecret::default(), grant)
            .await?;
        generation(&sealed).ok_or_else(|| down("keys"))
    }

    /// Seals again what a secret has under a generation older than `newest`. No item goes to an older generation, and none is
    /// written that is there already. `done` counts what was written, also when the call ends with a refusal; `seen` begins anew
    /// with each call.
    ///
    /// # Errors
    ///
    /// As [`Secrets::write`].
    pub async fn rewrap(
        &self,
        at: &Place,
        before: &Stored,
        newest: u32,
        grant: &[u8],
        done: &mut Rewrapped,
    ) -> Result<(), Refused> {
        done.seen = 0;
        let Some(secret) = &before.secret else {
            return Ok(());
        };
        let mut item = before.item;
        let mut old = before.generation < newest;
        let (mut batch, mut bytes) = (Vec::new(), 0);
        for row in secret.versions.iter().filter(|r| !r.destroyed) {
            let id = at.version(row.version);
            let Some(stored) = self.get(VERSION, &id).await? else {
                // Removed since the table was read, or the table is wrong.
                let now = self.get(SECRET, &at.id).await?;
                return Err(if now.is_some_and(|i| i.version == item) {
                    Refused::Failed(integrity(VERSION))
                } else {
                    Refused::Conflict
                });
            };
            done.seen += 1;
            if generation(&stored.value).ok_or_else(|| integrity(VERSION))? >= newest {
                continue;
            }
            let v = self
                .open_version(at, row.version, stored.value, grant)
                .await?;
            let value = self.seal_at(newest, VERSION, &id, &v, grant).await?;
            bytes += value.len();
            batch.push(Operation {
                verb: Verb::UPDATE.into(),
                address: address(VERSION, &id).into(),
                value,
                if_version: stored.version,
                ..Operation::default()
            });
            if batch.len() == PRUNE_MAX || bytes >= REWRAP_BYTES {
                let moved = std::mem::take(&mut batch);
                item = self
                    .rewrite(at, before, secret, item, newest, moved, grant, done)
                    .await?;
                (old, bytes) = (false, 0);
            }
        }
        if old || !batch.is_empty() {
            self.rewrite(at, before, secret, item, newest, batch, grant, done)
                .await?;
        }
        Ok(())
    }

    /// Writes values that were sealed again, with the item of their secret, whose content stays. Gives the item's new version.
    #[allow(clippy::too_many_arguments)]
    async fn rewrite(
        &self,
        at: &Place,
        before: &Stored,
        secret: &KvSecret,
        item: u64,
        newest: u32,
        values: Vec<Operation>,
        grant: &[u8],
        done: &mut Rewrapped,
    ) -> Result<u64, Refused> {
        let moved = u32::try_from(values.len()).unwrap_or(u32::MAX);
        let mut operations = vec![Operation {
            verb: Verb::UPDATE.into(),
            address: address(SECRET, &at.id).into(),
            value: self.seal_at(newest, SECRET, &at.id, secret, grant).await?,
            if_version: item,
            indexes: before.indexes.clone(),
            ..Operation::default()
        }];
        operations.extend(values);
        let written = self.commit(operations).await?;
        done.moved += moved;
        written
            .first()
            .map(|i| i.version)
            .ok_or_else(|| Refused::Failed(down("store")))
    }

    /// Seals, and takes no envelope of a generation before `newest`: a key@ that forgot the newest one would move a value back.
    async fn seal_at(
        &self,
        newest: u32,
        kind: &str,
        id: &str,
        m: &impl Message,
        grant: &[u8],
    ) -> Result<Vec<u8>, ConnectError> {
        let sealed = self.seal(kind, id, m, grant).await?;
        if generation(&sealed).is_some_and(|g| g >= newest) {
            Ok(sealed)
        } else {
            Err(down("keys"))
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

    /// One page of the secrets below a folder, at any depth, and the token of the next page. `folder` is the value of
    /// [`Secrets::folder`].
    ///
    /// # Errors
    ///
    /// As [`Secrets::load`], and `invalid_argument` for a page token that store@ does not take (any more).
    pub async fn below(
        &self,
        store: &str,
        folder: &[u8],
        (size, page_token): (usize, String),
        grant: &[u8],
    ) -> Result<(Vec<(Place, Stored)>, String), ConnectError> {
        let first = page_token.is_empty();
        let req = ListRequest {
            kind: SECRET.into(),
            index: BY_ANCESTOR.into(),
            index_value: folder.to_vec(),
            page_size: i32::try_from(size.min(PAGE)).unwrap_or(i32::MAX),
            page_token,
            // A listing right after a write shows it.
            consistency: Consistency::LINEARIZABLE.into(),
            ..ListRequest::default()
        };
        let res = match within("store", self.ports.store.list(req)).await {
            Ok(r) => r.into_owned(),
            Err(e) if e.code == ErrorCode::InvalidArgument && !first => {
                return Err(names::invalid("page_token"));
            }
            Err(e) => return Err(failed("store", &e)),
        };
        if res.items.is_empty() {
            return Ok((Vec::new(), res.next_page_token));
        }
        let sealed = res
            .items
            .iter()
            .map(|i| (i.address.id.clone(), i.value.clone()));
        let plain = self.open(SECRET, sealed, grant).await?;
        let mut out = Vec::new();
        for (b, i) in plain.iter().zip(res.items) {
            let s = KvSecret::decode_from_slice(b).map_err(|_| integrity(SECRET))?;
            if s.store != store {
                return Err(integrity(SECRET));
            }
            let at = Place {
                store: s.store.clone(),
                path: s.path.clone(),
                id: i.address.id.clone(),
            };
            let stored = Stored {
                secret: Some(s),
                item: i.version,
                generation: generation(&i.value).ok_or_else(|| integrity(SECRET))?,
                indexes: i.indexes,
            };
            out.push((at, stored));
        }
        Ok((out, res.next_page_token))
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
    fn the_generation_is_in_the_clear_header_of_the_two_kinds() {
        let sealed = [&[0x01, 0x07, 0, 0, 1, 2][..], &[9; 28]].concat();
        assert_eq!(generation(&sealed), Some(258));
        for bad in [
            &sealed[..5],
            &[][..],
            &[0x02, 0x07, 0, 0, 0, 1],
            &[0x01, 0x01, 0, 0, 0, 1],
        ] {
            assert_eq!(generation(bad), None);
        }
    }

    #[test]
    fn the_input_of_a_hash_keeps_the_store_and_the_name_apart() {
        assert_ne!(hashed("a", "b/c"), hashed("a", "b"));
        assert_ne!(hashed("ab", "c"), hashed("a", "bc"));
    }
}

//! The routes of `KvService` (ADR 0081): `POST /sluis.kv.v2alpha1.KvService/<Method>`, the Connect protocol's unary call with
//! the JSON codec.
//!
//! `entry` parses the body against the closed list of the method's request, builds the typed request, passes the
//! `Authorization` header on as it came and calls `kv`. It vouches for nothing in that header: `kv` verifies the token and
//! asks `policy`. The answer is the typed reply as proto3 JSON. No value, name or token of a request is logged or recorded here.

use std::collections::HashSet;
use std::fmt;

use connectrpc::ConnectError;
use connectrpc::client::CallOptions;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sluis_proto::sluis::kv::v2alpha1 as pb;
use sluis_proto::sluis::kv::v2alpha1::KvServiceClient;

use crate::params::Bad;
use crate::routes;
use crate::search::camel;

/// What every path of the service begins with.
pub(crate) const PREFIX: &str = "/sluis.kv.v2alpha1.KvService/";

/// The largest body of a `Put`: a value of 256 KiB (ADR 0047) is 349,528 characters of base64, and the names, the request id
/// and the JSON around them need little. A value over the limit that still fits is refused by `kv`.
pub(crate) const PUT_BODY_MAX: usize = 384 * 1024;
/// The largest body of a `PutMetadata`: 64 pairs of a name of 128 bytes and a value of 512 (kv.proto).
const METADATA_BODY_MAX: usize = 64 * 1024;
/// The largest body of any other call: names, up to 100 version numbers or a page token.
const BODY_MAX: usize = 16 * 1024;

type Client = KvServiceClient<sluis_kit::Transport>;

/// A method of the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Method {
    Get,
    Put,
    List,
    Delete,
    Undelete,
    Destroy,
    GetMetadata,
    PutMetadata,
    Rewrap,
}

impl Method {
    /// The method of a path below [`PREFIX`].
    pub(crate) fn of(name: &str) -> Option<Self> {
        Some(match name {
            "Get" => Self::Get,
            "Put" => Self::Put,
            "List" => Self::List,
            "Delete" => Self::Delete,
            "Undelete" => Self::Undelete,
            "Destroy" => Self::Destroy,
            "GetMetadata" => Self::GetMetadata,
            "PutMetadata" => Self::PutMetadata,
            "Rewrap" => Self::Rewrap,
            _ => return None,
        })
    }

    pub(crate) const fn body_max(self) -> usize {
        match self {
            Self::Put => PUT_BODY_MAX,
            Self::PutMetadata => METADATA_BODY_MAX,
            _ => BODY_MAX,
        }
    }

    const fn names(self) -> &'static [&'static str] {
        match self {
            Self::Get => routes::KV_GET,
            Self::Put => routes::KV_PUT,
            Self::List => routes::KV_LIST,
            Self::Delete => routes::KV_DELETE,
            Self::Undelete => routes::KV_UNDELETE,
            Self::Destroy => routes::KV_DESTROY,
            Self::GetMetadata => routes::KV_GET_METADATA,
            Self::PutMetadata => routes::KV_PUT_METADATA,
            Self::Rewrap => routes::KV_REWRAP,
        }
    }
}

/// A JSON value in which no object names a member twice, at any depth: two readers would not agree on which one counts.
struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(UniqueVisitor).map(Unique)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Unique(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut seen = HashSet::new();
        let mut out = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            if !seen.insert(name.clone()) {
                return Err(A::Error::custom(REPEATED));
            }
            let Unique(v) = map.next_value()?;
            out.insert(name, v);
        }
        Ok(Value::Object(out))
    }
}

const REPEATED: &str = "a repeated member";

/// Every member of `o` is on `names`, by its proto name or its JSON name, and not by both.
fn closed(o: &Map<String, Value>, names: &[&str]) -> Result<(), Bad> {
    let known = |k: &String| names.iter().any(|a| *a == k || camel(a) == *k);
    if !o.keys().all(known) {
        return Err(Bad::Unknown);
    }
    if names
        .iter()
        .any(|a| camel(a) != *a && o.contains_key(*a) && o.contains_key(&camel(a)))
    {
        return Err(Bad::Duplicate);
    }
    Ok(())
}

/// The body as the object of one request whose members are `names`, each named once.
pub(crate) fn object(raw: &[u8], names: &[&str]) -> Result<Value, Bad> {
    let Unique(v) = serde_json::from_slice(raw).map_err(|e| {
        // The one message of our own says which refusal it is; a message of the parser may quote the body and is dropped.
        if e.to_string().starts_with(REPEATED) {
            Bad::Duplicate
        } else {
            Bad::Syntax
        }
    })?;
    let Value::Object(o) = &v else {
        return Err(Bad::Syntax);
    };
    closed(o, names)?;
    Ok(v)
}

/// The message inside a `PutMetadata` is closed too.
fn custom_metadata(v: &Value) -> Result<(), Bad> {
    for name in ["custom_metadata", "customMetadata"] {
        if let Some(Value::Object(m)) = v.get(name) {
            closed(m, routes::KV_CUSTOM_METADATA)?;
        }
    }
    Ok(())
}

/// A request of the service, typed.
#[derive(Debug)]
pub(crate) enum Request {
    Get(pb::GetRequest),
    Put(pb::PutRequest),
    List(pb::ListRequest),
    Delete(pb::DeleteRequest),
    Undelete(pb::UndeleteRequest),
    Destroy(pb::DestroyRequest),
    GetMetadata(pb::GetMetadataRequest),
    PutMetadata(pb::PutMetadataRequest),
    Rewrap(pb::RewrapRequest),
}

pub(crate) fn typed<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, Bad> {
    serde_json::from_value(v).map_err(|_| Bad::Syntax)
}

/// The request of the body. `key` is the `Idempotency-Key` header, which is copied into `request_id` of a `Put` (kv.proto) and
/// refused when the body names another one (contracts.md "Idempotency").
pub(crate) fn request(method: Method, raw: &[u8], key: Option<&str>) -> Result<Request, Bad> {
    let v = object(raw, method.names())?;
    if method == Method::PutMetadata {
        custom_metadata(&v)?;
    }
    Ok(match method {
        Method::Get => Request::Get(typed(v)?),
        Method::Put => {
            let mut q: pb::PutRequest = typed(v)?;
            if let Some(key) = key {
                if q.request_id.is_empty() {
                    key.clone_into(&mut q.request_id);
                } else if q.request_id != key {
                    return Err(Bad::Duplicate);
                }
            }
            Request::Put(q)
        }
        Method::List => Request::List(typed(v)?),
        Method::Delete => Request::Delete(typed(v)?),
        Method::Undelete => Request::Undelete(typed(v)?),
        Method::Destroy => Request::Destroy(typed(v)?),
        Method::GetMetadata => Request::GetMetadata(typed(v)?),
        Method::PutMetadata => Request::PutMetadata(typed(v)?),
        Method::Rewrap => Request::Rewrap(typed(v)?),
    })
}

/// The JSON of an answer. An answer that cannot be written is an internal error, never a part of one.
fn json<T: serde::Serialize>(reply: &T) -> Result<Vec<u8>, ConnectError> {
    serde_json::to_vec(reply).map_err(|_| ConnectError::internal("reply"))
}

/// Calls `kv` and gives its answer as JSON.
pub(crate) async fn call(
    client: &Client,
    request: Request,
    opts: CallOptions,
) -> Result<Vec<u8>, ConnectError> {
    match request {
        Request::Get(r) => json(&client.get_with_options(r, opts).await?.into_owned()),
        Request::Put(r) => json(&client.put_with_options(r, opts).await?.into_owned()),
        Request::List(r) => json(&client.list_with_options(r, opts).await?.into_owned()),
        Request::Delete(r) => json(&client.delete_with_options(r, opts).await?.into_owned()),
        Request::Undelete(r) => json(&client.undelete_with_options(r, opts).await?.into_owned()),
        Request::Destroy(r) => json(&client.destroy_with_options(r, opts).await?.into_owned()),
        Request::GetMetadata(r) => json(
            &client
                .get_metadata_with_options(r, opts)
                .await?
                .into_owned(),
        ),
        Request::PutMetadata(r) => json(
            &client
                .put_metadata_with_options(r, opts)
                .await?
                .into_owned(),
        ),
        Request::Rewrap(r) => json(&client.rewrap_with_options(r, opts).await?.into_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(method: Method, body: &str) -> Bad {
        request(method, body.as_bytes(), None).unwrap_err()
    }

    #[test]
    fn a_put_is_read_by_proto_names_and_by_json_names() {
        for body in [
            r#"{"store":"dev","path":"a/b","data":"e30=","cas":"0","request_id":"r"}"#,
            r#"{"store":"dev","path":"a/b","data":"e30=","cas":0,"requestId":"r"}"#,
        ] {
            let Ok(Request::Put(q)) = request(Method::Put, body.as_bytes(), None) else {
                panic!("{body}");
            };
            assert_eq!(
                (q.store.as_str(), q.path.as_str(), q.data.as_slice()),
                ("dev", "a/b", b"{}".as_slice())
            );
            assert_eq!((q.cas, q.request_id.as_str()), (Some(0), "r"));
        }
    }

    #[test]
    fn what_the_contract_does_not_have_is_refused() {
        assert_eq!(bad(Method::Get, r#"{"stor":"dev"}"#), Bad::Unknown);
        assert_eq!(bad(Method::Get, r#"{"store":"a","data":""}"#), Bad::Unknown);
        assert_eq!(bad(Method::Get, r#"{"store":1}"#), Bad::Syntax);
        assert_eq!(bad(Method::Get, "[]"), Bad::Syntax);
        assert_eq!(bad(Method::Get, "not json"), Bad::Syntax);
        assert_eq!(
            bad(Method::Get, r#"{"store":"a","store":"b"}"#),
            Bad::Duplicate
        );
        assert_eq!(
            bad(Method::Put, r#"{"request_id":"a","requestId":"a"}"#),
            Bad::Duplicate
        );
        assert_eq!(
            bad(
                Method::PutMetadata,
                r#"{"custom_metadata":{"pairs":{"a":"1","a":"2"}}}"#
            ),
            Bad::Duplicate
        );
        assert_eq!(
            bad(
                Method::PutMetadata,
                r#"{"customMetadata":{"pairs":{},"x":1}}"#
            ),
            Bad::Unknown
        );
    }

    /// `sluis kv metadata` sends zero, false and no pair to change a setting, and leaves out what stays as it is.
    #[test]
    fn a_setting_that_is_given_empty_is_not_one_that_is_left_out() {
        let read = |body: &str| match request(Method::PutMetadata, body.as_bytes(), None) {
            Ok(Request::PutMetadata(q)) => q,
            _ => panic!("{body}"),
        };
        let q = read(
            r#"{"max_versions":0,"cas_required":false,"delete_version_after":"0s","custom_metadata":{}}"#,
        );
        assert_eq!((q.max_versions, q.cas_required), (Some(0), Some(false)));
        assert!(q.delete_version_after.as_option().is_some());
        assert!(q.custom_metadata.as_option().is_some());
        let q = read(r#"{"if_match":"e"}"#);
        assert_eq!((q.max_versions, q.cas_required), (None, None));
        assert!(q.delete_version_after.as_option().is_none());
        assert!(q.custom_metadata.as_option().is_none());
    }

    #[test]
    fn the_idempotency_key_becomes_the_request_id_and_may_not_differ_from_it() {
        let id = |body: &str, key| match request(Method::Put, body.as_bytes(), key) {
            Ok(Request::Put(q)) => Ok(q.request_id),
            Ok(_) => panic!("not a put"),
            Err(e) => Err(e),
        };
        assert_eq!(id("{}", Some("k")), Ok("k".into()));
        assert_eq!(id(r#"{"request_id":"k"}"#, Some("k")), Ok("k".into()));
        assert_eq!(id(r#"{"request_id":"r"}"#, Some("k")), Err(Bad::Duplicate));
    }

    #[test]
    fn the_largest_value_fits_the_body_of_a_put() {
        let base64 = (256 * 1024_usize).div_ceil(3) * 4;
        assert!(PUT_BODY_MAX >= base64 + 4096);
    }
}

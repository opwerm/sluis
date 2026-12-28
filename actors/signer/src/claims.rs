//! The claims a caller asks `signer` to sign (ADR 0020 "The claims of a token").
//!
//! A token carries a fixed set of claims and a claim outside the set is not issued. The check is in
//! two parts: the shape here, which needs no config, and the facts against the config (the issuer,
//! the audience, the lifetime), which the service decides with the values this module hands it.
//! The payload that is signed is built from the claims that passed, never from the caller's bytes,
//! so what was checked is what is signed: a repeated member, an escape or a number written another
//! way cannot make the two differ.
//!
//! Every refusal names a field path of the closed list below and never a value.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

/// The most bytes of claims a caller may send.
pub const CLAIMS_MAX: usize = 16 << 10;
/// The longest lifetime of any token (ADR 0020 "Lifetimes": the built-in maximum of one hour).
pub const HARD_CAP_SECS: i64 = 3600;
/// How far `iat` may be from the clock of `signer`, in seconds. A caller signs at once, so a larger
/// gap is a caller that tries to move the window of the lifetime.
pub const IAT_SKEW_SECS: i64 = 60;
/// The largest integer a JSON number may carry without loss (RFC 7493 section 2.2).
const SAFE_INT: i64 = (1 << 53) - 1;

/// The longest lifetime of an access token of an agent session when `TokenLifetime.agent_access_token` says none (ADR
/// 0018, "Agent sessions").
pub const AGENT_CAP_SECS: i64 = 1800;
/// The longest it may say: a longer value is cut to this.
pub const AGENT_MAX_CAP_SECS: i64 = HARD_CAP_SECS;
/// The longest lifetime of an agent's access token whose `scope` holds a scope that changes something.
pub const AGENT_CHANGES_CAP_SECS: i64 = 300;
/// The most scopes a token carries, and the longest name of one: what one resource may declare.
const SCOPES_MAX: usize = 16;
const SCOPE_NAME_MAX: usize = 64;

/// Whose sessions a client has (ADR 0018, "The classes"), as its declaration says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A person's own: the client declares no class, or `human`.
    Person,
    /// An agent that acts for a person: `agent`.
    Agent,
    /// A word this version does not know. It gets no token that stands for a person.
    Unknown,
}

/// The type of the token: the `typ` header of the JWS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Typ {
    /// An ID token (OpenID Connect Core 1.0 section 2): `typ` is `JWT`.
    Id,
    /// A JWT access token (RFC 9068 section 2.1): `typ` is `at+jwt`.
    Access,
    /// A logout token (OpenID Connect Back-Channel Logout 1.0 section 2.4): `typ` is `logout+jwt`.
    Logout,
}

/// The longest lifetime of a logout token, whatever the client's `ttl_cap` says (ADR 0060: at most two
/// minutes). It is sent at once, and a retry carries a new one.
pub const LOGOUT_CAP_SECS: i64 = 120;
/// The one member of the `events` claim of a logout token (Back-Channel Logout 1.0 section 2.4).
pub const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

impl Typ {
    /// The value of the header, or `None` for a type `signer` does not issue.
    #[must_use]
    pub fn parse(typ: &str) -> Option<Self> {
        match typ {
            "JWT" => Some(Self::Id),
            "at+jwt" => Some(Self::Access),
            "logout+jwt" => Some(Self::Logout),
            _ => None,
        }
    }

    /// The `typ` header.
    #[must_use]
    pub fn header(self) -> &'static str {
        match self {
            Self::Id => "JWT",
            Self::Access => "at+jwt",
            Self::Logout => "logout+jwt",
        }
    }
}

/// A claim that does not fit: the path of the field, never its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bad(pub &'static str);

/// The shape of one claim.
#[derive(Clone, Copy)]
enum Shape {
    /// A non-empty string without control characters, at most this many bytes.
    Text(usize),
    /// A whole number between 0 and 2^53 - 1.
    Time,
    /// A boolean.
    Flag,
    /// An array of authentication method references (RFC 8176): short non-empty strings.
    Methods,
    /// An array of grant names, `<scope>:<thing>:<role>` or `<scope>:<vendor>:<project>:<customer>:<role>`, each written
    /// with the delimiter of the audience when it declares one (ADR 0020 "Grant names and the vocabulary", "The claims of a
    /// token"; ADR 0055).
    Groups,
    /// The `events` of a logout token: an object with the one member [`LOGOUT_EVENT`], an empty object.
    LogoutEvent,
    /// The `act` of RFC 8693 section 4.1 as ADR 0097 fixes it: an object with the one member `sub`, so never nested.
    Actor,
    /// The `scope` of RFC 9068 section 2.2.3: scope names with one space between two, at least one and none twice.
    Scope,
}

/// How a claim may appear in a token of a type.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    Required,
    Optional,
    Never,
}

/// One row of the table of ADR 0020: a claim, its shape, and its presence in each type.
struct Claim {
    name: &'static str,
    path: &'static str,
    shape: Shape,
    id: Need,
    access: Need,
}

use Need::{Never, Optional, Required};
use Shape::{Actor, Flag, Groups, Methods, Scope, Text, Time};

/// The table of ADR 0020 "The claims of a token". `cnf` is not here: the first working version issues
/// bearer tokens only (ADR 0020 "Binding"), so a token that asks for a confirmation key is refused as
/// a claim outside the set that can be issued.
const TABLE: &[Claim] = &[
    Claim {
        name: "iss",
        path: "claims.iss",
        shape: Text(512),
        id: Required,
        access: Required,
    },
    Claim {
        name: "sub",
        path: "claims.sub",
        shape: Text(512),
        id: Required,
        access: Required,
    },
    Claim {
        name: "aud",
        path: "claims.aud",
        shape: Text(512),
        id: Required,
        access: Required,
    },
    Claim {
        name: "exp",
        path: "claims.exp",
        shape: Time,
        id: Required,
        access: Required,
    },
    Claim {
        name: "iat",
        path: "claims.iat",
        shape: Time,
        id: Required,
        access: Required,
    },
    Claim {
        name: "jti",
        path: "claims.jti",
        shape: Text(128),
        id: Never,
        access: Required,
    },
    Claim {
        name: "client_id",
        path: "claims.client_id",
        shape: Text(512),
        id: Never,
        access: Required,
    },
    Claim {
        name: "nonce",
        path: "claims.nonce",
        shape: Text(512),
        id: Optional,
        access: Never,
    },
    Claim {
        name: "auth_time",
        path: "claims.auth_time",
        shape: Time,
        id: Optional,
        access: Optional,
    },
    Claim {
        name: "acr",
        path: "claims.acr",
        shape: Text(256),
        id: Optional,
        access: Optional,
    },
    Claim {
        name: "amr",
        path: "claims.amr",
        shape: Methods,
        id: Optional,
        access: Optional,
    },
    Claim {
        name: "sid",
        path: "claims.sid",
        shape: Text(128),
        id: Optional,
        access: Optional,
    },
    Claim {
        name: "groups",
        path: "claims.groups",
        shape: Groups,
        id: Optional,
        access: Optional,
    },
    // The two of an agent session come together or not at all (ADR 0097), which `shape_with` holds.
    Claim {
        name: "act",
        path: "claims.act",
        shape: Actor,
        id: Never,
        access: Optional,
    },
    Claim {
        name: "scope",
        path: "claims.scope",
        shape: Scope,
        id: Never,
        access: Optional,
    },
    Claim {
        name: "email",
        path: "claims.email",
        shape: Text(320),
        id: Optional,
        access: Never,
    },
    Claim {
        name: "email_verified",
        path: "claims.email_verified",
        shape: Flag,
        id: Optional,
        access: Never,
    },
    Claim {
        name: "name",
        path: "claims.name",
        shape: Text(512),
        id: Optional,
        access: Never,
    },
    Claim {
        name: "preferred_username",
        path: "claims.preferred_username",
        shape: Text(512),
        id: Optional,
        access: Never,
    },
];

/// The closed table of a logout token (ADR 0060; Back-Channel Logout 1.0 section 2.4): these claims, all
/// required, and no other. It has no `sub`, because the `sid` names what ended, and no `nonce`, which the
/// specification forbids so that a logout token cannot pass for an ID token.
const LOGOUT: &[(&str, &str, Shape)] = &[
    ("iss", "claims.iss", Text(512)),
    ("aud", "claims.aud", Text(512)),
    ("exp", "claims.exp", Time),
    ("iat", "claims.iat", Time),
    ("jti", "claims.jti", Text(128)),
    ("sid", "claims.sid", Text(128)),
    ("events", "claims.events", Shape::LogoutEvent),
];

/// The claims a type may carry: name, path, shape and need.
fn table(typ: Typ) -> Vec<(&'static str, &'static str, Shape, Need)> {
    match typ {
        Typ::Id => TABLE
            .iter()
            .map(|c| (c.name, c.path, c.shape, c.id))
            .collect(),
        Typ::Access => TABLE
            .iter()
            .map(|c| (c.name, c.path, c.shape, c.access))
            .collect(),
        Typ::Logout => LOGOUT.iter().map(|c| (c.0, c.1, c.2, Required)).collect(),
    }
}

/// Claims that passed the shape check.
#[derive(Debug)]
pub struct Shaped {
    /// The members, in a fixed order.
    members: Map<String, Value>,
    /// The type of the token.
    pub typ: Typ,
    /// `iss`.
    pub issuer: String,
    /// `aud`: exactly one client id (ADR 0017 "Audiences").
    pub audience: String,
    /// `client_id` of an access token.
    pub client_id: Option<String>,
    /// `act.sub`: the agent that acts for the person. With it the token is of an agent session, and has `scopes`.
    pub actor: Option<String>,
    /// The names of `scope`; empty when there is no `act`.
    pub scopes: Vec<String>,
    /// `iat` in seconds.
    pub iat: i64,
    /// `exp` in seconds.
    pub exp: i64,
}

impl Shaped {
    /// The payload of the JWS: the checked members as a JSON object (RFC 7519 section 7.1).
    #[must_use]
    pub fn payload(&self) -> Vec<u8> {
        serde_json::to_vec(&self.members).unwrap_or_default()
    }
}

/// Checks the shape of `claims_json` for a token of type `typ`.
///
/// # Errors
///
/// The path of the first claim that does not fit: a claim outside the set (`claims`), a missing or
/// forbidden one, or one of the wrong shape.
pub fn shape(typ: Typ, claims_json: &[u8]) -> Result<Shaped, Bad> {
    shape_with(typ, claims_json, Some(""))
}

/// The same check, with the delimiter that the names of `groups` are written with: `Some` of it, empty for the colon, or
/// `None` while the audience is not known yet. With `None` a group is held only to be a short printable string, and
/// [`Shaped::check_groups`] holds it to the grant name once the audience's client has been read. The audience is named by
/// the claims, so the client cannot be read before they are shaped.
///
/// # Errors
///
/// The path of the first claim that does not fit, as for [`shape`].
pub fn shape_with(typ: Typ, claims_json: &[u8], delimiter: Option<&str>) -> Result<Shaped, Bad> {
    if claims_json.len() > CLAIMS_MAX {
        return Err(Bad("claims_json"));
    }
    let Ok(Value::Object(members)) = serde_json::from_slice::<Value>(claims_json) else {
        return Err(Bad("claims_json"));
    };
    // A claim outside the set is not issued. The name of the offender is the caller's string: the
    // path stays `claims` and never repeats it.
    let table = table(typ);
    if members.keys().any(|k| !table.iter().any(|c| c.0 == k)) {
        return Err(Bad("claims"));
    }
    for (name, path, shape, need) in table {
        match (members.get(name), need) {
            (None, Required) => return Err(Bad(path)),
            (Some(_), Never) => return Err(Bad(path)),
            (Some(v), _) if !fits(shape, v, delimiter) => return Err(Bad(path)),
            _ => {}
        }
    }
    let text = |name: &str| members.get(name).and_then(Value::as_str).map(str::to_owned);
    match (members.contains_key("act"), members.contains_key("scope")) {
        (true, false) => return Err(Bad("claims.scope")),
        (false, true) => return Err(Bad("claims.act")),
        _ => {}
    }
    let actor = members
        .get("act")
        .and_then(|a| a.get("sub"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let scopes = text("scope")
        .map(|s| s.split(' ').map(str::to_owned).collect())
        .unwrap_or_default();
    let time = |name: &str| members.get(name).and_then(Value::as_i64);
    let (Some(issuer), Some(audience), Some(iat), Some(exp)) =
        (text("iss"), text("aud"), time("iat"), time("exp"))
    else {
        // Unreachable: the table made all four required and checked their shape.
        return Err(Bad("claims"));
    };
    Ok(Shaped {
        client_id: text("client_id"),
        actor,
        scopes,
        members,
        typ,
        issuer,
        audience,
        iat,
        exp,
    })
}

fn fits(shape: Shape, v: &Value, delimiter: Option<&str>) -> bool {
    match shape {
        Shape::Text(max) => v.as_str().is_some_and(|s| text_ok(s, max)),
        Shape::Time => v.as_i64().is_some_and(|n| (0..=SAFE_INT).contains(&n)),
        Shape::Flag => v.is_boolean(),
        Shape::Actor => v.as_object().is_some_and(|o| {
            o.len() == 1
                && o.get("sub")
                    .and_then(Value::as_str)
                    .is_some_and(|s| text_ok(s, 512))
        }),
        Shape::Scope => v.as_str().is_some_and(|s| {
            let mut seen = BTreeSet::new();
            s.split(' ').all(|n| {
                (1..=SCOPE_NAME_MAX).contains(&n.len())
                    && n.bytes().all(|b| b.is_ascii_graphic())
                    && seen.insert(n)
                    && seen.len() <= SCOPES_MAX
            })
        }),
        Shape::Methods => v.as_array().is_some_and(|a| {
            a.len() <= 16 && a.iter().all(|m| m.as_str().is_some_and(|s| text_ok(s, 64)))
        }),
        Shape::LogoutEvent => v.as_object().is_some_and(|o| {
            o.len() == 1
                && o.get(LOGOUT_EVENT)
                    .and_then(Value::as_object)
                    .is_some_and(Map::is_empty)
        }),
        Shape::Groups => v.as_array().is_some_and(|a| {
            let mut seen = BTreeSet::new();
            a.len() <= 512
                && a.iter().all(|g| {
                    g.as_str().is_some_and(|g| match delimiter {
                        Some(d) => grant_name(g, d),
                        None => text_ok(g, GROUP_MAX),
                    }) && seen.insert(g.as_str())
                })
        }),
    }
}

/// The longest group a token may carry before the delimiter is known: five names of 64 bytes and four delimiters of 8
/// (ADR 0055).
const GROUP_MAX: usize = 5 * 64 + 4 * 8;

fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// A grant name is `<scope>:<thing>:<role>` or `<scope>:<vendor>:<project>:<customer>:<role>`, three segments or five, each
/// 1 to 64 ASCII letters, digits, `-` and `_` (ADR 0020 "Grant names and the vocabulary", ADR 0055). Four
/// segments, six or more, and a wildcard are refused in a token. The parts are joined by `delimiter` when the audience
/// declares one, and by `:` when it does not (`delimiter` empty). The delimiter the loader accepts holds no character of a
/// segment, so the parts are found without doubt.
fn grant_name(s: &str, delimiter: &str) -> bool {
    let delimiter = if delimiter.is_empty() { ":" } else { delimiter };
    let mut count = 0;
    let all = s.split(delimiter).all(|p| {
        count += 1;
        (1..=64).contains(&p.len())
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    all && (count == 3 || count == 5)
}

impl Shaped {
    /// Holds the `groups` of the token to the grant names written with the audience's `groups_delimiter` (empty for the
    /// colon), once the audience's client is known (ADR 0020, "The claims of a token"). A token that was shaped with the
    /// delimiter already has nothing left to find.
    ///
    /// # Errors
    ///
    /// `claims.groups` when a group is not a grant name written with the delimiter.
    pub fn check_groups(&self, delimiter: &str) -> Result<(), Bad> {
        match self.members.get("groups") {
            None => Ok(()),
            Some(v) if fits(Shape::Groups, v, Some(delimiter)) => Ok(()),
            Some(_) => Err(Bad("claims.groups")),
        }
    }
}

/// Holds a token to the class of its client (ADR 0097, "Three names in a token" and "Who receives such a token"). `class`
/// is that of the client of `client_id` for an access token, and of the audience for an ID token. `resource` is the scopes
/// that the audience declares, each with whether it changes something, and `None` when the audience is not a resource client
/// with a resource that has `agents`. A logout token ends sessions and stands for nobody, so it is not held to a class.
///
/// An agent client gets an access token with `act` and `scope` and nothing else that stands for a person: no access token
/// without them and no ID token (ADR 0100). Nobody else gets `act`. The answer is the cap of an agent's token, and `None`
/// for a token without an agent. `setting` is `TokenLifetime.agent_access_token` in seconds, `None` when the
/// configuration says none.
///
/// # Errors
///
/// `claims.client_id` or `claims.aud` for a class this version does not know; `claims.aud` for an ID token of an agent
/// client and for an audience with no resource for agents; `claims.act` when the agent is missing, is not the client, or is
/// named for a client that is no agent; `claims.scope` for a scope that the audience does not declare.
pub fn check_class(
    c: &Shaped,
    class: Class,
    resource: Option<&BTreeMap<String, bool>>,
    setting: Option<i64>,
) -> Result<Option<i64>, Bad> {
    match (c.typ, class) {
        (Typ::Logout, _) | (Typ::Id, Class::Person) => Ok(None),
        (Typ::Id, _) => Err(Bad("claims.aud")),
        (Typ::Access, Class::Unknown) => Err(Bad("claims.client_id")),
        (Typ::Access, Class::Person) if c.actor.is_none() => Ok(None),
        (Typ::Access, Class::Person) => Err(Bad("claims.act")),
        (Typ::Access, Class::Agent) => {
            if c.actor.is_none() || c.actor != c.client_id {
                return Err(Bad("claims.act"));
            }
            let declared = resource.ok_or(Bad("claims.aud"))?;
            let mut changes = false;
            for scope in &c.scopes {
                changes |= *declared.get(scope).ok_or(Bad("claims.scope"))?;
            }
            let cap = setting.unwrap_or(AGENT_CAP_SECS).min(AGENT_MAX_CAP_SECS);
            Ok(Some(if changes {
                cap.min(AGENT_CHANGES_CAP_SECS)
            } else {
                cap
            }))
        }
    }
}

/// What `signer` read of the three clients of a token that a server in front got for an agent (ADR 0097, "The second
/// server").
pub struct Exchanged<'a> {
    /// The class of the client of `act.sub`; `None` when nobody registered it.
    pub agent: Option<Class>,
    /// Whether the client of `client_id` can be a server in front: a resource client that declares keys and is a person's
    /// class.
    pub front_keyed: bool,
    /// The scopes of the resources with `agents` of the client of `client_id`, `None` when it has none.
    pub front: Option<&'a BTreeMap<String, bool>>,
    /// The same of the audience.
    pub behind: Option<&'a BTreeMap<String, bool>>,
}

/// Holds a token with `act` that `exchange` asks for to the one form it may sign: a server in front got it for an agent,
/// for the server behind it. It is never the form `session` asks for, whose `client_id` is the agent, so `exchange` cannot
/// make a token of an agent session, and `signer` does not take `exchange`'s word for who the parties are. `setting` is as
/// for [`check_class`]. The answer is the cap of the token: at most 300 seconds, whatever its scopes are.
///
/// # Errors
///
/// `claims.act` when `act.sub` is the token's own client or not an agent; `claims.client_id` when that client is no server
/// in front; `claims.aud` when the audience is that client or takes no agents; `claims.scope` for a scope that either of the
/// two does not declare; `claims.sid` when there is no session.
pub fn check_exchanged(
    c: &Shaped,
    parties: &Exchanged<'_>,
    setting: Option<i64>,
) -> Result<i64, Bad> {
    if c.actor.is_none() || c.actor == c.client_id || parties.agent != Some(Class::Agent) {
        return Err(Bad("claims.act"));
    }
    let front = parties
        .front
        .filter(|_| parties.front_keyed)
        .ok_or(Bad("claims.client_id"))?;
    if c.client_id.as_deref() == Some(c.audience.as_str()) {
        return Err(Bad("claims.aud"));
    }
    let behind = parties.behind.ok_or(Bad("claims.aud"))?;
    if c.scopes
        .iter()
        .any(|s| !front.contains_key(s) || !behind.contains_key(s))
    {
        return Err(Bad("claims.scope"));
    }
    if !c.members.contains_key("sid") {
        return Err(Bad("claims.sid"));
    }
    Ok(setting
        .unwrap_or(AGENT_CAP_SECS)
        .min(AGENT_CHANGES_CAP_SECS))
}

/// Checks that `iss` is the issuer URL of the boundary (ADR 0017 "Issuers": `iss` is the issuer URL).
///
/// # Errors
///
/// `claims.iss` when it is not.
pub fn check_issuer(c: &Shaped, issuer: &str) -> Result<(), Bad> {
    if c.issuer == issuer {
        Ok(())
    } else {
        Err(Bad("claims.iss"))
    }
}

/// The lifetime cap in seconds: the earliest of the built-in maximum, the issuer's lifetime for the
/// type and the audience client's `ttl_cap` (ADR 0020 "Lifetimes"). A value of zero or less is no
/// value; the built-in maximum then stands.
#[must_use]
pub fn cap_secs(issuer_lifetime: Option<i64>, client_ttl_cap: Option<i64>) -> i64 {
    [Some(HARD_CAP_SECS), issuer_lifetime, client_ttl_cap]
        .into_iter()
        .flatten()
        .filter(|s| *s > 0)
        .min()
        .unwrap_or(HARD_CAP_SECS)
}

/// Checks `iat` and `exp` against the clock and the cap. `iat` must be now, give or take the skew,
/// so a caller cannot move the window; the token must not be over already; and `exp - iat` must not
/// pass the cap (RFC 7519 sections 4.1.4 and 4.1.6).
///
/// # Errors
///
/// `claims.iat` or `claims.exp`.
pub fn check_time(c: &Shaped, now: i64, cap: i64) -> Result<(), Bad> {
    if (c.iat - now).abs() > IAT_SKEW_SECS {
        return Err(Bad("claims.iat"));
    }
    if c.exp <= c.iat || c.exp <= now || c.exp - c.iat > cap {
        return Err(Bad("claims.exp"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn id(extra: Value) -> Vec<u8> {
        let mut m = json!({
            "iss": "https://sluis.dev.local.test", "sub": "p-1", "aud": "sluis-cli",
            "iat": 1000, "exp": 1600
        });
        if let (Some(m), Value::Object(e)) = (m.as_object_mut(), extra) {
            m.extend(e);
        }
        serde_json::to_vec(&m).unwrap()
    }

    fn access(extra: Value) -> Vec<u8> {
        let mut m = json!({
            "iss": "https://sluis.dev.local.test", "sub": "p-1", "aud": "example-app",
            "iat": 1000, "exp": 1600, "jti": "j-1", "client_id": "sluis-cli"
        });
        if let (Some(m), Value::Object(e)) = (m.as_object_mut(), extra) {
            m.extend(e);
        }
        serde_json::to_vec(&m).unwrap()
    }

    #[test]
    fn a_complete_token_of_each_type_passes() {
        let c = shape(
            Typ::Id,
            &id(
                json!({"nonce": "n", "auth_time": 990, "amr": ["pwd", "otp"],
            "groups": ["dev:app:admin"], "email": "a@example.com", "email_verified": true}),
            ),
        )
        .unwrap();
        assert_eq!(
            (c.audience.as_str(), c.iat, c.exp),
            ("sluis-cli", 1000, 1600)
        );
        let c = shape(
            Typ::Access,
            &access(json!({"sid": "s", "groups": ["all:x:operator"]})),
        )
        .unwrap();
        assert_eq!(c.client_id.as_deref(), Some("sluis-cli"));
    }

    /// The shape of a grant name is the shared one (`kits/conformance/token/grant-name-vectors.json`, ADR 0055): three
    /// segments or five, with the colon and with a delimiter in its place.
    ///
    /// verifies: REQ-POLICY-025
    #[test]
    fn a_group_is_a_grant_name_by_the_shared_vectors() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../kits/conformance/token/grant-name-vectors.json"
        ))
        .unwrap();
        for case in v["grant_names"]["accepted"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            assert!(grant_name(name, ""), "{name}");
            assert!(grant_name(&name.replace(':', "."), "."), "{name}");
        }
        for name in v["grant_names"]["refused"].as_array().unwrap() {
            let name = name.as_str().unwrap();
            assert!(!grant_name(name, ""), "{name:?}");
            assert!(!grant_name(&name.replace(':', "."), "."), "{name:?}");
        }
    }

    /// A group is a grant name written with the audience's delimiter, which is read once the audience is known: shaped
    /// without it, a group need only be a short printable string, and `check_groups` holds it to the name.
    ///
    /// verifies: REQ-TOKEN-048
    #[test]
    fn groups_are_held_to_the_delimiter_of_the_audience() {
        let with = |groups: Value| id(json!({ "groups": groups }));
        for (delimiter, good, bad) in [
            ("", "dev:app:admin", "dev.app.admin"),
            (".", "dev.app.admin", "dev:app:admin"),
            ("~~", "dev~~app~~admin", "dev~app~admin"),
        ] {
            let c = shape_with(Typ::Id, &with(json!([good])), None).unwrap();
            assert_eq!(c.check_groups(delimiter), Ok(()), "{delimiter}");
            let c = shape_with(Typ::Id, &with(json!([bad])), None).unwrap();
            assert_eq!(
                c.check_groups(delimiter),
                Err(Bad("claims.groups")),
                "{delimiter}"
            );
            assert!(shape_with(Typ::Id, &with(json!([good])), Some(delimiter)).is_ok());
            assert_eq!(
                shape_with(Typ::Id, &with(json!([bad])), Some(delimiter)).unwrap_err(),
                Bad("claims.groups")
            );
        }
        // Before the delimiter is known a group is still a string of reasonable size, and a repeat is still a repeat.
        for groups in [json!([""]), json!(["a\nb"]), json!([1]), json!(["a", "a"])] {
            assert_eq!(
                shape_with(Typ::Id, &with(groups), None).unwrap_err(),
                Bad("claims.groups")
            );
        }
        // Five segments are a grant name too (ADR 0055); four, six and an empty segment are not.
        for (delimiter, good, bad) in [
            (
                "",
                "devel:shared:keycloak:example-a:act-as",
                "devel:shared:keycloak:act-as",
            ),
            (
                ".",
                "devel.shared.keycloak.example-a.act-as",
                "devel.shared.keycloak.example-a.act-as.x",
            ),
            (
                "~~",
                "devel~~shared~~keycloak~~example-a~~act-as",
                "devel~~shared~~~~example-a~~act-as",
            ),
        ] {
            assert!(shape_with(Typ::Id, &with(json!([good])), Some(delimiter)).is_ok());
            assert_eq!(
                shape_with(Typ::Id, &with(json!([bad])), Some(delimiter)).unwrap_err(),
                Bad("claims.groups"),
                "{bad}"
            );
        }
        let five = (0..5)
            .map(|_| "a".repeat(64))
            .collect::<Vec<_>>()
            .join("~~~~~~~~");
        assert_eq!(five.len(), GROUP_MAX);
        assert!(shape_with(Typ::Id, &with(json!([five])), None).is_ok());
        let long = "a".repeat(GROUP_MAX + 1);
        assert!(shape_with(Typ::Id, &with(json!([long])), None).is_err());
        // No groups, nothing to check.
        let c = shape_with(Typ::Id, &id(json!({})), None).unwrap();
        assert_eq!(c.check_groups("."), Ok(()));
    }

    #[test]
    fn the_payload_is_built_from_the_checked_members() {
        // A repeated member: the last one wins in the parse, and the payload holds one.
        let raw = br#"{"iss":"a","iss":"https://sluis.dev.local.test","sub":"p","aud":"c","iat":1,"exp":2,"nonce":"n"}"#;
        let c = shape(Typ::Id, raw).unwrap();
        let p: Value = serde_json::from_slice(&c.payload()).unwrap();
        assert_eq!(p["iss"], "https://sluis.dev.local.test");
        assert_eq!(p["nonce"], "n");
        assert_eq!(p.as_object().unwrap().len(), 6);
    }

    /// The claims of the shared vector file (`tests/testdata/token/claims-vectors.json`): `signer` accepts each accepted
    /// claim set, refuses each refused one at the field path the file names, and its table of required and optional
    /// claims per type is the file's lists, no more and no less. `session`'s tests hold the tokens it asks for to the same
    /// file. The header `typ` of each type is the file's, and the algorithm is ES384.
    ///
    /// verifies: REQ-TOKEN-001, REQ-TOKEN-018
    #[test]
    fn the_claims_equal_the_shared_vectors() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../tests/testdata/token/claims-vectors.json"
        ))
        .unwrap();
        let typ_of = |name: &str| match name {
            "id" => Typ::Id,
            "access" => Typ::Access,
            "logout" => Typ::Logout,
            other => panic!("{other}"),
        };
        for name in ["id", "access", "logout"] {
            assert_eq!(typ_of(name).header(), v["typ"][name].as_str().unwrap());
            let names = |need: Need| {
                let mut n: Vec<&str> = table(typ_of(name))
                    .into_iter()
                    .filter(|c| c.3 == need)
                    .map(|c| c.0)
                    .collect();
                n.sort_unstable();
                n
            };
            let list = |key: &str| {
                let mut n: Vec<&str> = v["claims"][name][key]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c.as_str().unwrap())
                    .collect();
                n.sort_unstable();
                n
            };
            assert_eq!(names(Required), list("required"), "{name}: required");
            assert_eq!(names(Optional), list("optional"), "{name}: optional");
        }
        let accepted = v["accepted"].as_array().unwrap();
        let refused = v["refused"].as_array().unwrap();
        assert!(accepted.len() >= 4 && refused.len() >= 15);
        for case in accepted {
            let c = serde_json::to_vec(&case["claims"]).unwrap();
            let typ = typ_of(case["token"].as_str().unwrap());
            let shaped = shape(typ, &c).unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
            // What is signed is the checked members, the same set.
            let signed: Value = serde_json::from_slice(&shaped.payload()).unwrap();
            assert_eq!(signed, case["claims"], "{}", case["name"]);
        }
        for case in refused {
            let c = serde_json::to_vec(&case["claims"]).unwrap();
            let typ = typ_of(case["token"].as_str().unwrap());
            let path = case["path"].as_str().unwrap();
            match shape(typ, &c) {
                Err(Bad(got)) => assert_eq!(got, path, "{}", case["name"]),
                Ok(_) => panic!("{} was accepted", case["name"]),
            }
        }
    }

    /// A bounded fuzz run in the test suite (REQ-SEC-007: token parsing): the claims of both types, mutated byte by byte
    /// (a flipped, deleted, inserted or repeated byte, a cut, a doubled member), are never a panic; a set that passes is an
    /// object of the table's claims alone, with every required claim, that passes again as it is signed; and a refusal
    /// names a path of the closed list and never a value. The generator is fixed, so a failure repeats.
    ///
    /// verifies: REQ-SEC-007
    #[test]
    fn mutated_claims_never_panic_and_what_passes_is_complete() {
        let seeds: Vec<(Typ, Vec<u8>)> = vec![
            (Typ::Id, id(json!({}))),
            (
                Typ::Id,
                id(
                    json!({"nonce": "n", "auth_time": 5, "acr": "a", "amr": ["pwd"], "sid": "s", "groups": ["a:b:c"],
                          "email": "a@example.test", "email_verified": true, "name": "A", "preferred_username": "a"}),
                ),
            ),
            (Typ::Access, access(json!({}))),
            (
                Typ::Access,
                access(json!({"groups": ["a:b:c", "d:e:f"], "amr": ["pwd", "otp"], "sid": "s"})),
            ),
            (Typ::Access, agent(json!({}))),
        ];
        let paths: BTreeSet<&str> = TABLE
            .iter()
            .map(|c| c.path)
            .chain(["claims", "claims_json"])
            .collect();
        let alphabet = br#"{}[]",:0123456789\ntruefalsenull-.eE/ \u00"#;
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut passed = 0;
        for round in 0..40_000 {
            let (typ, seed) = &seeds[round % seeds.len()];
            let mut b = seed.clone();
            // A third of the rounds drop a whole member first: a byte mutation seldom leaves a name intact and gone.
            if next() % 3 == 0 {
                let mut v: Value = serde_json::from_slice(seed).unwrap();
                let o = v.as_object_mut().unwrap();
                let names: Vec<String> = o.keys().cloned().collect();
                o.remove(&names[(next() as usize) % names.len()]);
                b = serde_json::to_vec(&v).unwrap();
            }
            for _ in 0..=(next() % 4) {
                let at = (next() as usize) % (b.len() + 1);
                match next() % 5 {
                    0 if at < b.len() => b[at] ^= 1 << (next() % 8),
                    1 if at < b.len() => {
                        b.remove(at);
                    }
                    2 => b.insert(at, alphabet[(next() as usize) % alphabet.len()]),
                    3 => b.truncate(at),
                    _ => {
                        let piece = b[at.saturating_sub(12)..at].to_vec();
                        b.splice(at..at, piece);
                    }
                }
            }
            match shape(*typ, &b) {
                Ok(s) => {
                    passed += 1;
                    let signed = s.payload();
                    let v: Value = serde_json::from_slice(&signed).unwrap();
                    let o = v.as_object().unwrap();
                    assert!(o.keys().all(|k| TABLE.iter().any(|c| c.name == k)));
                    assert!(
                        TABLE
                            .iter()
                            .filter(|c| (if *typ == Typ::Id { c.id } else { c.access }) == Required)
                            .all(|c| o.contains_key(c.name))
                    );
                    assert!(shape(*typ, &signed).is_ok(), "what is signed passes again");
                }
                Err(Bad(path)) => assert!(paths.contains(path), "{path}"),
            }
        }
        assert!(
            passed > 100,
            "the run left no valid claims to check: {passed}"
        );
    }

    /// A logout token carries its seven claims and no other: no `sub`, no `nonce`, and `events` is exactly the
    /// back-channel logout event with an empty object. It lives at most two minutes.
    ///
    /// verifies: REQ-SESS-009, REQ-SESS-053
    #[test]
    fn a_logout_token_is_its_closed_set_of_claims() {
        let good = json!({
            "iss": "https://sluis.dev.local.test", "aud": "example-app", "iat": 1000, "exp": 1120,
            "jti": "j-1", "sid": "sid-1",
            "events": {LOGOUT_EVENT: {}}
        });
        let raw = serde_json::to_vec(&good).unwrap();
        let c = shape(Typ::Logout, &raw).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&c.payload()).unwrap(), good);
        for name in ["iss", "aud", "iat", "exp", "jti", "sid", "events"] {
            let mut m = good.clone();
            m.as_object_mut().unwrap().remove(name);
            let e = shape(Typ::Logout, &serde_json::to_vec(&m).unwrap()).unwrap_err();
            assert_eq!(e.0, format!("claims.{name}"));
        }
        for (name, value) in [
            ("sub", json!("p-1")),
            ("nonce", json!("n")),
            ("client_id", json!("c")),
            ("auth_time", json!(1)),
        ] {
            let mut m = good.clone();
            m[name] = value;
            assert_eq!(
                shape(Typ::Logout, &serde_json::to_vec(&m).unwrap()).unwrap_err(),
                Bad("claims"),
                "{name}"
            );
        }
        for events in [
            json!({}),
            json!([LOGOUT_EVENT]),
            json!({LOGOUT_EVENT: 1}),
            json!({LOGOUT_EVENT: {"a": 1}}),
            json!({LOGOUT_EVENT: {}, "urn:example:other": {}}),
            json!({"urn:example:other": {}}),
        ] {
            let mut m = good.clone();
            m["events"] = events.clone();
            assert_eq!(
                shape(Typ::Logout, &serde_json::to_vec(&m).unwrap()).unwrap_err(),
                Bad("claims.events"),
                "{events}"
            );
        }
        // Neither of the other types may carry `events`.
        assert_eq!(
            shape(Typ::Id, &id(json!({"events": {LOGOUT_EVENT: {}}}))).unwrap_err(),
            Bad("claims")
        );
        // At the edge of the lifetime.
        assert_eq!(check_time(&c, 1000, LOGOUT_CAP_SECS), Ok(()));
        assert_eq!(
            check_time(&c, 1119, LOGOUT_CAP_SECS),
            Err(Bad("claims.iat"))
        );
        assert_eq!(check_time(&c, 1060, LOGOUT_CAP_SECS), Ok(()));
        let long = shape(
            Typ::Logout,
            &serde_json::to_vec(&{
                let mut m = good.clone();
                m["exp"] = json!(1121);
                m
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            check_time(&long, 1000, LOGOUT_CAP_SECS),
            Err(Bad("claims.exp"))
        );
        // At `exp` by the clock of signer the token is over.
        let short = shape(
            Typ::Logout,
            &serde_json::to_vec(&{
                let mut m = good.clone();
                m["exp"] = json!(1030);
                m
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(check_time(&short, 1029, LOGOUT_CAP_SECS), Ok(()));
        assert_eq!(
            check_time(&short, 1030, LOGOUT_CAP_SECS),
            Err(Bad("claims.exp"))
        );
    }

    /// verifies: REQ-TOKEN-034, REQ-TOKEN-039
    #[test]
    fn a_claim_outside_the_set_is_not_issued() {
        for extra in [
            json!({"cnf": {"jkt": "x"}}),
            json!({"azp": "x"}),
            json!({"may_act": {}}),
        ] {
            assert_eq!(
                shape(Typ::Id, &id(extra.clone())).unwrap_err(),
                Bad("claims"),
                "{extra}"
            );
        }
    }

    fn agent(extra: Value) -> Vec<u8> {
        let mut m =
            json!({"client_id": "an-agent", "act": {"sub": "an-agent"}, "scope": "a.read b.write"});
        if let (Some(m), Value::Object(e)) = (m.as_object_mut(), extra) {
            m.extend(e);
        }
        access(m)
    }

    #[test]
    fn act_and_scope_are_on_access_tokens_only_and_come_together() {
        let c = shape(Typ::Access, &agent(json!({}))).unwrap();
        assert_eq!(c.actor.as_deref(), Some("an-agent"));
        assert_eq!(c.scopes, ["a.read", "b.write"]);
        for (extra, path) in [
            (json!({"act": {"sub": "an-agent"}}), "claims.act"),
            (json!({"scope": "a.read"}), "claims.scope"),
        ] {
            assert_eq!(
                shape(Typ::Id, &id(extra.clone())).unwrap_err(),
                Bad(path),
                "{extra}"
            );
        }
        // A logout token has a closed table of its own, which holds neither.
        for name in ["act", "scope"] {
            let m = json!({"iss": "i", "aud": "a", "iat": 1, "exp": 2, "jti": "j", "sid": "s",
                           "events": {LOGOUT_EVENT: {}}, name: "x"});
            assert_eq!(
                shape(Typ::Logout, &serde_json::to_vec(&m).unwrap()).unwrap_err(),
                Bad("claims")
            );
        }
        assert_eq!(
            shape(Typ::Access, &access(json!({"act": {"sub": "a"}}))).unwrap_err(),
            Bad("claims.scope")
        );
        assert_eq!(
            shape(Typ::Access, &access(json!({"scope": "a.read"}))).unwrap_err(),
            Bad("claims.act")
        );
    }

    #[test]
    fn act_is_one_subject_and_never_nested() {
        for act in [
            json!(null),
            json!("an-agent"),
            json!([{"sub": "an-agent"}]),
            json!({}),
            json!({"sub": ""}),
            json!({"sub": 1}),
            json!({"client_id": "an-agent"}),
            json!({"sub": "an-agent", "iss": "x"}),
            json!({"sub": "an-agent", "act": {"sub": "another"}}),
        ] {
            assert_eq!(
                shape(Typ::Access, &agent(json!({"act": act.clone()}))).unwrap_err(),
                Bad("claims.act"),
                "{act}"
            );
        }
    }

    #[test]
    fn a_scope_is_names_with_one_space_between_and_none_twice() {
        let sixteen = (0..16).map(|i| format!("s{i}")).collect::<Vec<_>>();
        assert!(shape(Typ::Access, &agent(json!({"scope": sixteen.join(" ")}))).is_ok());
        for scope in [
            json!(null),
            json!(["a.read"]),
            json!(""),
            json!(" "),
            json!(" a"),
            json!("a "),
            json!("a  b"),
            json!("a\tb"),
            json!("a b a"),
            json!("a".repeat(65)),
            json!(format!("{} s16", sixteen.join(" "))),
        ] {
            assert_eq!(
                shape(Typ::Access, &agent(json!({"scope": scope.clone()}))).unwrap_err(),
                Bad("claims.scope"),
                "{scope}"
            );
        }
    }

    #[test]
    fn a_token_is_held_to_the_class_of_its_client() {
        let declared = BTreeMap::from([("a.read".to_owned(), false), ("b.write".to_owned(), true)]);
        let at = |v: Vec<u8>| shape(Typ::Access, &v).unwrap();
        let check = |v: Vec<u8>, class| check_class(&at(v), class, Some(&declared), None);
        // The setting is the cap, cut to the maximum, and a changing scope keeps its five minutes under it.
        for (setting, reads, changes) in [
            (600, 600, AGENT_CHANGES_CAP_SECS),
            (2700, 2700, AGENT_CHANGES_CAP_SECS),
            (7200, AGENT_MAX_CAP_SECS, AGENT_CHANGES_CAP_SECS),
            (120, 120, 120),
        ] {
            let of = |v| check_class(&at(v), Class::Agent, Some(&declared), Some(setting));
            assert_eq!(of(agent(json!({"scope": "a.read"}))), Ok(Some(reads)));
            assert_eq!(of(agent(json!({}))), Ok(Some(changes)));
        }
        // An agent: the cap is the shorter one once a scope in the token changes something.
        assert_eq!(
            check(agent(json!({"scope": "a.read"})), Class::Agent),
            Ok(Some(AGENT_CAP_SECS))
        );
        assert_eq!(
            check(agent(json!({})), Class::Agent),
            Ok(Some(AGENT_CHANGES_CAP_SECS))
        );
        assert_eq!(check(access(json!({})), Class::Person), Ok(None));
        for (token, class, path) in [
            // An agent client gets no token that looks like a person's.
            (
                access(json!({"client_id": "an-agent"})),
                Class::Agent,
                "claims.act",
            ),
            (
                agent(json!({"act": {"sub": "another"}})),
                Class::Agent,
                "claims.act",
            ),
            (agent(json!({})), Class::Person, "claims.act"),
            (agent(json!({})), Class::Unknown, "claims.client_id"),
            (access(json!({})), Class::Unknown, "claims.client_id"),
            (
                agent(json!({"scope": "a.read c.read"})),
                Class::Agent,
                "claims.scope",
            ),
        ] {
            assert_eq!(check(token, class), Err(Bad(path)), "{class:?} {path}");
        }
        assert_eq!(
            check_class(&at(agent(json!({}))), Class::Agent, None, None),
            Err(Bad("claims.aud"))
        );
        let signin = shape(Typ::Id, &id(json!({}))).unwrap();
        assert_eq!(check_class(&signin, Class::Person, None, None), Ok(None));
        for class in [Class::Agent, Class::Unknown] {
            assert_eq!(
                check_class(&signin, class, None, None),
                Err(Bad("claims.aud"))
            );
        }
    }

    #[test]
    fn the_agent_caps_are_the_ones_of_the_shared_file() {
        let f: serde_json::Value = serde_json::from_str(include_str!(
            "../../../kits/conformance/token/agent-limits.json"
        ))
        .unwrap();
        let n = |k: &str| f["access_token"][k].as_i64();
        assert_eq!(n("default"), Some(AGENT_CAP_SECS));
        assert_eq!(n("maximum"), Some(AGENT_MAX_CAP_SECS));
        assert_eq!(n("changing_scope_maximum"), Some(AGENT_CHANGES_CAP_SECS));
    }

    /// verifies: REQ-TOKEN-022
    #[test]
    fn a_claim_that_the_type_does_not_carry_is_refused() {
        assert_eq!(
            shape(Typ::Id, &id(json!({"jti": "x"}))).unwrap_err(),
            Bad("claims.jti")
        );
        assert_eq!(
            shape(Typ::Id, &id(json!({"client_id": "x"}))).unwrap_err(),
            Bad("claims.client_id")
        );
        assert_eq!(
            shape(Typ::Access, &access(json!({"nonce": "x"}))).unwrap_err(),
            Bad("claims.nonce")
        );
        assert_eq!(
            shape(Typ::Access, &access(json!({"email": "a@example.com"}))).unwrap_err(),
            Bad("claims.email")
        );
        assert_eq!(
            shape(Typ::Access, &access(json!({"name": "A"}))).unwrap_err(),
            Bad("claims.name")
        );
    }

    /// verifies: REQ-TOKEN-018
    #[test]
    fn a_missing_required_claim_is_refused() {
        for name in ["iss", "sub", "aud", "exp", "iat"] {
            let mut m: Value = serde_json::from_slice(&id(json!({}))).unwrap();
            m.as_object_mut().unwrap().remove(name);
            let e = shape(Typ::Id, &serde_json::to_vec(&m).unwrap()).unwrap_err();
            assert_eq!(e.0, format!("claims.{name}"));
        }
        for name in ["jti", "client_id"] {
            let mut m: Value = serde_json::from_slice(&access(json!({}))).unwrap();
            m.as_object_mut().unwrap().remove(name);
            assert_eq!(
                shape(Typ::Access, &serde_json::to_vec(&m).unwrap())
                    .unwrap_err()
                    .0,
                format!("claims.{name}")
            );
        }
    }

    /// verifies: REQ-TOKEN-003
    #[test]
    fn a_claim_of_the_wrong_shape_is_refused() {
        let bad = [
            ("iss", json!(1)),
            ("aud", json!(["a", "b"])),
            ("aud", json!("")),
            ("sub", json!(null)),
            ("exp", json!(1600.5)),
            ("exp", json!("1600")),
            ("exp", json!(-1)),
            ("iat", json!(1.0e3)),
            ("exp", json!(9_007_199_254_740_993_i64)),
            ("auth_time", json!(true)),
            ("amr", json!("pwd")),
            ("amr", json!([1])),
            ("groups", json!("a:b:c")),
            ("groups", json!(["a:b"])),
            ("groups", json!(["a:b:c:d"])),
            ("groups", json!(["*:b:c"])),
            ("groups", json!(["a:b:c", "a:b:c"])),
            ("groups", json!([""])),
            ("sub", json!("a\nb")),
            ("email_verified", json!("true")),
        ];
        for (name, v) in bad {
            let e = shape(Typ::Id, &id(json!({ name: v.clone() }))).unwrap_err();
            assert_eq!(e.0, format!("claims.{name}"), "{name}: {v}");
        }
    }

    #[test]
    fn the_input_must_be_one_bounded_json_object() {
        for raw in [&b"[]"[..], b"1", b"null", b"{", b"", b"{} {}"] {
            assert_eq!(shape(Typ::Id, raw).unwrap_err(), Bad("claims_json"));
        }
        let big = vec![b' '; CLAIMS_MAX + 1];
        assert_eq!(shape(Typ::Id, &big).unwrap_err(), Bad("claims_json"));
    }

    #[test]
    fn the_cap_is_the_earliest_of_the_limits() {
        assert_eq!(cap_secs(None, None), 3600);
        assert_eq!(cap_secs(Some(600), None), 600);
        assert_eq!(cap_secs(Some(600), Some(300)), 300);
        assert_eq!(
            cap_secs(Some(7200), Some(10_000)),
            3600,
            "a limit above the maximum is not a limit"
        );
        assert_eq!(cap_secs(Some(0), Some(-5)), 3600, "zero is no value");
    }

    /// The cap is the one of the shared vectors (`kits/conformance/token/lifetime-vectors.json`), which `kits/go/lifetime`
    /// and so session and exchange are held to: the earliest of the maximum, the issuer's lifetime and the audience's caps
    /// (the client's, and a resource's), whatever the end of a chain or a proof says. signer sees one cap of the audience,
    /// so the shorter of the client's and the resource's is the one it is given.
    ///
    /// verifies: REQ-TOKEN-037, REQ-TOKEN-049
    #[test]
    fn the_cap_is_the_one_of_the_shared_vectors() {
        const VECTORS: &str = include_str!("../../../kits/conformance/token/lifetime-vectors.json");
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(v["maximum"].as_i64(), Some(HARD_CAP_SECS));
        let cases = v["expiry"].as_array().unwrap();
        assert!(!cases.is_empty());
        for c in cases {
            let secs = |k: &str| c.get(k).and_then(serde_json::Value::as_i64);
            let audience = [secs("client_ttl_cap"), secs("resource_ttl_cap")]
                .into_iter()
                .flatten()
                .filter(|s| *s > 0)
                .min();
            assert_eq!(
                Some(cap_secs(secs("issuer"), audience)),
                secs("cap"),
                "{}",
                c["name"]
            );
        }
    }

    #[test]
    fn the_lifetime_stays_inside_the_cap_and_the_window_stays_at_now() {
        let c = |iat, exp| Shaped {
            iat,
            exp,
            ..shape(Typ::Id, &id(json!({}))).unwrap()
        };
        assert!(check_time(&c(1000, 1600), 1000, 600).is_ok());
        assert_eq!(
            check_time(&c(1000, 1601), 1000, 600),
            Err(Bad("claims.exp"))
        );
        assert_eq!(
            check_time(&c(1000, 1000), 1000, 600),
            Err(Bad("claims.exp"))
        );
        assert_eq!(
            check_time(&c(1000, 1500), 2000, 600),
            Err(Bad("claims.iat")),
            "iat far in the past"
        );
        assert_eq!(
            check_time(&c(2000, 2500), 1000, 600),
            Err(Bad("claims.iat")),
            "iat far ahead"
        );
        assert!(check_time(&c(1060, 1600), 1000, 600).is_ok());
        assert_eq!(
            check_time(&c(940, 990), 1000, 600),
            Err(Bad("claims.exp")),
            "already over"
        );
    }

    #[test]
    fn the_issuer_must_be_the_boundarys() {
        let c = shape(Typ::Id, &id(json!({}))).unwrap();
        assert!(check_issuer(&c, "https://sluis.dev.local.test").is_ok());
        assert_eq!(
            check_issuer(&c, "https://sluis.prod.local.test"),
            Err(Bad("claims.iss"))
        );
        assert_eq!(
            check_issuer(&c, "https://sluis.dev.local.test/"),
            Err(Bad("claims.iss"))
        );
    }

    #[test]
    fn only_two_types_are_issued() {
        assert_eq!(Typ::parse("JWT"), Some(Typ::Id));
        assert_eq!(Typ::parse("at+jwt"), Some(Typ::Access));
        for t in ["", "jwt", "AT+JWT", "JWS", "secevent+jwt", "at+JWT"] {
            assert_eq!(Typ::parse(t), None, "{t}");
        }
    }
}

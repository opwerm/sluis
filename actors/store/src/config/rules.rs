//! store@'s rules of a config set, as the hook of atoom's state block (ADR 0066, step S3; atoom record 0032).
//!
//! The block loads every signed document itself: it verifies it, parses each item of a typed kind into the kind's message,
//! applies the message's protovalidate rules (proto/sluis/config/v2alpha1/config.proto) and serves the item as the message's
//! bytes. An opaque kind (Policy, GrantVocabulary) is one item, `default`, with the payload as it is. Every config kind has a
//! document, and an empty one (`{}`, no item) is a kind the boundary does not configure. Before the block serves a snapshot,
//! and before every reload swap, it asks [`SetRules`]: this module holds what a message cannot state.
//!
//! - The rules of one item that its annotations do not say: a URL with user information, the label and the public halves of
//!   a pair, a lifetime within its built-in cap, a client's profile that fits its kind, and the like (signed-config.md "The
//!   payload", step 6).
//! - The rules that span kinds (signed-config.md "The snapshot"): the boundary is the one of the bootstrap file, a declared
//!   kind has its items, the URL floors of the environment, the names a client requires are the vocabulary's, and the acr
//!   values a set asks for are the ones the Boundary lists.
//!
//! A refusal names the kind, the item, the path and the rule, never a value.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atoom_blocks_state::address::{valid_id_part, valid_part};
use atoom_blocks_state::hooks::{ConfigSet, Snapshot};
use atoom_blocks_state::secret::secret_name;
use buffa::Message;
use buffa_types::google::protobuf::Duration as PbDuration;
use sluis_backup::pair::{self, PairRecipient};
use sluis_proto::sluis::config::v2alpha1 as pb;
use sluis_registry::Class;
use sluis_store::{programid, ratebound};

use super::explain::is_unsafe;

/// The id of the one item of a singleton kind (decision D-17).
pub const SINGLETON_ID: &str = "default";
/// The built-in cap of an access token (kinds.yaml, group TokenLifetime): config sits inside it.
pub const ACCESS_TOKEN_CAP: Duration = Duration::from_secs(3600);
/// The built-in cap of a person's session and of the idle limit of its refresh token (ADR 0018, "Human sessions": 24
/// hours, v1's absolute limit); config sits inside it. session holds the same maximum (`maxSession` in
/// actors/session) and cuts a value above it, so a file the check passes is read as written.
pub const SESSION_CAP: Duration = Duration::from_secs(24 * 3600);
/// The built-in maximum of key@'s cache of opened data keys (ADR 0006, "The cache" and "Floors in code"): a KeyPlan
/// may shorten it and never lengthen it. key@'s reader of the payload holds the same maximum (`maxCacheTTL` in
/// actors/key), and the shared KeyPlan vectors (`cache_ttl_max_seconds`) tie the two (REQ-KEYS-039).
pub const KEY_CACHE_TTL_MAX: Duration = Duration::from_secs(3600);
/// The defaults and the built-in maxima of agent sessions (ADR 0018, "Agent sessions"), and of the cap on their number.
/// session holds the same (kits/go/lifetime), and signer those of the access token;
/// `kits/conformance/token/agent-limits.json` fixes them.
pub const AGENT_ACCESS: Duration = Duration::from_secs(1800);
/// The longest an agent's access token may be declared to live.
pub const AGENT_ACCESS_MAX: Duration = ACCESS_TOKEN_CAP;
/// How long a consent lasts when the configuration says nothing.
pub const AGENT_SESSION: Duration = Duration::from_secs(30 * 24 * 3600);
/// The longest a consent may last.
pub const AGENT_SESSION_MAX: Duration = Duration::from_secs(90 * 24 * 3600);
/// How long an agent's refresh token may sit unused when the configuration says nothing.
pub const AGENT_IDLE: Duration = Duration::from_secs(14 * 24 * 3600);
/// The longest it may be declared to sit unused.
pub const AGENT_IDLE_MAX: Duration = Duration::from_secs(90 * 24 * 3600);
/// The agent sessions one person has at one client at most, when Boundary says nothing.
pub const AGENT_SESSIONS: u32 = 5;
/// The most that Boundary may say.
pub const AGENT_SESSIONS_MAX: u32 = 20;

/// The config kinds store@ has rules for: the skeleton's kinds. A Boundary that declares another kind is refused.
pub const CHECKED: [&str; 19] = [
    "Boundary",
    "KeyPlan",
    "TokenLifetime",
    "GrantVocabulary",
    "Policy",
    "AuditLog",
    "AuditCatalogue",
    "ExchangeTrust",
    "Upstream",
    "InstallationClient",
    "FrontHost",
    "SignInMethods",
    "RateBound",
    "KvStore",
    "MinterBounds",
    "InstallationMinterTarget",
    "BackupPlan",
    "ProgramTrust",
    "ProgramKeys",
];

/// The kinds keyed by name; every other kind of [`CHECKED`] has one item, [`SINGLETON_ID`].
const KEYED: [&str; 6] = [
    "Upstream",
    "InstallationClient",
    "FrontHost",
    "KvStore",
    "ProgramKeys",
    "InstallationMinterTarget",
];

/// The opaque kinds of [`CHECKED`]: one item `default`, the payload as it is.
const OPAQUE: [&str; 2] = ["Policy", "GrantVocabulary"];

/// Client ids that the actors use for no client: `unregistered` stands for the client of a request that names none that is
/// registered (session), `unknown-audience` for an audience that is no client (exchange). A document declares no client of
/// either name.
const RESERVED_CLIENT_IDS: [&str; 2] = ["unregistered", "unknown-audience"];

/// The key purpose of the ID tokens of an audience that needs RS256 (docs/architecture/keys.yaml).
const RS256_PURPOSE: &str = "token-signing-rs256";

/// The config kinds of a snapshot as the rules read them: by segment, the items by id.
pub trait View {
    fn items(&self, segment: &str) -> Option<&BTreeMap<String, Vec<u8>>>;
}

impl View for Snapshot {
    fn items(&self, segment: &str) -> Option<&BTreeMap<String, Vec<u8>>> {
        Snapshot::items(self, segment)
    }
}

impl View for BTreeMap<String, BTreeMap<String, Vec<u8>>> {
    fn items(&self, segment: &str) -> Option<&BTreeMap<String, Vec<u8>>> {
        self.get(segment)
    }
}

/// The config kinds whose items have a secret, and the secret kind of each: the secret of the item `id` is the secret kind's item
/// `id`, read from the secret source as `<segment>--<id>` (atoom 0032, [`secret_name`]).
const SECRET_OF: [(&str, &str); 2] = [
    ("InstallationClient", "InstallationClientSecret"),
    ("Upstream", "UpstreamSecret"),
];

/// The secret kind of the parent keys. The mint targets name them (`parent`), so its ids are not the ids
/// of config items and [`SECRET_OF`] does not cover them.
const PARENT_KEYS: &str = "MinterSecret";

/// The ids of the items of [`SECRET_OF`] that have a secret in the config set the block serves, by the segment of the secret kind: a
/// secret is read only for an upstream or a confidential client the set declares, as store@ of v2.0.0-alpha.1 answered. [`SetRules`] records them when it passes a set, and the block
/// serves the set it passed (a reload that passes is swapped in, or is the same documents).
#[derive(Clone, Debug, Default)]
pub struct Declared(Arc<RwLock<BTreeMap<&'static str, BTreeSet<String>>>>);

impl Declared {
    /// Whether the set declares the item whose secret is `id` of the secret kind of `segment`; None for a secret kind that belongs
    /// to no config item, which this rule does not cover.
    #[must_use]
    pub fn holds(&self, segment: &str, id: &str) -> Option<bool> {
        SECRET_OF
            .iter()
            .map(|(_, s)| *s)
            .chain([PARENT_KEYS])
            .find(|s| self::segment(s) == segment)?;
        let held = self.0.read().unwrap_or_else(PoisonError::into_inner);
        Some(held.get(segment).is_some_and(|ids| ids.contains(id)))
    }

    fn record(&self, v: &dyn View) {
        let now = SECRET_OF
            .iter()
            .map(|(kind, secret)| {
                let ids = listed(v, kind)
                    .into_iter()
                    .filter(|(_, b)| {
                        *kind != "InstallationClient" || decode(b).is_ok_and(|c| has_secret(&c))
                    })
                    .map(|(id, _)| id.to_owned())
                    .collect();
                (segment(secret), ids)
            })
            .chain([(segment(PARENT_KEYS), parent_keys(v))])
            .collect();
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = now;
    }
}

/// The parent keys that the mint targets name.
fn parent_keys(v: &dyn View) -> BTreeSet<String> {
    listed(v, "InstallationMinterTarget")
        .into_iter()
        .filter_map(|(_, b)| decode::<pb::InstallationMinterTarget>(b).ok())
        .filter_map(|t| t.r2.into_option().map(|r| r.parent))
        .collect()
}

/// store@'s rules of a config set (the hook of the block).
pub struct SetRules {
    boundary: String,
    declared: Option<Declared>,
    serving: bool,
}

impl SetRules {
    /// The rules for the boundary of the bootstrap file.
    #[must_use]
    pub fn new(boundary: impl Into<String>) -> Self {
        Self {
            boundary: boundary.into(),
            declared: None,
            serving: false,
        }
    }

    /// The rules of a store that serves: every set that passes is looked at for what the log should say, a warning and never a
    /// refusal. The offline check and a restore judge or report for themselves.
    #[must_use]
    pub fn serving(mut self) -> Self {
        self.serving = true;
        self
    }

    /// Records in `declared` the items of every set that passes, for the rule of the secret reads ([`Declared`]).
    #[must_use]
    pub fn recording(mut self, declared: Declared) -> Self {
        self.declared = Some(declared);
        self
    }
}

impl SetRules {
    /// The hook on a view of the set: [`check`], and the items recorded when it passes.
    fn check_and_record(&self, v: &dyn View) -> Result<(), String> {
        check(&self.boundary, v)?;
        if self.serving && one_recovery_key_passed(v, SystemTime::now()) {
            tracing::warn!(
                "BackupPlan default: one_recovery_key_until: the date has passed and the plan has one recovery key: add a \
                 second one, or give a later date"
            );
        }
        if let Some(d) = &self.declared {
            d.record(v);
        }
        Ok(())
    }
}

impl ConfigSet for SetRules {
    fn check(&self, s: &Snapshot) -> Result<(), String> {
        self.check_and_record(s)
    }
}

/// Checks a config set for the boundary `boundary`: every item of the kinds of [`CHECKED`] first, then the rules of the set.
///
/// # Errors
///
/// The rule broken, as "<Kind> <id>: <field path>: <rule>", "<Kind> <id>: <rule>" for an item as a whole, or "<Kind>: <rule>";
/// never a value.
pub fn check(boundary: &str, v: &dyn View) -> Result<(), String> {
    for kind in CHECKED {
        check_kind(kind, v)?;
    }
    set(boundary, v)
}

/// Checks the items of one kind of [`CHECKED`] alone, the rules of one item: what the offline check runs per document, so
/// that it reports every document and not the first fault of the set. A kind store@ has no rules for passes.
///
/// # Errors
///
/// The rule broken, as [`check`] words it.
pub fn check_kind(kind: &str, v: &dyn View) -> Result<(), String> {
    if !CHECKED.contains(&kind) {
        return Ok(());
    }
    let listed = listed(v, kind);
    if !KEYED.contains(&kind)
        && !(listed.is_empty() || (listed.len() == 1 && listed[0].0 == SINGLETON_ID))
    {
        return Err(format!(
            "{kind}: a singleton kind has one item, with the id default"
        ));
    }
    for (id, bytes) in listed {
        // An id is one address part: the block takes an id of several, which no kind of store@'s uses. Only the id of a client may
        // hold a colon: it is the audience that other systems are configured with, `aws:reports:admin`.
        let valid = if kind == "InstallationClient" {
            valid_id_part(id)
        } else {
            valid_part(id)
        };
        if !valid {
            return Err(format!("{kind}: an item's id is not one address part"));
        }
        item(kind, id, bytes).map_err(|f| at(kind, id, &f.path, &f.rule))?;
    }
    Ok(())
}

/// The rules of the items of one kind, as the hook of the block for a check of that kind's document alone
/// ([`check_kind`]).
pub struct KindRules(pub &'static str);

impl ConfigSet for KindRules {
    fn check(&self, s: &Snapshot) -> Result<(), String> {
        check_kind(self.0, s)
    }
}

/// A rule of one item that is broken: the path in the item and the rule.
struct Fault {
    path: String,
    rule: String,
}

type F<T = ()> = Result<T, Fault>;

fn no<T>(path: impl Into<String>, rule: impl Into<String>) -> F<T> {
    Err(Fault {
        path: path.into(),
        rule: rule.into(),
    })
}

/// The refusal of an item: `<Kind> <id>: <path>: <rule>`, or `<Kind> <id>: <rule>` when the path is empty.
fn at(kind: &str, id: &str, path: &str, rule: &str) -> String {
    if path.is_empty() {
        format!("{kind} {id}: {rule}")
    } else {
        format!("{kind} {id}: {path}: {rule}")
    }
}

fn segment(kind: &str) -> &'static str {
    // The names are the registry's own: a missing one is a build whose registry changed.
    sluis_registry::kind_by_name(kind)
        .map(|k| k.segment)
        .unwrap_or_else(|| unreachable!("the kind {kind} is not in the registry"))
}

/// The items of a kind, by id; none for a kind with no document. An opaque kind's item counts only when it is configured.
fn listed<'a>(v: &'a dyn View, kind: &str) -> Vec<(&'a str, &'a [u8])> {
    let Some(items) = v.items(segment(kind)) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|(id, b)| (id.as_str(), b.as_slice()))
        .filter(|(_, b)| !OPAQUE.contains(&kind) || configured(b))
        .collect()
}

/// Whether the payload of an opaque kind configures it: anything but blank text or the empty mapping that stands for a kind
/// the boundary does not configure.
fn configured(payload: &[u8]) -> bool {
    let t = payload.trim_ascii();
    !t.is_empty() && t != b"{}"
}

/// The payload of an opaque kind, when it is configured.
fn opaque<'a>(v: &'a dyn View, kind: &str) -> Option<&'a [u8]> {
    listed(v, kind)
        .into_iter()
        .find(|(id, _)| *id == SINGLETON_ID)
        .map(|(_, b)| b)
}

fn decode<M: Message>(bytes: &[u8]) -> F<M> {
    M::decode_from_slice(bytes).or_else(|_| no("", "is not the kind's message"))
}

/// The messages of a typed kind, by id. The items were decoded once already, so a failure here is the same refusal.
fn messages<'a, M: Message>(v: &'a dyn View, kind: &str) -> Result<Vec<(&'a str, M)>, String> {
    listed(v, kind)
        .into_iter()
        .map(|(id, b)| {
            decode::<M>(b)
                .map(|m| (id, m))
                .map_err(|f| at(kind, id, &f.path, &f.rule))
        })
        .collect()
}

// ---- The rules of one item ------------------------------------------------------------------------------------------

fn item(kind: &str, id: &str, bytes: &[u8]) -> F {
    match kind {
        "Boundary" => boundary(&decode(bytes)?),
        "KeyPlan" => key_plan(&decode(bytes)?),
        "TokenLifetime" => token_lifetime(&decode(bytes)?),
        // The block holds every rule of an AuditLog (its annotations); a decode failure is still a refusal.
        "AuditLog" => decode::<pb::AuditLog>(bytes).map(|_| ()),
        "AuditCatalogue" => audit_catalogue(&decode(bytes)?),
        "ExchangeTrust" => exchange_trust(&decode(bytes)?),
        "Upstream" => {
            names_a_secret(kind, id)?;
            upstream(id, &decode(bytes)?)
        }
        "InstallationClient" => {
            let c = decode(bytes)?;
            // A public and an exchange client have no secret, so their id need not name one.
            if has_secret(&c) {
                names_a_secret(kind, id)?;
            }
            installation_client(id, &c)
        }
        "FrontHost" => front_host(&decode(bytes)?),
        "SignInMethods" => sign_in_methods(&decode(bytes)?),
        "RateBound" => rate_bound(&decode(bytes)?),
        "KvStore" => kv_store(id, &decode(bytes)?),
        "MinterBounds" => minter_bounds(&decode(bytes)?),
        "InstallationMinterTarget" => minter_target(id, &decode(bytes)?),
        "BackupPlan" => backup_plan(&decode(bytes)?),
        "ProgramTrust" => program_trust(&decode(bytes)?),
        "ProgramKeys" => program_keys(id, &decode(bytes)?),
        // Cedar text (signed-config.md "The payload"): policy parses it and refuses what is not Cedar.
        "Policy" => std::str::from_utf8(bytes)
            .map(|_| ())
            .or_else(|_| no("", "not UTF-8")),
        // The vocabulary is policy's to read; store@ reads it with the same reader, so that one policy refuses cannot load.
        "GrantVocabulary" => sluis_vocab::Vocabulary::parse(bytes)
            .map(|_| ())
            .or_else(|e| no("", format!("is not a vocabulary policy reads: {e}"))),
        _ => Ok(()),
    }
}

/// The most public keys a client declares: two are enough to change a key without a gap.
const CLIENT_KEYS: usize = 4;

/// Whether a client has a secret: only a confidential one does (ADR 0021, "The client declaration"), and not one that
/// declares keys, which authenticates by a signed assertion only (private_key_jwt). A secret that the source holds for
/// such a client is read by nobody, like any other that the set does not declare.
fn has_secret(c: &pb::InstallationClient) -> bool {
    c.kind == "confidential" && c.keys.is_empty()
}

/// The public keys of a client that authenticates by private_key_jwt (RFC 7523 section 2.2). A private member of a JWK
/// (`d`, `k`) and every other member that the message does not have are refused by the block when it decodes the item.
fn client_keys(c: &pb::InstallationClient) -> F {
    if c.keys.is_empty() {
        return Ok(());
    }
    // A resource client declares keys when it is a server in front of another, which proves itself with one (ADR 0097,
    // "The second server"). It still has no secret (`has_secret`).
    if c.kind != "confidential" && c.kind != "exchange" {
        return no(
            "keys",
            "a public client keeps no key: only a confidential or a resource client declares keys",
        );
    }
    if c.keys.len() > CLIENT_KEYS {
        return no("keys", "at most four keys");
    }
    let mut kids = BTreeSet::new();
    for (i, k) in c.keys.iter().enumerate() {
        let at = |member: &str| format!("keys[{i}].{member}");
        if k.kid.is_empty() || k.kid.len() > 128 {
            return no(at("kid"), "a key has a kid of 1 to 128 characters");
        }
        if !kids.insert(k.kid.as_str()) {
            return no(at("kid"), "two keys of a client have the same kid");
        }
        if k.kty != "EC" {
            return no(at("kty"), "only an EC key is accepted");
        }
        ec_key(&at, &k.crv, &k.alg, &k.x, &k.y)?;
        if !k.r#use.is_empty() && k.r#use != "sig" {
            return no(at("use"), "the key signs: use is sig");
        }
    }
    Ok(())
}

/// The curve, the algorithm and the point of an EC key, written as the members of a JWK. `at` gives the path of a member.
fn ec_key(at: &dyn Fn(&str) -> String, crv: &str, key_alg: &str, x: &str, y: &str) -> F {
    use aws_lc_rs::agreement::{ECDH_P256, ECDH_P384, ParsedPublicKey, UnparsedPublicKey};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let (alg, len, curve) = match crv {
        "P-256" => ("ES256", 32, &ECDH_P256),
        "P-384" => ("ES384", 48, &ECDH_P384),
        _ => return no(at("crv"), "the curve is P-256 or P-384"),
    };
    if !key_alg.is_empty() && key_alg != alg {
        return no(at("alg"), "is not the algorithm of the curve");
    }
    // The uncompressed form of the point (SEC 1 section 2.3.3).
    let mut point = vec![4_u8];
    for (member, value) in [("x", x), ("y", y)] {
        match URL_SAFE_NO_PAD.decode(value) {
            Ok(b) if b.len() == len => point.extend_from_slice(&b),
            _ => {
                return no(
                    at(member),
                    format!("is not {len} bytes in base64url without padding"),
                );
            }
        }
    }
    if ParsedPublicKey::try_from(UnparsedPublicKey::new(curve, point.as_slice())).is_err() {
        return no(at("x"), "the point is not on the curve");
    }
    Ok(())
}

/// The proof kind of a projected Kubernetes ServiceAccount token (ADR 0022, ADR 0109).
const KIND_K8S: &str = "k8s-sa-token";

/// The proof kinds that `exchange` checks for a trusted issuer. A misspelt one would otherwise be held to the general rules
/// alone, and not to those of its kind.
const PROOF_KINDS: [&str; 2] = ["github-oidc", KIND_K8S];

/// The most keys a trust entry declares, as many as `exchange` reads from a key set.
const ISSUER_KEYS: usize = 32;

/// The public keys of a trusted issuer that stand in the configuration (ADR 0109). A private member of a JWK and every other
/// member that the message does not have are refused by the block when it decodes the item.
fn trusted_keys(path: &str, keys: &[pb::TrustedKey]) -> F {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    if keys.len() > ISSUER_KEYS {
        return no(format!("{path}.keys"), "at most 32 keys");
    }
    let mut kids = BTreeSet::new();
    for (i, k) in keys.iter().enumerate() {
        let at = |member: &str| format!("{path}.keys[{i}].{member}");
        if k.kid.is_empty() || k.kid.len() > 128 {
            return no(at("kid"), "a key has a kid of 1 to 128 characters");
        }
        if !kids.insert(k.kid.as_str()) {
            return no(at("kid"), "two keys of an issuer have the same kid");
        }
        if !k.r#use.is_empty() && k.r#use != "sig" {
            return no(at("use"), "the key signs: use is sig");
        }
        match k.kty.as_str() {
            "EC" => {
                if !k.n.is_empty() || !k.e.is_empty() {
                    return no(at("n"), "an EC key has no modulus and no exponent");
                }
                ec_key(&at, &k.crv, &k.alg, &k.x, &k.y)?;
            }
            "RSA" => {
                if !k.crv.is_empty() || !k.x.is_empty() || !k.y.is_empty() {
                    return no(at("crv"), "an RSA key has no curve and no point");
                }
                if !k.alg.is_empty() && k.alg != "RS256" {
                    return no(at("alg"), "the algorithm of an RSA key is RS256");
                }
                // A modulus of 2048 to 8192 bits without a leading zero octet (RFC 7518 section 6.3.1.1), and odd, as the
                // product of two odd primes is.
                match URL_SAFE_NO_PAD.decode(&k.n) {
                    Ok(n)
                        if (256..=1024).contains(&n.len())
                            && n[0] != 0
                            && (n.len() > 256 || n[0] >= 0x80)
                            && n[n.len() - 1] % 2 == 1 => {}
                    _ => {
                        return no(
                            at("n"),
                            "is not a modulus of 2048 to 8192 bits in base64url without padding",
                        );
                    }
                }
                match URL_SAFE_NO_PAD.decode(&k.e) {
                    Ok(e)
                        if (1..=4).contains(&e.len())
                            && e[0] != 0
                            // At most 2^31-1: `exchange` checks signatures with Go's crypto/rsa, which takes no larger one.
                            && (e.len() < 4 || e[0] < 0x80)
                            && e[e.len() - 1] % 2 == 1
                            && e != [1] => {}
                    _ => {
                        return no(
                            at("e"),
                            "is not an odd exponent below 2^31 in base64url without padding",
                        );
                    }
                }
            }
            _ => return no(at("kty"), "only an RSA or an EC key is accepted"),
        }
    }
    Ok(())
}

/// The id of an upstream and of a client with a secret must name that secret: the block reads the secret as `<segment>--<id>` and refuses any id that
/// does not make a source name ([`secret_name`]), so an item with such an id would load and every read of its secret would fail.
/// The longest id is the block's own bound, found from it rather than written here.
fn names_a_secret(kind: &str, id: &str) -> F {
    let Some((_, secret)) = SECRET_OF.iter().find(|(k, _)| *k == kind) else {
        return Ok(());
    };
    let seg = segment(secret);
    if secret_name(seg, id).is_some() {
        return Ok(());
    }
    let max = (1..=256)
        .take_while(|n| secret_name(seg, &"a".repeat(*n)).is_some())
        .count();
    no(
        "",
        format!(
            "the id cannot name its secret ({seg}--<id>): lower-case words of letters and digits joined by single hyphens, starting with a letter, at most {max} characters"
        ),
    )
}

/// The length of a duration that is above zero.
fn duration(d: Option<&PbDuration>, path: &str) -> F<Duration> {
    let Some(d) = d else {
        return no(path, "required");
    };
    if d.seconds < 0 || d.nanos < 0 || (d.seconds == 0 && d.nanos == 0) {
        return no(path, "must be above zero");
    }
    match (u64::try_from(d.seconds), u32::try_from(d.nanos)) {
        (Ok(s), Ok(n)) if n < 1_000_000_000 => Ok(Duration::new(s, n)),
        _ => no(path, "is not a duration"),
    }
}

/// A URL a client or the boundary is reached at: `https`, or `http` (the floor of an environment is the set's to check). The
/// block holds the scheme (`^https?://.`); this adds what a pattern does not say.
fn check_url(s: &str) -> Result<(), &'static str> {
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    match rest {
        Some(r) if !r.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control()) => {
            // User information in the authority (`user:password@host`) is a credential in a document that is
            // printed, logged and reviewed as text; no issuer, key set or redirect needs it.
            if has_userinfo(r) {
                return Err("must not hold user information before the host");
            }
            Ok(())
        }
        _ => Err("must be an http or https URL"),
    }
}

/// Whether the authority of a URL (what follows `scheme://` up to the first `/`, `?` or `#`) holds an `@`.
#[must_use]
pub fn has_userinfo(after_scheme: &str) -> bool {
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    after_scheme[..end].contains('@')
}

const NOT_A_REDIRECT: &str = "must be https, or http on a loopback IP literal";

/// One of a client's `redirects` (ADR 0104): [`check_redirect`], and for a public client with the `native` profile also
/// `http` on the name `localhost`, in every environment. Every other client is refused that name.
fn check_client_redirect(s: &str, native: bool) -> Result<(), &'static str> {
    if localhost_http(s) {
        // The authority is `localhost` and a port, so there is nothing more to check of it.
        check_url(s)?;
        return if native {
            Ok(())
        } else {
            Err("http on localhost is for a public client with the native profile only")
        };
    }
    check_redirect(s).map_err(|rule| {
        if native && rule == NOT_A_REDIRECT {
            "must be https, or http on a loopback IP literal or on localhost"
        } else {
            rule
        }
    })
}

/// A redirect URI without the name (REQ-AUTHN-004), as a post-logout redirect and a back-channel logout address are held:
/// `https`, or `http` on a loopback IP literal, `127.0.0.1` or `[::1]`, with any port or none (RFC 8252 section 7.3).
/// `localhost` is a name that may not resolve to loopback (RFC 8252 section 8.3), so it is refused like any other host.
/// This holds for every client kind and every environment.
fn check_redirect(s: &str) -> Result<(), &'static str> {
    check_url(s)?;
    if !(s.starts_with("https://") || loopback_http(s)) {
        return Err(NOT_A_REDIRECT);
    }
    if !authority_is_an_origin(s) {
        return Err(
            "the host must be an IP literal or a name of ASCII letters, digits, '-' and '.' (write an internationalized name in its xn-- form), with an optional port",
        );
    }
    Ok(())
}

/// Whether the authority of a URL that `check_url` has accepted (so it has no user information) is a host and an optional
/// port that `entry` can put in the `form-action` of a form_post page (REQ-AUTHN-079): a name of ASCII letters, digits,
/// `-` and `.`, an IPv4 address, or a bracketed IPv6 address, then nothing or `:` and a port of 1 to 65535. A host that
/// is not (a name in Unicode, an underscore) would make every form_post answer to the client a server error, so it is
/// refused where the client is registered. The same rule is `form_post_policy` in `actors/entry/src/headers.rs`.
fn authority_is_an_origin(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let (host_ok, port) = if let Some(v6) = authority.strip_prefix('[') {
        let Some((addr, after)) = v6.split_once(']') else {
            return false;
        };
        let ok = addr.contains(':')
            && addr
                .bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.');
        let port = match after {
            "" => Some(None),
            _ => after.strip_prefix(':').map(Some),
        };
        (ok, port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        let ok = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.');
        (ok, Some(port))
    };
    let port_ok = match port {
        None => false,
        Some(None) => true,
        Some(Some(p)) => {
            !p.is_empty()
                && p.bytes().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n != 0)
        }
    };
    host_ok && port_ok
}

/// Whether `s` is an `http` URL whose host is the loopback IP literal `127.0.0.1` or `[::1]`, with an optional port
/// of 1 to 65535, followed by nothing, a path, a query or a fragment. A userinfo part or any other host is not.
#[must_use]
pub fn loopback_http(s: &str) -> bool {
    http_on(s, &["127.0.0.1", "[::1]"])
}

/// [`loopback_http`] for the name `localhost`, in this spelling only. It is apart from it because only a native app's
/// `redirects` may use the name (ADR 0104): an issuer, an upstream, a key set and a logout address never do.
fn localhost_http(s: &str) -> bool {
    http_on(s, &["localhost"])
}

/// Whether `s` is an `http` URL whose authority is one of `hosts` as written, with an optional port of 1 to 65535.
fn http_on(s: &str, hosts: &[&str]) -> bool {
    let Some(rest) = s.strip_prefix("http://") else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let port = hosts.iter().find_map(|h| authority.strip_prefix(h));
    match port {
        Some("") => true,
        Some(p) => p.strip_prefix(':').is_some_and(|n| {
            !n.is_empty()
                && n.bytes().all(|c| c.is_ascii_digit())
                && n.parse::<u16>().is_ok_and(|n| n != 0)
        }),
        None => false,
    }
}

/// A SPIFFE trust domain (SPIFFE-ID section 2.1), as `kits/go/subject` checks it.
fn valid_trust_domain(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
}

fn boundary(b: &pb::Boundary) -> F {
    check_url(&b.issuer).or_else(|r| no("issuer", r))?;
    // The pinned uids of the block must exist (REQ-ISO-073): a block past the end of the uid space gives no actor a uid.
    if !sluis_registry::uid_block_in_range(b.uid_block) {
        return no("uid_block", "the block gives a pinned name no uid");
    }
    for (i, k) in b.declared_kinds.iter().enumerate() {
        if sluis_registry::kind_by_name(k).is_none_or(|k| k.class != Class::Config) {
            return no(
                format!("declared_kinds[{i}]"),
                "not a config kind of the registry",
            );
        }
    }
    // Decision D-4: the one tenant of the skeleton until Tenant items exist; empty, or a store part.
    // "-" is a part of an address and no tenant id: it stands for no tenant there.
    if !b.default_tenant.is_empty() && (b.default_tenant == "-" || !valid_part(&b.default_tenant)) {
        return no("default_tenant", "not a valid tenant id");
    }
    if !b.trust_domain.is_empty() && !valid_trust_domain(&b.trust_domain) {
        return no("trust_domain", "is not a SPIFFE trust domain");
    }
    if !b.device_verification_client.is_empty() && !valid_part(&b.device_verification_client) {
        return no("device_verification_client", "is not a client id");
    }
    if !b.console_client.is_empty() && !valid_part(&b.console_client) {
        return no("console_client", "is not a client id");
    }
    if !matches!(b.edge.as_str(), "" | "cloudflare" | "forwarder") {
        return no("edge", "is not cloudflare or forwarder");
    }
    if b.agent_sessions_per_client > AGENT_SESSIONS_MAX {
        return no(
            "agent_sessions_per_client",
            "above the built-in maximum of 20",
        );
    }
    Ok(())
}

/// Whether a recipient is named as an earlier release named it: by the RFC 7638 thumbprint of a P-384 key, SHA-256, so 43
/// characters of unpadded base64url. The last character carries 4 bits, so only 16 of its 64 values are the canonical
/// encoding of 32 bytes. It is asked for the words of the refusal alone.
pub(crate) fn is_thumbprint(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        && matches!(
            s.as_bytes()[42],
            b'A' | b'E'
                | b'I'
                | b'M'
                | b'Q'
                | b'U'
                | b'Y'
                | b'c'
                | b'g'
                | b'k'
                | b'o'
                | b's'
                | b'w'
                | b'0'
                | b'4'
                | b'8'
        )
}

/// The longest node name, as key@ and the card driver bound it (`pinrelease.MaxNodeChars`).
const NODE_MAX: usize = 64;

/// The highest least generation: the 65,536 numbers above it are left for rotations (plan.go `maxLeastGeneration`).
const LEAST_GENERATION_MAX: u32 = 4_294_901_759;

/// An entry of `least_generations` names one data key: a KV store, a key of a program, or a purpose with the tenant whose
/// key it is. key@ holds the same rules (plan.go `leastOwner`).
fn least_key(l: &pb::LeastGeneration, at: &str) -> F {
    let (store, key) = (l.store.as_str(), l.program_key.as_str());
    let (purpose, tenant) = (l.purpose.as_str(), l.tenant.as_str());
    let named = [store, key, purpose]
        .iter()
        .filter(|n| !n.is_empty())
        .count();
    if named != 1
        || !store.is_empty() && !programid::is_name(store)
        || !key.is_empty() && programid::split(key).is_none()
    {
        return no(
            at,
            "names one KV store with store, one key of a program as <program>.<key> with program_key, or one data key with purpose",
        );
    }
    // Whether the key of the purpose is a tenant's: never, always, or either.
    let (may_have, must_have) = match purpose {
        "" | "grant" | "cookie" => (false, false),
        "data" => (true, false),
        "chain" | "credential" | "evidence" => (true, true),
        _ => {
            return no(
                format!("{at}.purpose"),
                "is grant, cookie, data, chain, credential or evidence: a KV store is named with store and a key of a program with program_key, and mac and pseudonym get no new generation",
            );
        }
    };
    let at = format!("{at}.tenant");
    if !tenant.is_empty() && !may_have {
        return no(
            at,
            "goes only with the purpose data, chain, credential or evidence",
        );
    }
    if tenant.is_empty() && must_have {
        return no(
            at,
            "is required: the key of chain, credential and evidence is a tenant's",
        );
    }
    // `-` stands for no tenant (store-api.md, "Address encoding").
    if !tenant.is_empty() && (tenant == "-" || !valid_part(tenant)) {
        return no(at, "is not the name of a tenant");
    }
    Ok(())
}

fn key_plan(p: &pb::KeyPlan) -> F {
    let cache_ttl = duration(p.cache_ttl.as_option(), "cache_ttl")?;
    if cache_ttl > KEY_CACHE_TTL_MAX {
        return no("cache_ttl", "above the built-in maximum of one hour");
    }
    for (i, r) in p.recipients.iter().enumerate() {
        let at = format!("recipients[{i}]");
        if is_thumbprint(r) {
            return no(at, OLDER_RECIPIENT);
        }
        if !pair::is_label(r) {
            return no(at, "is not the label of a pair");
        }
        if p.recipients[..i].contains(r) {
            return no(at, "is listed twice");
        }
    }
    // Without a list no wrap is listed, so the switch would name every wrap. key@ holds the same rule (recipients.go).
    if p.remove_unlisted_wraps && p.recipients.is_empty() {
        return no(
            "remove_unlisted_wraps",
            "needs a list of recipients that is not empty",
        );
    }
    // key@ holds the same rule (plan.go `leastGenerations`).
    for (i, l) in p.least_generations.iter().enumerate() {
        let at = format!("least_generations[{i}]");
        least_key(l, &at)?;
        if l.generation == 0 {
            return no(format!("{at}.generation"), "starts at 1");
        }
        if l.generation > LEAST_GENERATION_MAX {
            return no(
                format!("{at}.generation"),
                "is at most 4294901759: a rotation needs a number above it",
            );
        }
        if p.least_generations[..i].iter().any(|o| {
            (&o.store, &o.program_key, &o.purpose, &o.tenant)
                == (&l.store, &l.program_key, &l.purpose, &l.tenant)
        }) {
            return no(at, "is listed twice");
        }
    }
    // The slot map (D20b), read for its shape as key@ reads it (plan.go `decodeSlotMap`): a node is an address part listed
    // once, a slot is listed once per node, a purpose is listed once per node, and an attestation comes with its signer.
    // What a key or an attestation says is key@'s check where it uses the entry.
    let mut nodes: Vec<&str> = Vec::new();
    for (n, node) in p.slot_map.iter().enumerate() {
        let at = format!("slot_map[{n}]");
        if !valid_part(&node.node) || node.node.len() > NODE_MAX {
            return no(format!("{at}.node"), "not a node name");
        }
        if nodes.contains(&node.node.as_str()) {
            return no(format!("{at}.node"), "listed twice");
        }
        nodes.push(&node.node);
        let mut slots: Vec<&str> = Vec::new();
        let mut purposes: Vec<&str> = Vec::new();
        for (s, k) in node.slots.iter().enumerate() {
            let at = format!("{at}.slots[{s}]");
            if slots.contains(&k.slot.as_str()) {
                return no(format!("{at}.slot"), "listed twice");
            }
            if purposes.contains(&k.purpose.as_str()) {
                return no(format!("{at}.purpose"), "listed twice in the node");
            }
            if k.attestation.is_empty() != k.attestation_signer.is_empty() {
                return no(
                    format!("{at}.attestation_signer"),
                    "an attestation comes with its signer",
                );
            }
            slots.push(&k.slot);
            purposes.push(&k.purpose);
        }
    }
    // A plan that names no key at all has nothing to hold to its slot map: a board before its first pair is listed, or AWS.
    if p.recipients.is_empty() && p.recovery_keys.is_empty() && p.node_keys.is_empty() {
        return Ok(());
    }
    plan_keys(p)
}

// Every recipient of a KeyPlan is the label of a pair of an ML-KEM-1024 key and a P-384 key, and `recovery_keys` and
// `node_keys` hold the public pairs (ADR 0101). key@ and the card driver apply these rules in Go
// (kits/go/pinrelease/pairs.go), with the same paths and the same words as here.
// tests/testdata/signed-config/plan-pair-cases.json holds the two together. An earlier release took a P-384 key alone; such
// a key is refused by name.

/// The length of an uncompressed P-384 point.
const P384_POINT_LEN: usize = 97;
/// The length of the SubjectPublicKeyInfo of a P-384 key with its point uncompressed.
const P384_SPKI_LEN: usize = 120;
/// What stands before the point in the SubjectPublicKeyInfo of an uncompressed P-384 key.
const P384_SPKI_HEAD: [u8; P384_SPKI_LEN - P384_POINT_LEN] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];
/// A recipient of an earlier release.
const OLDER_RECIPIENT: &str = "is the thumbprint of a P-384 key alone, which this release does not take: list the label of a pair";
/// A key of an earlier release where a pair belongs.
const OLDER_KEY: &str = "is a P-384 key alone, which this release does not take: give the public pair of an ML-KEM-1024 and a P-384 key";
/// What atoom's reader refuses.
const NOT_A_PAIR: &str = "is not the joined public pair of an ML-KEM-1024 and a P-384 key";
/// The purpose of a slot whose key receives wraps.
const WRAPPING: &str = "wrapping";

/// A public pair as the rules need it: its label and its P-384 point.
struct PlanPair {
    label: String,
    point: Vec<u8>,
}

/// Reads a joined public pair with atoom's reader, which refuses another length, an ML-KEM-1024 half that is not encoded as
/// one and a point that is not on P-384.
fn read_pair(public: &[u8]) -> Option<PlanPair> {
    let recipient = PairRecipient::from_bytes(public).ok()?;
    let point = public.get(public.len().checked_sub(P384_POINT_LEN)?..)?;
    Some(PlanPair {
        label: recipient.label().to_owned(),
        point: point.to_vec(),
    })
}

/// Whether `key` is the SubjectPublicKeyInfo of a P-384 key alone, as an earlier release took it.
pub(crate) fn is_older_key(key: &[u8]) -> bool {
    key.len() == P384_SPKI_LEN && key.starts_with(&P384_SPKI_HEAD)
}

/// Whether a key of the slot map holds the point, uncompressed or compressed: whatever its encoding, it ends with one of
/// the two.
fn in_slot_map(p: &pb::KeyPlan, point: &[u8]) -> bool {
    let mut compressed = vec![2 | (point[P384_POINT_LEN - 1] & 1)];
    compressed.extend_from_slice(&point[1..=48]);
    p.slot_map.iter().any(|n| {
        n.slots
            .iter()
            .any(|k| k.public_key.ends_with(point) || k.public_key.ends_with(&compressed))
    })
}

/// Reads the pair of a plan's entry at the path `at`.
fn plan_pair(key: &[u8], at: &str) -> F<PlanPair> {
    if is_older_key(key) {
        return no(at, OLDER_KEY);
    }
    match read_pair(key) {
        Some(read) => Ok(read),
        None => no(at, NOT_A_PAIR),
    }
}

/// The rules of the keys of a KeyPlan whose recipients are labels. The labels of `recovery_keys` and `node_keys` together
/// are exactly the recipients. No P-384 half appears twice. A recovery key's half is no key of the slot map, and every
/// wrapping key of the slot map is the half of one entry of `node_keys`, of one node only.
fn plan_keys(p: &pb::KeyPlan) -> F {
    let mut recovery: Vec<PlanPair> = Vec::new();
    let mut nodes: Vec<PlanPair> = Vec::new();
    for (list, keys) in [
        ("recovery_keys", &p.recovery_keys),
        ("node_keys", &p.node_keys),
    ] {
        for (i, key) in keys.iter().enumerate() {
            let at = format!("{list}[{i}]");
            let read = plan_pair(key, &at)?;
            if !p.recipients.contains(&read.label) {
                return no(at, "has a label that recipients does not list");
            }
            if recovery.iter().chain(&nodes).any(|o| o.label == read.label) {
                return no(at, "is listed twice");
            }
            if recovery.iter().chain(&nodes).any(|o| o.point == read.point) {
                return no(at, "has a P-384 half that another entry has");
            }
            if list == "recovery_keys" {
                if in_slot_map(p, &read.point) {
                    return no(at, "has the P-384 half of a key of a node in the slot map");
                }
                recovery.push(read);
            } else {
                nodes.push(read);
            }
        }
    }
    for (i, r) in p.recipients.iter().enumerate() {
        if !recovery.iter().chain(&nodes).any(|o| o.label == *r) {
            return no(
                format!("recipients[{i}]"),
                "has no pair in recovery_keys or node_keys",
            );
        }
    }
    let mut used: Vec<&str> = Vec::new();
    for (n, node) in p.slot_map.iter().enumerate() {
        for (s, k) in node.slots.iter().enumerate() {
            if k.purpose != WRAPPING {
                continue;
            }
            let at = format!("slot_map[{n}].slots[{s}].public_key");
            let point = k.public_key.strip_prefix(P384_SPKI_HEAD.as_slice());
            let Some(of) = nodes.iter().find(|o| point == Some(o.point.as_slice())) else {
                return no(at, "is not the P-384 half of an entry of node_keys");
            };
            if used.contains(&of.label.as_str()) {
                return no(at, "is the wrapping key of another node of the slot map");
            }
            used.push(&of.label);
        }
    }
    Ok(())
}

/// The rule of [`unwrapped_recovery`], as a refusal and a warning word it.
pub(crate) const UNWRAPPED_RECOVERY: &str = "is a recovery key that the KeyPlan's recovery_keys does not list, so no data key is wrapped for it";

/// The first recovery key of the BackupPlan, by its index in `recipients`, that the KeyPlan does not list in
/// `recovery_keys`, for a KeyPlan that has recipients (a board). Such a key opens the archives and none of the data keys in
/// them, so a lost board cannot be restored with it. A KeyPlan without recipients (AWS) is not concerned: its wrap for the
/// recovery key is made another way (REQ-KEYS-100, planned).
#[must_use]
pub(crate) fn unwrapped_recovery(keys: &pb::KeyPlan, backup: &pb::BackupPlan) -> Option<usize> {
    if keys.recipients.is_empty() {
        return None;
    }
    backup
        .recipients
        .iter()
        .position(|r| r.role == BACKUP_RECOVERY && !keys.recovery_keys.contains(&r.public_key))
}

/// Holds [`unwrapped_recovery`] over the set: a production Boundary refuses it, every other one is warned.
fn recovery_wraps(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    let Some((_, keys)) = messages::<pb::KeyPlan>(v, "KeyPlan")?.into_iter().next() else {
        return Ok(());
    };
    let Some((id, backup)) = messages::<pb::BackupPlan>(v, "BackupPlan")?
        .into_iter()
        .next()
    else {
        return Ok(());
    };
    let Some(i) = unwrapped_recovery(&keys, &backup) else {
        return Ok(());
    };
    let path = format!("recipients[{i}].public_key");
    if b.environment == "production" {
        return Err(at("BackupPlan", id, &path, UNWRAPPED_RECOVERY));
    }
    tracing::warn!(path = %format!("BackupPlan.{id}.{path}"), "{UNWRAPPED_RECOVERY}");
    Ok(())
}

fn token_lifetime(t: &pb::TokenLifetime) -> F {
    let id_token = duration(t.id_token.as_option(), "id_token")?;
    let access_token = duration(t.access_token.as_option(), "access_token")?;
    let absolute = duration(
        t.human_session_absolute.as_option(),
        "human_session_absolute",
    )?;
    let refresh_idle = duration(t.refresh_idle.as_option(), "refresh_idle")?;
    // ADR 0020 "Lifetimes" and ADR 0018 "Configuration": a value is at or below its built-in maximum, the idle limit is at or
    // below the absolute limit, and a token never outlives the longest session (v1: "absolute is positive and at least
    // token"), so the file that says otherwise is refused here and not cut at run time (REQ-TOKEN-038, REQ-TOKEN-050).
    for (key, d) in [("id_token", id_token), ("access_token", access_token)] {
        if d > ACCESS_TOKEN_CAP {
            return no(key, "above the built-in cap of one hour");
        }
        if d > absolute {
            return no(key, "above human_session_absolute");
        }
    }
    if absolute > SESSION_CAP {
        return no(
            "human_session_absolute",
            "above the built-in cap of 24 hours",
        );
    }
    if refresh_idle > absolute {
        return no("refresh_idle", "above human_session_absolute");
    }
    agent_lifetime(t)
}

/// The three limits of an agent session (ADR 0018, "Agent sessions"). Each has a default when it is left out, and the
/// limits are held against each other with the defaults counted: a file that sets only a short absolute limit leaves an
/// idle limit above it, and is refused like one that says so.
fn agent_lifetime(t: &pb::TokenLifetime) -> F {
    let limit = |d: Option<&PbDuration>, path: &str, default: Duration, max: Duration, why| {
        let d = match d {
            Some(d) => duration(Some(d), path)?,
            None => default,
        };
        // signer reads whole seconds, and would take a part of one for a value left out: the default, which is longer.
        if d.as_secs() == 0 {
            return no(path, "must be at least one second");
        }
        if d > max {
            return no(path, why);
        }
        Ok(d)
    };
    let access = limit(
        t.agent_access_token.as_option(),
        "agent_access_token",
        AGENT_ACCESS,
        AGENT_ACCESS_MAX,
        "above the built-in cap of one hour",
    )?;
    let absolute = limit(
        t.agent_session_absolute.as_option(),
        "agent_session_absolute",
        AGENT_SESSION,
        AGENT_SESSION_MAX,
        "above the built-in cap of 90 days",
    )?;
    let idle = limit(
        t.agent_refresh_idle.as_option(),
        "agent_refresh_idle",
        AGENT_IDLE,
        AGENT_IDLE_MAX,
        "above the built-in cap of 90 days",
    )?;
    if access > absolute {
        return no("agent_access_token", "above agent_session_absolute");
    }
    if idle > absolute {
        return no(
            "agent_refresh_idle",
            "above agent_session_absolute (unset, it is 14 days)",
        );
    }
    Ok(())
}

/// The most schema documents one AuditCatalogue holds, the most bytes of one, and of all of them. The document as a whole is
/// bounded by the block; these keep one catalogue from filling it.
const SCHEMAS_MAX: usize = 512;
const SCHEMA_MAX: usize = 64 << 10;
const SCHEMAS_TOTAL_MAX: usize = 1 << 20;

fn audit_catalogue(c: &pb::AuditCatalogue) -> F {
    if !sluis_audit::valid_release(&c.release) {
        return no("release", "not a semantic version");
    }
    // The policy the documents were made to: a reader refuses one above its own, by name, so a generator that needs more than
    // the readers allow fails here and early (ADR 0030, "The catalogue is held to a policy").
    if c.policy == 0 {
        return no("policy", "required");
    }
    if c.policy > sluis_audit::POLICY_VERSION {
        return no("policy", "needs a newer reader");
    }
    // The bound comes before the scan for a name twice, which is quadratic.
    if c.actions.len() > SCHEMAS_MAX {
        return no("actions", "too many");
    }
    for (i, a) in c.actions.iter().enumerate() {
        if c.actions[..i].contains(a) {
            return no(format!("actions[{i}]"), "twice");
        }
    }
    let mut total = 0;
    for (i, s) in c.schemas.iter().enumerate() {
        let at = format!("schemas[{i}]");
        if s.name.is_empty() {
            return no(format!("{at}.name"), "required");
        }
        if s.json.is_empty() {
            return no(format!("{at}.json"), "required");
        }
        if c.schemas[..i].iter().any(|x| x.name == s.name) {
            return no(format!("{at}.name"), "twice");
        }
        if s.json.len() > SCHEMA_MAX {
            return no(format!("{at}.json"), "too long");
        }
        total += s.json.len();
    }
    if c.schemas.len() > SCHEMAS_MAX || total > SCHEMAS_TOTAL_MAX {
        return no("schemas", "too large");
    }
    // The table and its schemas move together: every action has its schema, and no schema is left without its action.
    if c.schemas.is_empty() {
        return no("schemas", "required");
    }
    for a in &c.actions {
        let want = format!("{a}.schema.json");
        if !c.schemas.iter().any(|s| s.name == want) {
            return no("schemas", "an action has no schema");
        }
    }
    for s in &c.schemas {
        let known = s.name == sluis_audit::DEFS_NAME
            || s.name
                .strip_suffix(".schema.json")
                .is_some_and(|a| c.actions.iter().any(|x| x == a));
        if !known {
            return no("schemas", "a schema has no action");
        }
    }
    let docs: Vec<(String, String)> = c
        .schemas
        .iter()
        .map(|s| (s.name.clone(), s.json.clone()))
        .collect();
    // The reason names the document; a value of a schema is the file's own text and is not repeated.
    sluis_audit::check_documents(&docs).or_else(|_| no("schemas", "a schema does not compile"))
}

fn exchange_trust(t: &pb::ExchangeTrust) -> F {
    let mut issuers = BTreeSet::new();
    let mut clusters = BTreeSet::new();
    for (i, issuer) in t.issuers.iter().enumerate() {
        let path = format!("issuers[{i}]");
        check_url(&issuer.issuer).or_else(|r| no(format!("{path}.issuer"), r))?;
        if !PROOF_KINDS.contains(&issuer.proof_kind.as_str()) {
            return no(
                format!("{path}.proof_kind"),
                "is not a proof kind: github-oidc or k8s-sa-token",
            );
        }
        // `exchange` takes the entry of the token's issuer, so a second one for it would never be read.
        if !issuers.insert(issuer.issuer.as_str()) {
            return no(format!("{path}.issuer"), "two entries have the same issuer");
        }
        // An empty `jwks_uri` is allowed (the keys come by the issuer's metadata).
        if !issuer.jwks_uri.is_empty() {
            check_url(&issuer.jwks_uri).or_else(|r| no(format!("{path}.jwks_uri"), r))?;
            if !issuer.keys.is_empty() {
                return no(
                    format!("{path}.keys"),
                    "an entry has keys or a jwks_uri, not both",
                );
            }
        }
        trusted_keys(&path, &issuer.keys)?;
        if issuer.proof_kind != KIND_K8S {
            if !issuer.cluster.is_empty() {
                return no(
                    format!("{path}.cluster"),
                    "only an entry of the proof kind k8s-sa-token names a cluster",
                );
            }
            continue;
        }
        // The name is a part of the name of each workload (ADR 0022), so two clusters never share one.
        if !valid_part(&issuer.cluster) {
            return no(
                format!("{path}.cluster"),
                "an entry of the proof kind k8s-sa-token names its cluster: lower-case letters, digits, '-', '_' and '.', at most 128",
            );
        }
        if !clusters.insert(issuer.cluster.as_str()) {
            return no(
                format!("{path}.cluster"),
                "two entries have the same cluster",
            );
        }
        if issuer.audiences.is_empty() {
            return no(
                format!("{path}.audiences"),
                "an entry of the proof kind k8s-sa-token names the audience of its tokens",
            );
        }
        if issuer.jwks_uri.is_empty() && issuer.keys.is_empty() {
            return no(
                format!("{path}.keys"),
                "an entry of the proof kind k8s-sa-token has keys or a jwks_uri",
            );
        }
    }
    Ok(())
}

/// The name a message carries must be its item's id, or absent.
/// The id a keyed item carries must be its id. The block serves an item as it was signed, and the actors read the name from
/// the message, so an item that leaves it out would reach them with none (store@ of v2.0.0-alpha.1 filled it in).
fn named(given: &str, id: &str, key: &str) -> F {
    if given.is_empty() {
        no(key, "required: the id of the item")
    } else if given == id {
        Ok(())
    } else {
        no(key, "is not the id of the item")
    }
}

/// The ID-token claims an upstream's `subject_claim` may not name: the e-mail address (OpenID Connect Core 1.0
/// section 5.1 `email`), the user name (`preferred_username`, which section 5.1 says "MAY be any valid JSON string" and
/// "MUST NOT rely upon ... being unique"), Microsoft's `upn` and the display `name`.
const MUTABLE_CLAIMS: [&str; 4] = ["email", "preferred_username", "upn", "name"];

fn upstream(id: &str, u: &pb::Upstream) -> F {
    named(&u.name, id, "name")?;
    check_url(&u.issuer).or_else(|r| no("issuer", r))?;
    // The one way there is for sluis to learn that a person has left (ADR 0100). A word that is not it promises nothing.
    if !["", "operator-hold"].contains(&u.leavers.as_str()) {
        return no("leavers", "is operator-hold, or left out");
    }
    // A person is the pair of the issuer and this claim's value, with no fallback (ADR 0019, "Linking an upstream
    // account"). A claim that changes for a person would make a renamed account a new person, so the claims that do
    // are refused here, in every environment (REQ-SUBJ-044).
    if MUTABLE_CLAIMS.contains(&u.subject_claim.as_str()) {
        return no(
            "subject_claim",
            "is a claim that changes for a person; name a stable one such as sub or oid",
        );
    }
    Ok(())
}

/// A grant name, `<scope>:<thing>:<role>` or `<scope>:<vendor>:<project>:<customer>:<role>`: three parts or five, each 1 to
/// 64 ASCII letters, digits, `-` and `_` (docs/reference/policy.md "Format", ADR 0055). The rule is the vocabulary kit's, so
/// store@ and `policy` read a name the same way.
fn grant_name(s: &str) -> bool {
    sluis_vocab::GrantName::split(s).is_some()
}

/// Whether the client is a public one with the `native` profile: an app on the person's own computer.
fn native_app(c: &pb::InstallationClient) -> bool {
    c.kind == "public" && c.profile == "native"
}

fn installation_client(id: &str, c: &pb::InstallationClient) -> F {
    named(&c.id, id, "id")?;
    for (i, r) in c.redirects.iter().enumerate() {
        check_client_redirect(r, native_app(c))
            .or_else(|rule| no(format!("redirects[{i}]"), rule))?;
    }
    // Where a browser may go back to after a sign-out that the client started: an address of the same kind as a redirect
    // (REQ-AUTHN-090).
    for (i, r) in c.post_logout_redirects.iter().enumerate() {
        check_redirect(r).or_else(|rule| no(format!("post_logout_redirects[{i}]"), rule))?;
    }
    // Where sluis itself posts the logout token (OpenID Connect Back-Channel Logout 1.0 section 2.2, which forbids a
    // fragment): held to the shape of a redirect, and never taken from a request (ADR 0060).
    if !c.backchannel_logout_uri.is_empty() {
        let field = "backchannel_logout_uri";
        check_redirect(&c.backchannel_logout_uri).or_else(|rule| no(field, rule))?;
        if c.backchannel_logout_uri.contains('#') {
            return no(field, "must not hold a fragment");
        }
        if c.kind == "exchange" {
            return no(field, "an exchange client signs no person in");
        }
    }
    // What a client asks of a person is never left out: an empty list admits nobody, and a client that nobody can sign in to
    // is a slip that should stop the load, not wait for the first request (ADR 0021, "The fields added at parity";
    // REQ-CLIENT-050).
    if c.requires.is_empty() {
        return no("requires", "must name at least one grant");
    }
    for (i, r) in c.requires.iter().enumerate() {
        // A wildcard in `requires` would admit by pattern, where the rule should name the thing (ADR 0020, "Grant
        // names and the vocabulary"; REQ-POLICY-012). Whether the name is declared is checked with the vocabulary.
        let at = format!("requires[{i}]");
        if r.contains('*') {
            return no(at, "a wildcard is not allowed in requires");
        }
        if !grant_name(r) {
            return no(
                at,
                "is not a grant name, <scope>:<thing>:<role> or <scope>:<vendor>:<project>:<customer>:<role>",
            );
        }
    }
    // A client lowers its tokens with `ttl_cap` and never raises them past the built-in cap (ADR 0020; REQ-TOKEN-038).
    if let Some(d) = c.ttl_cap.as_option()
        && duration(Some(d), "ttl_cap")? > ACCESS_TOKEN_CAP
    {
        return no("ttl_cap", "above the built-in cap of one hour");
    }
    // The profile is a public client's alone (ADR 0021, "The client declaration"): `browser`, whose redirects are exact https
    // addresses, or `native`, an app on the person's own host with the loopback redirects of RFC 8252. Left out, a public
    // client is a browser's. A confidential client is the `service` profile and an exchange client the `machine` profile by
    // their kind, so they say none (REQ-CLIENT-051).
    if c.kind == "public" {
        if !["", "browser", "native"].contains(&c.profile.as_str()) {
            return no("profile", "a public client is browser or native");
        }
    } else if !c.profile.is_empty() {
        return no("profile", "only a public client has a profile");
    }
    // The algorithm of the client's ID tokens: ES384 when it is left out (ADR 0006, "Named exceptions"). An exchange client
    // is given access tokens only, so it has no ID token to sign (REQ-CLIENT-046). That the KeyPlan lists the RS256 purpose
    // is a rule of the set.
    if !c.signing_alg.is_empty() && c.kind == "exchange" {
        return no("signing_alg", "an exchange client gets no ID token");
    }
    client_keys(c)?;
    client_resources(c)?;
    // How a code is bound to the client that asked for it: PKCE with S256 unless the client says `nonce`, which only a
    // confidential client can say (RFC 9700 section 2.1.1; REQ-AUTHN-102). The same rule is run again where the code is
    // issued and redeemed, in case this one is bypassed.
    if c.pkce == "nonce" && c.kind != "confidential" {
        return no(
            "pkce",
            "only a confidential client can take the nonce in place of PKCE",
        );
    }
    // An exchange client never asks for a person's code, so it has nothing to bind (REQ-CLIENT-020).
    if !c.pkce.is_empty() && c.kind == "exchange" {
        return no("pkce", "an exchange client is given no code to bind");
    }
    // An exchange client signs no person in, so no address is ever sent a code of its own. A redirect would also make it a
    // sign-in client, which no exchange gives a token (ADR 0051; REQ-EXCH-030).
    if !c.redirects.is_empty() && c.kind == "exchange" {
        return no("redirects", "an exchange client signs no person in");
    }
    if !c.post_logout_redirects.is_empty() && c.kind == "exchange" {
        return no(
            "post_logout_redirects",
            "an exchange client signs no person in",
        );
    }
    // Nor on another device (RFC 8628; REQ-AUTHN-120).
    if c.device_authorization && c.kind == "exchange" {
        return no(
            "device_authorization",
            "an exchange client signs no person in",
        );
    }
    session_class(c)?;
    // The things whose grant names the client's tokens carry in every scope and role, beyond the pairs of `requires`
    // (ADR 0020, "The claims of a token"; REQ-CLIENT-049). A thing is a name of the vocabulary, which is checked with the
    // set; a wildcard and a grant name are no thing, and a thing named twice is a slip that would read as two.
    for (i, g) in c.groups.iter().enumerate() {
        let at = format!("groups[{i}]");
        if g.contains('*') {
            return no(at, "a wildcard is not allowed in groups");
        }
        if !sluis_vocab::valid_thing(g) {
            return no(at, "is not a thing name");
        }
        if c.groups[..i].contains(g) {
            return no(at, "names a thing twice");
        }
    }
    Ok(())
}

/// Whose sessions a client has (ADR 0018, "The classes"), and the name a person is shown for it. An agent is a program
/// that a person consents to by name, in a browser of their own: it is no resource client, it has no device
/// authorization grant, and it has a name.
fn session_class(c: &pb::InstallationClient) -> F {
    if !["", "human", AGENT_CLASS].contains(&c.session_class.as_str()) {
        return no("session_class", "is human or agent");
    }
    if !c.display_name.is_empty() && !shown_text(&c.display_name, RESOURCE_NAME_MAX) {
        return no(
            "display_name",
            "must be a name of at most 128 bytes, with no control or invisible character",
        );
    }
    if c.session_class != AGENT_CLASS {
        return Ok(());
    }
    if c.kind == "exchange" {
        return no("session_class", "an exchange client signs no person in");
    }
    if c.device_authorization {
        return no(
            "device_authorization",
            "an agent client has no device authorization grant",
        );
    }
    if c.display_name.is_empty() {
        return no(
            "display_name",
            "an agent client has a name a person is shown",
        );
    }
    Ok(())
}

/// The class of a client whose sessions are an agent's. Empty or `human` is a person's own.
const AGENT_CLASS: &str = "agent";

/// Whether a text of a document can be shown to a person as it is: not blank, at most `max` bytes, and no control or
/// invisible character (the bidirectional controls are among them).
fn shown_text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(is_unsafe)
}

/// The most resources one client may declare, and the longest URI and display name of one: the URI is sealed into the
/// sign-in cookie, which has a size of its own.
const RESOURCES_MAX: usize = 16;
const RESOURCE_URI_MAX: usize = 256;
const RESOURCE_NAME_MAX: usize = 128;

/// The most scopes one resource declares, and the longest name and consent text of one.
const SCOPES_MAX: usize = 16;
const SCOPE_NAME_MAX: usize = 64;
const SCOPE_TEXT_MAX: usize = 256;

/// The scope names that are not a resource's: those of OpenID Connect, and `groups`, which other providers use for a
/// claim.
const RESERVED_SCOPES: [&str; 7] = [
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
    "groups",
];

/// The scopes of a resource (ADR 0097, "What the person allowed"). Only a resource with `agents` has any. That a name
/// means the same at every resource, and that a `requires` name is declared, are rules of the set.
fn resource_scopes(i: usize, r: &pb::ClientResource) -> F {
    let at = format!("resources[{i}].scopes");
    if r.scopes.is_empty() {
        return Ok(());
    }
    if !r.agents {
        return no(at, "only a resource with agents has scopes");
    }
    if r.scopes.len() > SCOPES_MAX {
        return no(at, "at most 16 scopes");
    }
    for (j, s) in r.scopes.iter().enumerate() {
        let at = |f: &str| format!("resources[{i}].scopes[{j}].{f}");
        let narrow = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_:".contains(&b);
        if s.name.is_empty() || s.name.len() > SCOPE_NAME_MAX || !s.name.bytes().all(narrow) {
            return no(
                at("name"),
                "must be at most 64 bytes of a-z, 0-9, \".\", \"-\", \"_\" and \":\"",
            );
        }
        if RESERVED_SCOPES.contains(&s.name.as_str()) {
            return no(at("name"), "is a name that sluis or OpenID Connect uses");
        }
        if r.scopes[..j].iter().any(|o| o.name == s.name) {
            return no(at("name"), "names a scope twice");
        }
        if !shown_text(&s.text, SCOPE_TEXT_MAX) {
            return no(
                at("text"),
                "must be a text of at most 256 bytes, with no control or invisible character",
            );
        }
        for (k, name) in s.requires.iter().enumerate() {
            let at = at(&format!("requires[{k}]"));
            if name.contains('*') {
                return no(at, "a wildcard is not allowed in requires");
            }
            if !grant_name(name) {
                return no(
                    at,
                    "is not a grant name, <scope>:<thing>:<role> or <scope>:<vendor>:<project>:<customer>:<role>",
                );
            }
        }
    }
    Ok(())
}

/// The clients whose tokens a part of sluis takes itself: KV and the sessions service. Neither reads `act` and `scope` for
/// an agent's rights and both refuse a token that has them, so their resources are never declared for agents (ADR 0097,
/// "Who receives such a token").
const OWN_AUDIENCES: [&str; 2] = ["kv", "sessions"];

/// The resources of a resource client (ADR 0021, "Resources"; RFC 8707 section 2). That no URI is declared twice is a rule
/// of the set.
fn client_resources(c: &pb::InstallationClient) -> F {
    if c.resources.is_empty() {
        return Ok(());
    }
    // A resource names an audience that a sign-in may ask for, so only a client that signs nobody in declares one
    // (ADR 0051).
    if c.kind != "exchange" {
        return no(
            "resources",
            "only a resource client (kind exchange) declares resources",
        );
    }
    if c.resources.len() > RESOURCES_MAX {
        return no("resources", "at most 16 resources");
    }
    for (i, r) in c.resources.iter().enumerate() {
        let at = |f: &str| format!("resources[{i}].{f}");
        check_resource_uri(&r.uri).or_else(|rule| no(at("uri"), rule))?;
        resource_scopes(i, r)?;
        if !shown_text(&r.display_name, RESOURCE_NAME_MAX) {
            return no(
                at("display_name"),
                "must be a name of at most 128 bytes, with no control or invisible character",
            );
        }
        for (j, name) in r.requires.iter().enumerate() {
            let at = at(&format!("requires[{j}]"));
            if name.contains('*') {
                return no(at, "a wildcard is not allowed in requires");
            }
            if !grant_name(name) {
                return no(
                    at,
                    "is not a grant name, <scope>:<thing>:<role> or <scope>:<vendor>:<project>:<customer>:<role>",
                );
            }
        }
        if let Some(d) = r.ttl_cap.as_option()
            && duration(Some(d), &at("ttl_cap"))? > ACCESS_TOKEN_CAP
        {
            return no(at("ttl_cap"), "above the built-in cap of one hour");
        }
    }
    Ok(())
}

/// A resource's URI: an absolute `https` URI with a host, no fragment and no user information (RFC 8707 section 2). It is
/// compared byte for byte with what a request sends, so it is printable ASCII, which is the one way to write it.
fn check_resource_uri(s: &str) -> Result<(), &'static str> {
    if s.len() > RESOURCE_URI_MAX {
        return Err("must be at most 256 bytes");
    }
    check_url(s)?;
    if !s.starts_with("https://") {
        return Err("must be an absolute https URI");
    }
    if !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("must be printable ASCII (percent-encode anything else)");
    }
    if s.contains('#') {
        return Err("must not hold a fragment");
    }
    if !authority_is_an_origin(s) {
        return Err("must name a host, with an optional port");
    }
    Ok(())
}

/// FrontHost (ADR 0017 "Passkeys", ADR 0035): the relying-party ID, its display name and the exact web origins that may
/// complete a ceremony. An origin is as a browser serializes it, so a document that spells it another way (a default port, a
/// path, upper case) is refused rather than left to never match. The block holds the form, the bound and the repeat.
fn front_host(f: &pb::FrontHost) -> F {
    if !host_name(&f.rp_id) {
        return no("rp_id", "is not a lower-case host name");
    }
    if f.rp_name.chars().any(char::is_control) {
        return no("rp_name", "must have no control character");
    }
    for (i, origin) in f.origins.iter().enumerate() {
        let at = format!("origins[{i}]");
        let Some(host) = web_origin(origin) else {
            return no(at, "not a web origin, https://host[:port]");
        };
        // A page can claim a relying-party ID that is its own host or a parent of it (WebAuthn section 5.1.3).
        if host != f.rp_id && !host.ends_with(&format!(".{}", f.rp_id)) {
            return no(at, "is not the rp_id or a host below it");
        }
    }
    Ok(())
}

/// A host name of lower-case letters, digits and hyphens in labels of 1 to 63 characters, at most 253 in all, with no IP
/// address (a relying-party ID is never one) and no trailing dot.
fn host_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

/// The host of a web origin as a browser serializes it: `https://host` or `https://host:port`, with a port that is not the
/// default one, and `http` only for `localhost` (a secure context, WebAuthn section 5.1.3). None when `s` is anything else.
fn web_origin(s: &str) -> Option<&str> {
    let (scheme, rest) = s.split_once("://")?;
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if !host_name(host) {
        return None;
    }
    match scheme {
        "https" => {}
        "http" if host == "localhost" => {}
        _ => return None,
    }
    if let Some(p) = port {
        let n: u32 = if p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()) && !p.starts_with('0')
        {
            p.parse().ok()?
        } else {
            return None;
        };
        if n == 0 || n > 65535 || (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
            return None;
        }
    }
    Some(host)
}

/// The shortest and longest time a passkey sign-in may go without a sign-in at the upstream.
const RECHECK_MIN: Duration = Duration::from_secs(3600);
const RECHECK_MAX: Duration = Duration::from_secs(90 * 86400);

/// SignInMethods (ADR 0017 "The passkey class"): the acr a passkey sign-in states, the client a registration is admitted for,
/// and how long a passkey sign-in goes without the upstream. That the acr is listed and the client signs people in is the
/// set's to check.
fn sign_in_methods(m: &pb::SignInMethods) -> F {
    if !valid_part(&m.registration_client) {
        return no("registration_client", "is not a client id");
    }
    if let Some(d) = m.upstream_recheck.as_option() {
        let d = duration(Some(d), "upstream_recheck")?;
        if !(RECHECK_MIN..=RECHECK_MAX).contains(&d) {
            return no("upstream_recheck", "must be between 1 hour and 90 days");
        }
    }
    Ok(())
}

/// RateBound (ADR 0036 "Inside sluis"): the limits of the token buckets that `entry` keeps. Each limit that is named is held
/// to the bounds the release builds in (`sluis_store::ratebound`); a limit that is left out keeps its default.
fn rate_bound(r: &pb::RateBound) -> F {
    for (key, limit) in [
        ("token_client", &r.token_client),
        ("token_address", &r.token_address),
        ("authorize_client", &r.authorize_client),
        ("authorize_address", &r.authorize_address),
        ("recovery_address", &r.recovery_address),
        ("device_address", &r.device_address),
        ("device_entry_address", &r.device_entry_address),
        ("device_user_code", &r.device_user_code),
        ("kv_address", &r.kv_address),
        ("sessions_address", &r.sessions_address),
        ("console_address", &r.console_address),
        ("credentials_address", &r.credentials_address),
    ] {
        let Some(l) = limit.as_option() else {
            continue;
        };
        if !(1..=ratebound::LIMIT_MAX).contains(&l.limit) {
            return no(format!("{key}.limit"), "must be between 1 and 100000");
        }
        let window = duration(l.window.as_option(), &format!("{key}.window"))?;
        if !(ratebound::WINDOW_MIN..=ratebound::WINDOW_MAX).contains(&window) {
            return no(
                format!("{key}.window"),
                "must be between 1 second and 1 hour",
            );
        }
    }
    Ok(())
}

/// The versions a KV store may keep of a secret.
const KV_VERSIONS_MAX: u32 = 100;
/// The groups a KV store may name.
const KV_GROUPS_MAX: usize = 16;
/// The shortest and longest time a deleted value is kept.
const KV_RETENTION_MIN: Duration = Duration::from_secs(3600);
const KV_RETENTION_MAX: Duration = Duration::from_secs(365 * 86400);

/// The name of a KV store or of a group of stores: 1 to 32 characters of a-z, 0-9, `-` and `_` (ADR 0047 "What KV is").
fn kv_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

/// KvStore (ADR 0047): the store's name, its groups, the versions it keeps and how long a deleted value stays.
fn kv_store(id: &str, k: &pb::KvStore) -> F {
    // "-" stands for no scope, so no store has that name (ADR 0086).
    if !kv_name(id) || id == "-" {
        return no(
            "",
            "the name of a store is 1 to 32 characters of a-z, 0-9, - and _, and not - alone",
        );
    }
    if k.groups.len() > KV_GROUPS_MAX {
        return no("groups", "too many items");
    }
    for (i, g) in k.groups.iter().enumerate() {
        if !kv_name(g) {
            return no(
                format!("groups[{i}]"),
                "is not a group name: 1 to 32 characters of a-z, 0-9, - and _",
            );
        }
        if k.groups[..i].contains(g) {
            return no(format!("groups[{i}]"), "is listed twice");
        }
    }
    if k.max_versions > KV_VERSIONS_MAX {
        return no("max_versions", "must be at most 100");
    }
    if let Some(d) = k.soft_delete_retention.as_option() {
        let d = duration(Some(d), "soft_delete_retention")?;
        if !(KV_RETENTION_MIN..=KV_RETENTION_MAX).contains(&d) {
            return no(
                "soft_delete_retention",
                "must be between 1 hour and 365 days",
            );
        }
    }
    Ok(())
}

/// The longest audience of the tokens of programs.
const PROGRAM_AUDIENCE_MAX: usize = 512;

/// ProgramTrust (ADR 0110): the clusters whose tokens a program may show, each with the keys that stand here. That nothing
/// else of sluis takes the audience is a rule of the set.
fn program_trust(t: &pb::ProgramTrust) -> F {
    // `programs` compares it byte for byte with the token's, so it is printable ASCII, which is the one way to write it.
    if !(1..=PROGRAM_AUDIENCE_MAX).contains(&t.audience.len())
        || !t.audience.bytes().all(|b| b.is_ascii_graphic())
    {
        return no(
            "audience",
            "is 1 to 512 characters of printable ASCII without a space",
        );
    }
    if !(1..=programid::ISSUERS_MAX).contains(&t.issuers.len()) {
        return no("issuers", "names 1 to 64 clusters");
    }
    let mut issuers = BTreeSet::new();
    let mut clusters = BTreeSet::new();
    for (i, issuer) in t.issuers.iter().enumerate() {
        let path = format!("issuers[{i}]");
        check_url(&issuer.issuer).or_else(|r| no(format!("{path}.issuer"), r))?;
        if !issuers.insert(issuer.issuer.as_str()) {
            return no(format!("{path}.issuer"), "two entries have the same issuer");
        }
        if !valid_part(&issuer.cluster) {
            return no(
                format!("{path}.cluster"),
                "an entry names its cluster: lower-case letters, digits, '-', '_' and '.', at most 128",
            );
        }
        // The name is a part of the name of each workload (ADR 0022), so two clusters never share one.
        if !clusters.insert(issuer.cluster.as_str()) {
            return no(
                format!("{path}.cluster"),
                "two entries have the same cluster",
            );
        }
        if issuer.keys.is_empty() {
            return no(
                format!("{path}.keys"),
                "an entry has the public keys of its issuer: nothing is fetched",
            );
        }
        trusted_keys(&path, &issuer.keys)?;
    }
    Ok(())
}

/// ProgramKeys (ADR 0110): the program's name, the names of its keys, and who may open and seal with each. Whether the
/// clusters are known, and whether another program lists the same identity, are rules of the set.
fn program_keys(id: &str, p: &pb::ProgramKeys) -> F {
    if !programid::is_name(id) {
        return no(
            "",
            "the name of a program is 1 to 32 characters of a-z, 0-9, - and _, and not - alone",
        );
    }
    if !(1..=programid::KEYS_MAX).contains(&p.keys.len()) {
        return no("keys", "names 1 to 64 keys");
    }
    for (i, k) in p.keys.iter().enumerate() {
        if !programid::is_name(k) {
            return no(
                format!("keys[{i}]"),
                "the name of a key is 1 to 32 characters of a-z, 0-9, - and _, and not - alone",
            );
        }
        if p.keys[..i].contains(k) {
            return no(format!("keys[{i}]"), "is listed twice");
        }
    }
    if p.identities.len() > programid::IDENTITIES_MAX {
        return no("identities", "at most 64 identities");
    }
    for (i, who) in p.identities.iter().enumerate() {
        let path = format!("identities[{i}]");
        if let Some((field, rule)) = workload(who).fault() {
            return no(format!("{path}.{field}"), rule);
        }
        if p.identities[..i]
            .iter()
            .any(|o| workload(o) == workload(who))
        {
            return no(path, "the same identity is listed twice");
        }
        if who.open.is_empty() && who.seal.is_empty() {
            return no(path, "has no right: name a key in open or in seal");
        }
        for (right, keys) in [("open", &who.open), ("seal", &who.seal)] {
            for (j, k) in keys.iter().enumerate() {
                if !p.keys.contains(k) {
                    return no(
                        format!("{path}.{right}[{j}]"),
                        "is a key that keys does not list",
                    );
                }
                if keys[..j].contains(k) {
                    return no(format!("{path}.{right}[{j}]"), "is listed twice");
                }
            }
        }
    }
    Ok(())
}

fn workload(i: &pb::ProgramIdentity) -> programid::Workload<'_> {
    programid::Workload {
        cluster: &i.cluster,
        namespace: &i.namespace,
        service_account: &i.service_account,
    }
}

/// The most entries of the limits, and the most prefixes of an entry and of a target.
const MINT_BOUNDS_MAX: usize = 64;
const MINT_PREFIXES_MAX: usize = 16;
const MINT_PREFIX_LEN_MAX: usize = 512;
/// The life of a key: a shorter one than 15 minutes is renewed all the time, and a stolen one works until its end. sluis sets
/// the longest itself: R2 takes a signed key of any life (measured once).
const MINT_LIFE_MIN: Duration = Duration::from_secs(15 * 60);
const MINT_LIFE_MAX: Duration = Duration::from_secs(12 * 3600);
/// The life of a key of a target that names none, and the longest that limits which name none allow.
const MINT_LIFE_DEFAULT: Duration = Duration::from_secs(3600);

/// The name of a target and of a parent key: 1 to 63 characters of a-z, 0-9 and -, and no - at the start.
fn mint_name(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A life of a key, when the document has one.
fn mint_life(d: Option<&PbDuration>, path: &str) -> F<Option<Duration>> {
    let Some(d) = d else {
        return Ok(None);
    };
    let d = duration(Some(d), path)?;
    if !(MINT_LIFE_MIN..=MINT_LIFE_MAX).contains(&d) {
        return no(path, "must be between 15 minutes and 12 hours");
    }
    Ok(Some(d))
}

/// MinterBounds (ADR 0113): the limits of the mint targets of the installation. Whether a target is within them is a rule of
/// the set.
fn minter_bounds(m: &pb::MinterBounds) -> F {
    if m.r2.len() > MINT_BOUNDS_MAX {
        return no("r2", "too many items");
    }
    for (i, b) in m.r2.iter().enumerate() {
        r2_reach(
            &b.account,
            &b.jurisdiction,
            &b.bucket,
            &b.prefixes,
            &b.access,
        )
        .and_then(|()| mint_life(b.max_lifetime.as_option(), "max_lifetime").map(|_| ()))
        .and_then(|()| bound_parents(&b.parents))
        .and_then(|()| whole_folders(&b.prefixes))
        .map_err(|f| Fault {
            path: format!("r2[{i}].{}", f.path),
            rule: f.rule,
        })?;
    }
    Ok(())
}

/// The shape that the audit emitter refuses in any string: something, "@", and then a "." with something on both sides,
/// with no space or other "@" between.
fn email_shaped(s: &str) -> bool {
    s.split(' ').any(|word| {
        let parts: Vec<&[u8]> = word.split('@').map(str::as_bytes).collect();
        parts
            .windows(2)
            .any(|w| !w[0].is_empty() && w[1].len() > 2 && w[1][1..w[1].len() - 1].contains(&b'.'))
    })
}

/// A prefix is compared as a string, so a limit ends in "/": without it "linux" would also allow "linux-secret/".
fn whole_folders(prefixes: &[String]) -> F {
    match prefixes.iter().position(|p| !p.ends_with('/')) {
        Some(i) => no(
            format!("prefixes[{i}]"),
            "ends in /: it is compared as a string, so without it the limit would be wider than it looks",
        ),
        None => Ok(()),
    }
}

/// The parent keys that an entry of the limits allows: at least one, each once, and each a name that a target can say.
fn bound_parents(parents: &[String]) -> F {
    if parents.is_empty() {
        return no(
            "parents",
            "names at least one parent key that a target may use",
        );
    }
    if parents.len() > MINT_BOUNDS_MAX {
        return no("parents", "too many items");
    }
    for (i, p) in parents.iter().enumerate() {
        parent_key(p, &format!("parents[{i}]"))?;
        if parents[..i].contains(p) {
            return no(format!("parents[{i}]"), "is listed twice");
        }
    }
    Ok(())
}

/// The id of a parent key. It is read under a name made of the id, so an id that makes no such name would give no key, ever.
fn parent_key(id: &str, path: &str) -> F {
    if secret_name(segment(PARENT_KEYS), id).is_none() {
        return no(
            path,
            "cannot name its secret (minter-secret--<parent>): lower-case words of letters and digits joined by single hyphens, starting with a letter, at most 48 characters",
        );
    }
    Ok(())
}

/// InstallationMinterTarget (ADR 0107): one target that the installation hands out keys for; the id is its name.
fn minter_target(id: &str, t: &pb::InstallationMinterTarget) -> F {
    if !mint_name(id) {
        return no(
            "",
            "the name of a target is 1 to 63 characters of a-z, 0-9 and -, and does not start with -",
        );
    }
    mint_life(t.lifetime.as_option(), "lifetime")?;
    let Some(r) = t.r2.as_option() else {
        return no("r2", "is required");
    };
    r2_target(r).map_err(|f| Fault {
        path: format!("r2.{}", f.path),
        rule: f.rule,
    })
}

/// What a target and an entry of the limits both say: the bucket, the prefixes and the access.
fn r2_reach(
    account: &str,
    jurisdiction: &str,
    bucket: &str,
    prefixes: &[String],
    access: &str,
) -> F {
    if account.len() != 32
        || !account
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return no("account", "is an account id: 32 characters of 0-9 and a-f");
    }
    if !["", "eu", "fedramp"].contains(&jurisdiction) {
        return no("jurisdiction", "must be eu or fedramp, or absent");
    }
    // The name becomes a claim of the key. One that no bucket can have would give a key for nothing.
    if !(3..=63).contains(&bucket.len()) || !mint_name(bucket) || bucket.ends_with('-') {
        return no(
            "bucket",
            "is 3 to 63 characters of a-z, 0-9 and -, and starts and ends with no -",
        );
    }
    if prefixes.len() > MINT_PREFIXES_MAX {
        return no("prefixes", "too many items");
    }
    for (i, p) in prefixes.iter().enumerate() {
        // An empty prefix is the whole bucket, which a reader of the list would not expect.
        if p.is_empty() || p.len() > MINT_PREFIX_LEN_MAX || p.chars().any(char::is_control) {
            return no(
                format!("prefixes[{i}]"),
                "is 1 to 512 bytes without control characters",
            );
        }
        // The record of each key holds the prefixes as JSON and has a size limit. A quote or a backslash takes two bytes there,
        // so prefixes within their own limits could pass it, and such a target would give no key.
        if p.contains(['"', '\\']) {
            return no(
                format!("prefixes[{i}]"),
                r#"holds no " and no \: each is doubled in the audit record of a key, which has a size limit"#,
            );
        }
        // No part of a prefix is empty, "." or "..": such a name reads as a path that it is not. One "/" may end it.
        if p.strip_suffix('/')
            .unwrap_or(p)
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
        {
            return no(
                format!("prefixes[{i}]"),
                "has no empty part (a leading / or //), and no . or .. between slashes",
            );
        }
        // The prefixes are in the record of each key, and no record holds an e-mail address: such a target would give no key.
        if email_shaped(p) {
            return no(
                format!("prefixes[{i}]"),
                "holds the shape of an e-mail address, which no audit record may hold",
            );
        }
        if prefixes[..i].contains(p) {
            return no(format!("prefixes[{i}]"), "is listed twice");
        }
    }
    if !["read", "read-write"].contains(&access) {
        return no("access", "must be read or read-write");
    }
    Ok(())
}

/// The first thing of a target that an entry of the limits for its bucket does not allow.
fn beyond(t: &pb::InstallationMinterTarget, r: &pb::R2Target, b: &pb::R2Bound) -> F {
    if !b.parents.contains(&r.parent) {
        return no(
            "r2.parent",
            "is not a parent key that MinterBounds lists for this bucket",
        );
    }
    if r.access == "read-write" && b.access != "read-write" {
        return no("r2.access", "MinterBounds allows read only here");
    }
    if !b.prefixes.is_empty() {
        if r.prefixes.is_empty() {
            return no(
                "r2.prefixes",
                "is required: MinterBounds allows some prefixes of this bucket and not the whole of it",
            );
        }
        if let Some(i) = r.prefixes.iter().position(|p| {
            !b.prefixes
                .iter()
                .any(|allowed| p.starts_with(allowed.as_str()))
        }) {
            return no(
                format!("r2.prefixes[{i}]"),
                "is outside the prefixes that MinterBounds allows",
            );
        }
    }
    let life = mint_life(t.lifetime.as_option(), "lifetime")?.unwrap_or(MINT_LIFE_DEFAULT);
    let most = mint_life(b.max_lifetime.as_option(), "max_lifetime")?.unwrap_or(MINT_LIFE_DEFAULT);
    if life > most {
        return no(
            "lifetime",
            "is longer than MinterBounds allows (a target and a limit that say nothing mean 1 hour)",
        );
    }
    Ok(())
}

/// Each mint target is within the limits (ADR 0113): one entry of MinterBounds for its bucket allows all that it says. No
/// document of the limits allows nothing.
fn minter_limits(v: &dyn View) -> Result<(), String> {
    let targets = messages::<pb::InstallationMinterTarget>(v, "InstallationMinterTarget")?;
    let limits = messages::<pb::MinterBounds>(v, "MinterBounds")?
        .into_iter()
        .next();
    for (id, t) in &targets {
        let broken = |path: &str, rule: &str| Err(at("InstallationMinterTarget", id, path, rule));
        let Some(r) = t.r2.as_option() else {
            continue; // refused by the rule of the item
        };
        let Some((_, limits)) = &limits else {
            return broken("", "the set has no MinterBounds, so no target is allowed");
        };
        let mut first = None;
        let mut allowed = false;
        for b in limits.r2.iter().filter(|b| {
            b.account == r.account && b.jurisdiction == r.jurisdiction && b.bucket == r.bucket
        }) {
            match beyond(t, r, b) {
                Ok(()) => allowed = true,
                Err(f) => first = first.or(Some(f)),
            }
        }
        if !allowed {
            return match first {
                Some(f) => broken(&f.path, &f.rule),
                None => broken(
                    "r2.bucket",
                    "no entry of MinterBounds allows this bucket (account, jurisdiction and name)",
                ),
            };
        }
    }
    Ok(())
}

/// A bucket of R2 and what a key may do in it.
fn r2_target(r: &pb::R2Target) -> F {
    r2_reach(
        &r.account,
        &r.jurisdiction,
        &r.bucket,
        &r.prefixes,
        &r.access,
    )?;
    parent_key(&r.parent, "parent")
}

/// The shortest and longest time between two archives, and between two copies of the audit log.
const BACKUP_INTERVAL_MIN: Duration = Duration::from_secs(5 * 60);
const BACKUP_INTERVAL_MAX: Duration = Duration::from_secs(31 * 86400);
/// The longest time an archive is kept: ten years of 366 days.
const BACKUP_RETENTION_MAX: Duration = Duration::from_secs(3660 * 86400);
/// The recipients of an archive key, as the archive format bounds them (docs/reference/backup-archive.md).
const BACKUP_RECIPIENTS_MAX: usize = 16;
/// The two roles of a recipient: the key of the restore role, and the backup recovery key (ADR 0010 "The archive key").
const BACKUP_RESTORE: &str = "restore";
const BACKUP_RECOVERY: &str = "recovery";

/// BackupPlan (ADR 0010, ADR 0082): the bounds of its times, and recipients that can receive an archive key, the recovery key always
/// among them (REQ-BACKUP-007): an archive that only the installation's own keys open is lost with them.
fn backup_plan(p: &pb::BackupPlan) -> F {
    let between = |d: Option<&PbDuration>, path: &str| -> F<Option<Duration>> {
        let Some(d) = d else {
            return Ok(None);
        };
        let d = duration(Some(d), path)?;
        if !(BACKUP_INTERVAL_MIN..=BACKUP_INTERVAL_MAX).contains(&d) {
            return no(path, "must be between 5 minutes and 31 days");
        }
        Ok(Some(d))
    };
    let interval = between(p.interval.as_option(), "interval")?;
    between(
        p.audit_log_copy_interval.as_option(),
        "audit_log_copy_interval",
    )?;
    if let Some(d) = p.retention.as_option() {
        let retention = duration(Some(d), "retention")?;
        if retention > BACKUP_RETENTION_MAX {
            return no("retention", "must be at most 10 years");
        }
        if interval.is_some_and(|i| retention < i) {
            return no(
                "retention",
                "is shorter than the interval: there would be times with no archive",
            );
        }
    }
    if p.recipients.len() > BACKUP_RECIPIENTS_MAX {
        return no("recipients", "too many items");
    }
    // Every recipient is a pair, in its one encoding (ADR 0101), so a key that is listed twice is seen.
    let mut points: Vec<Vec<u8>> = Vec::new();
    for (i, r) in p.recipients.iter().enumerate() {
        if r.role != BACKUP_RESTORE && r.role != BACKUP_RECOVERY {
            return no(
                format!("recipients[{i}].role"),
                "must be restore or recovery",
            );
        }
        let at = format!("recipients[{i}].public_key");
        let read = plan_pair(&r.public_key, &at)?;
        // One key in both roles is one key to lose.
        if p.recipients[..i]
            .iter()
            .any(|o| o.public_key == r.public_key)
        {
            return no(at, "is listed twice");
        }
        if points.contains(&read.point) {
            return no(at, "has a P-384 half that another entry has");
        }
        points.push(read.point);
    }
    if !p.recipients.iter().any(|r| r.role == BACKUP_RECOVERY) {
        return no("recipients", "must have a recovery key");
    }
    // ADR 0103. Whether the date has passed or is too far away is not judged here: that takes a clock, and a plan never stops a
    // start for what the clock says.
    if !p.one_recovery_key_until.is_empty() {
        if calendar_day(&p.one_recovery_key_until).is_none() {
            return no(ONE_KEY_UNTIL, "is not a calendar date, YYYY-MM-DD");
        }
        if p.recipients.len() > 1 {
            return no(
                ONE_KEY_UNTIL,
                "is for a plan with one recipient, the recovery key: take it out",
            );
        }
    }
    Ok(())
}

// ---- The date of a plan with one recovery key (ADR 0103) ------------------------------------------------------------

/// The field of a `BackupPlan` that lets a production plan name the recovery key alone.
const ONE_KEY_UNTIL: &str = "one_recovery_key_until";
/// The most days from today to that date, in a plan that `sluis config check` accepts.
const ONE_KEY_DAYS_MAX: i64 = 366;

/// The day of a date written `YYYY-MM-DD`, counted from 1970-01-01 in the proleptic Gregorian calendar; `None` for text of
/// another form and for a day that no month has.
fn calendar_day(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10
        || !b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
    {
        return None;
    }
    let number = |from: usize, to: usize| s.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=days).contains(&day) {
        return None;
    }
    // Years that begin in March, so that the leap day is the last of one.
    let year = if month <= 2 { year - 1 } else { year };
    let (era, of_era) = (year.div_euclid(400), year.rem_euclid(400));
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    Some(era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468)
}

/// The day of `now` in UTC, counted as [`calendar_day`] counts.
fn today(now: SystemTime) -> i64 {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs() / 86_400).ok())
        .unwrap_or(0)
}

/// Why `sluis config check` refuses the date `until` of a `BackupPlan` at `now` (REQ-BACKUP-100). The loader has refused a
/// text that is no date. An empty text, a plan without the field, is no refusal.
pub(super) fn one_recovery_key_refusal(until: &str, now: SystemTime) -> Option<&'static str> {
    let left = calendar_day(until)? - today(now);
    if left < 0 {
        return Some("has passed: add a second recovery key, or give a later date");
    }
    (left > ONE_KEY_DAYS_MAX).then_some("is more than 366 days away")
}

/// Whether the plan of the set names one recovery key until a date that `now` is past: what store@ warns of
/// (REQ-BACKUP-103). Never a refusal.
fn one_recovery_key_passed(v: &dyn View, now: SystemTime) -> bool {
    messages::<pb::BackupPlan>(v, "BackupPlan")
        .ok()
        .and_then(|plans| plans.into_iter().next())
        .and_then(|(_, p)| calendar_day(&p.one_recovery_key_until))
        .is_some_and(|until| until < today(now))
}

// ---- The rules of the set -------------------------------------------------------------------------------------------

/// The checks that span documents (signed-config.md "The snapshot", step 3 of the set).
fn set(boundary: &str, v: &dyn View) -> Result<(), String> {
    let Some((_, b)) = messages::<pb::Boundary>(v, "Boundary")?.into_iter().next() else {
        return Err("Boundary: the set has no Boundary".into());
    };
    if b.name != boundary {
        return Err(at(
            "Boundary",
            SINGLETON_ID,
            "name",
            "is not the boundary of the bootstrap file",
        ));
    }
    declared(&b, v)?;
    // An installation declares its grant vocabulary, so that a name nobody declared cannot load (ADR 0020, REQ-POLICY-013).
    if !b.declared_kinds.iter().any(|k| k == "GrantVocabulary") {
        return Err(at(
            "Boundary",
            SINGLETON_ID,
            "declared_kinds",
            "must declare GrantVocabulary",
        ));
    }
    floors(&b, v)?;
    trust_entries(&b, v)?;
    clients(v)?;
    programs(&b, v)?;
    device_verification_client(&b, v)?;
    console_client(&b, v)?;
    acr_values(&b, v)?;
    minter_limits(v)?;
    policy_names(v)?;
    backup_plans(&b, v)?;
    recovery_wraps(&b, v)?;
    key_plans(&b, v)
}

/// Production has a backup plan, with an interval, a retention and a recipient of each role (REQ-BACKUP-053, 039, 007), or the
/// recovery key alone with `one_recovery_key_until` (ADR 0103): the release
/// has no default for them, and an installation nobody can restore must not run as if it had a backup. The other environments may
/// have none.
fn backup_plans(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    if b.environment != "production" {
        return Ok(());
    }
    let Some((id, p)) = messages::<pb::BackupPlan>(v, "BackupPlan")?
        .into_iter()
        .next()
    else {
        return Err("BackupPlan: production needs a backup plan, and the set has none".into());
    };
    let broken = |path: &str, rule: &str| Err(at("BackupPlan", id, path, rule));
    if p.interval.as_option().is_none() {
        return broken("interval", "production needs one, and there is no default");
    }
    if p.retention.as_option().is_none() {
        return broken("retention", "production needs one, and there is no default");
    }
    // ADR 0103: the recovery key alone, when the plan says so. The rules of the item allow the field with one recipient only.
    if p.one_recovery_key_until.is_empty() && !p.recipients.iter().any(|r| r.role == BACKUP_RESTORE)
    {
        return broken(
            "recipients",
            "production needs a restore key beside the recovery key, or one_recovery_key_until",
        );
    }
    Ok(())
}

/// Each KV store and group that a rule of the Policy names is one a `KvStore` document declares (REQ-KV-040), each program and key
/// of a program is one of a `ProgramKeys` document, and each target one that has an `InstallationMinterTarget` document (ADR 0107): a rule for
/// another one never matches, so a `forbid` with a misspelt name would forbid nothing. The refusal names the rule and the name,
/// which are both configuration and no secret.
fn policy_names(v: &dyn View) -> Result<(), String> {
    use super::kvnames::Named;
    let Some(cedar) = opaque(v, "Policy") else {
        return Ok(());
    };
    let cedar =
        std::str::from_utf8(cedar).map_err(|_| at("Policy", SINGLETON_ID, "", "not UTF-8"))?;
    let stores = messages::<pb::KvStore>(v, "KvStore")?;
    let programs = messages::<pb::ProgramKeys>(v, "ProgramKeys")?;
    let targets = messages::<pb::InstallationMinterTarget>(v, "InstallationMinterTarget")?;
    for n in super::kvnames::names(cedar) {
        let (what, kind, declared) = match n.what {
            Named::Store => (
                "KV store",
                "KvStore",
                stores.iter().any(|(id, _)| *id == n.name),
            ),
            Named::Group => (
                "KV group",
                "KvStore",
                stores.iter().any(|(_, s)| s.groups.contains(&n.name)),
            ),
            Named::Program => (
                "program",
                "ProgramKeys",
                programs.iter().any(|(id, _)| *id == n.name),
            ),
            Named::ProgramKey => (
                "key of a program",
                "ProgramKeys",
                programid::split(&n.name).is_some_and(|(program, key)| {
                    programs
                        .iter()
                        .any(|(id, p)| *id == program && p.keys.iter().any(|k| k == key))
                }),
            ),
            Named::Target => (
                "target",
                "InstallationMinterTarget",
                targets.iter().any(|(id, _)| *id == n.name),
            ),
        };
        if !declared {
            return Err(at(
                "Policy",
                SINGLETON_ID,
                "",
                &format!(
                    "the rule {:?} names the {what} {:?}, which no {kind} document declares",
                    n.rule, n.name
                ),
            ));
        }
    }
    Ok(())
}

/// The kinds the Boundary declares (the loader's `declared_kinds` of old): each is a kind store@ has rules for, and has its
/// items. A kind the Boundary does not declare may have items too (an optional kind such as RateBound, whose `{"default": {}}`
/// keeps every default); they were checked above, as the block serves them.
fn declared(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    for (i, name) in b.declared_kinds.iter().enumerate() {
        if name == "Boundary" {
            continue;
        }
        if !CHECKED.contains(&name.as_str()) {
            return Err(at(
                "Boundary",
                SINGLETON_ID,
                &format!("declared_kinds[{i}]"),
                "is a kind store@ has no rules for",
            ));
        }
        if listed(v, name).is_empty() {
            return Err(format!(
                "{name}: the Boundary declares the kind, and its document has no item"
            ));
        }
    }
    Ok(())
}

/// A workload of a cluster has a name that begins with the trust domain of the boundary (ADR 0022, ADR 0109). A token of
/// the boundary's own issuer is never looked up in ExchangeTrust, so an entry for it would never be read.
fn trust_entries(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    for (id, t) in messages::<pb::ExchangeTrust>(v, "ExchangeTrust")? {
        if let Some(i) = t.issuers.iter().position(|i| i.issuer == b.issuer) {
            return Err(at(
                "ExchangeTrust",
                id,
                &format!("issuers[{i}].issuer"),
                "is the boundary's own issuer, whose tokens need no entry",
            ));
        }
        if b.trust_domain.is_empty() && t.issuers.iter().any(|i| i.proof_kind == KIND_K8S) {
            return Err(at(
                "Boundary",
                SINGLETON_ID,
                "trust_domain",
                "required: an entry of ExchangeTrust has the proof kind k8s-sa-token",
            ));
        }
    }
    Ok(())
}

/// The rules of the two kinds of programs together (ADR 0110). The audience is taken by nothing else of sluis, so a token
/// that a program shows opens no second door, and a token of another door is none for the keys (REQ-KEYS-321).
fn programs(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    let trust = messages::<pb::ProgramTrust>(v, "ProgramTrust")?
        .into_iter()
        .next();
    let programs = messages::<pb::ProgramKeys>(v, "ProgramKeys")?;
    let Some((id, trust)) = trust else {
        return match programs.first() {
            None => Ok(()),
            Some((id, _)) => Err(at(
                "ProgramKeys",
                id,
                "",
                "needs a ProgramTrust document, which names the clusters of the programs",
            )),
        };
    };
    if b.trust_domain.is_empty() {
        return Err(at(
            "Boundary",
            SINGLETON_ID,
            "trust_domain",
            "required: the set has a ProgramTrust, whose workloads are named in it",
        ));
    }
    if let Some(i) = trust.issuers.iter().position(|i| i.issuer == b.issuer) {
        return Err(at(
            "ProgramTrust",
            id,
            &format!("issuers[{i}].issuer"),
            "is the boundary's own issuer, whose tokens are no ServiceAccount's",
        ));
    }
    // One cluster is one issuer in both kinds. With two under one name, a workload of the one has the SPIFFE ID of a workload of the
    // other, and a rule about it is about both (REQ-KEYS-322).
    for (_, exchange) in messages::<pb::ExchangeTrust>(v, "ExchangeTrust")? {
        for (i, ours) in trust.issuers.iter().enumerate() {
            if exchange
                .issuers
                .iter()
                .any(|o| (o.cluster == ours.cluster) != (o.issuer == ours.issuer))
            {
                return Err(at(
                    "ProgramTrust",
                    id,
                    &format!("issuers[{i}]"),
                    "an entry of ExchangeTrust has this cluster with another issuer, or this issuer without the cluster",
                ));
            }
        }
    }
    if let Some(why) = audience_taken(&trust.audience, b, v)? {
        return Err(at("ProgramTrust", id, "audience", why));
    }
    let mut seen: BTreeMap<programid::Workload<'_>, &str> = BTreeMap::new();
    for (program, p) in &programs {
        for (i, who) in p.identities.iter().enumerate() {
            let path = format!("identities[{i}]");
            if !trust.issuers.iter().any(|t| t.cluster == who.cluster) {
                return Err(at(
                    "ProgramKeys",
                    program,
                    &format!("{path}.cluster"),
                    "is a cluster that ProgramTrust does not name",
                ));
            }
            if let Some(other) = seen.insert(workload(who), program) {
                return Err(at(
                    "ProgramKeys",
                    program,
                    &path,
                    &format!("the program {other:?} lists the same identity"),
                ));
            }
        }
    }
    Ok(())
}

/// What else of sluis takes tokens for `audience`: an entry of ExchangeTrust, sluis's own services, a client or a resource of
/// one, or the boundary's issuer.
fn audience_taken(
    audience: &str,
    b: &pb::Boundary,
    v: &dyn View,
) -> Result<Option<&'static str>, String> {
    if audience == b.issuer {
        return Ok(Some("is the boundary's own issuer"));
    }
    if OWN_AUDIENCES.contains(&audience) {
        return Ok(Some("is an audience of sluis itself"));
    }
    let exchange = messages::<pb::ExchangeTrust>(v, "ExchangeTrust")?;
    if exchange
        .iter()
        .flat_map(|(_, t)| &t.issuers)
        .any(|i| i.audiences.iter().any(|a| a == audience))
    {
        return Ok(Some("is an audience that an entry of ExchangeTrust takes"));
    }
    for (id, c) in messages::<pb::InstallationClient>(v, "InstallationClient")? {
        if id == audience {
            return Ok(Some("is the id of a client"));
        }
        if c.resources.iter().any(|r| r.uri == audience) {
            return Ok(Some("is the URI of a client's resource"));
        }
    }
    Ok(None)
}

/// A development difference is configuration checked against a floor in code (ADR 0011, "The local installation"). Plain
/// HTTP is for a development boundary only, and there only on a loopback IP literal, `127.0.0.1` or `[::1]`, never a name such
/// as `localhost` and never another address (REQ-SEC-037; RFC 8252 section 8.3). The one exception outside development is the
/// loopback redirect of a public client with the `native` profile (ADR 0021; RFC 8252 section 7.3): an app on the person's
/// own host. Its `redirects`, and only they, may use the name `localhost` too (ADR 0104). A browser, confidential or
/// exchange client has no such case. The rule of one item has already refused every other plain-http redirect
/// (REQ-AUTHN-004).
fn floors(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    let development = b.environment == "development";
    let why = if development {
        "must be https, or http on a loopback IP literal"
    } else {
        "must be https outside development"
    };
    // A URL sluis publishes or fetches: https, or in development http on a loopback IP literal.
    let bad = |u: &str| !u.starts_with("https://") && !(development && loopback_http(u));
    if bad(&b.issuer) {
        return Err(at("Boundary", SINGLETON_ID, "issuer", why));
    }
    for (id, u) in messages::<pb::Upstream>(v, "Upstream")? {
        if bad(&u.issuer) {
            return Err(at("Upstream", id, "issuer", why));
        }
    }
    for (id, t) in messages::<pb::ExchangeTrust>(v, "ExchangeTrust")? {
        for (i, issuer) in t.issuers.iter().enumerate() {
            if bad(&issuer.issuer) {
                return Err(at(
                    "ExchangeTrust",
                    id,
                    &format!("issuers[{i}].issuer"),
                    why,
                ));
            }
            // An empty `jwks_uri` is allowed (the keys come by the issuer's metadata).
            if !issuer.jwks_uri.is_empty() && bad(&issuer.jwks_uri) {
                return Err(at(
                    "ExchangeTrust",
                    id,
                    &format!("issuers[{i}].jwks_uri"),
                    why,
                ));
            }
        }
    }
    for (id, t) in messages::<pb::ProgramTrust>(v, "ProgramTrust")? {
        if let Some(i) = t.issuers.iter().position(|i| bad(&i.issuer)) {
            return Err(at("ProgramTrust", id, &format!("issuers[{i}].issuer"), why));
        }
    }
    if !development {
        for (id, c) in messages::<pb::InstallationClient>(v, "InstallationClient")? {
            let native = native_app(&c);
            for (field, addresses, by_name) in [
                ("redirects", &c.redirects, true),
                ("post_logout_redirects", &c.post_logout_redirects, false),
            ] {
                let own_host = |r: &str| loopback_http(r) || (by_name && localhost_http(r));
                if let Some(i) = addresses
                    .iter()
                    .position(|r| !r.starts_with("https://") && !(native && own_host(r)))
                {
                    return Err(at(
                        "InstallationClient",
                        id,
                        &format!("{field}[{i}]"),
                        "must be https outside development",
                    ));
                }
            }
            // sluis is the caller here, so a loopback address is its own host: no native exception.
            if !c.backchannel_logout_uri.is_empty()
                && !c.backchannel_logout_uri.starts_with("https://")
            {
                return Err(at(
                    "InstallationClient",
                    id,
                    "backchannel_logout_uri",
                    "must be https outside development",
                ));
            }
        }
    }
    Ok(())
}

/// The clients against the vocabulary and the KeyPlan.
fn clients(v: &dyn View) -> Result<(), String> {
    // A grant name that a client requires is a name the boundary's vocabulary declares, so a typo stops the load instead of
    // leaving a client that nobody can satisfy or, worse, a weaker one (ADR 0020; REQ-POLICY-010). The vocabulary is read as
    // `policy` reads it, by the one reader of the kit, and read whether or not a client is declared: the rule of one item
    // has refused one that `policy` would refuse.
    let Some(document) = opaque(v, "GrantVocabulary") else {
        return Err(
            "GrantVocabulary: the Boundary declares the kind, and its document has no item".into(),
        );
    };
    let vocabulary = sluis_vocab::Vocabulary::parse(document).map_err(|e| {
        at(
            "GrantVocabulary",
            SINGLETON_ID,
            "",
            &format!("is not a vocabulary policy reads: {e}"),
        )
    })?;
    // The things it declares, for the `groups` override of a client.
    let things: BTreeSet<String> = vocabulary
        .grants()
        .into_iter()
        .map(|(g, _)| g.thing)
        .collect();
    // Whether the KeyPlan lists the RS256 purpose: a client that wants its ID tokens signed with RS256 needs a key for it, and
    // the key exists only where the plan enables the purpose (ADR 0006, "Key purposes": enabled on use).
    let rs256_key = messages::<pb::KeyPlan>(v, "KeyPlan")?.iter().any(|(_, p)| {
        p.purposes
            .iter()
            .any(|p| p.purpose == RS256_PURPOSE && p.algorithm == "RS256")
    });
    // A resource's URI names one audience: it is declared once over all clients, so that a request can never be two.
    let mut resources = BTreeSet::new();
    // A scope name means the same at every resource that declares it (ADR 0097): whether it changes anything.
    let mut scopes = BTreeMap::new();
    for (id, c) in messages::<pb::InstallationClient>(v, "InstallationClient")? {
        let refuse = |path: &str, rule: &str| Err(at("InstallationClient", id, path, rule));
        for (i, r) in c.resources.iter().enumerate() {
            if r.agents && OWN_AUDIENCES.contains(&id) {
                return refuse(
                    &format!("resources[{i}].agents"),
                    "sluis takes the tokens of this client itself, and never one of an agent",
                );
            }
            for (j, s) in r.scopes.iter().enumerate() {
                if *scopes.entry(s.name.clone()).or_insert(s.changes) != s.changes {
                    return refuse(
                        &format!("resources[{i}].scopes[{j}].changes"),
                        "differs from the same scope name at another resource",
                    );
                }
                if let Some(k) = s
                    .requires
                    .iter()
                    .position(|n| vocabulary.parse_name(n).is_none())
                {
                    return refuse(
                        &format!("resources[{i}].scopes[{j}].requires[{k}]"),
                        "not a grant name the vocabulary declares",
                    );
                }
            }
            if !resources.insert(r.uri.clone()) {
                return refuse(&format!("resources[{i}].uri"), "is declared more than once");
            }
            if let Some(j) = r
                .requires
                .iter()
                .position(|n| vocabulary.parse_name(n).is_none())
            {
                return refuse(
                    &format!("resources[{i}].requires[{j}]"),
                    "not a grant name the vocabulary declares",
                );
            }
        }
        if c.signing_alg == "RS256" && !rs256_key {
            return refuse(
                "signing_alg",
                &format!("RS256 needs the KeyPlan to list the purpose {RS256_PURPOSE}"),
            );
        }
        // A client id that the actors use for no client at all is not a client's. session audits a request that names a
        // client which is not registered under the pseudonym of `unregistered`, and exchange asks policy about a stand-in
        // named `unknown-audience`; a registered client of either name would make its records look like those refusals
        // (ADR 0030, "The OCSF attributes a class requires").
        if RESERVED_CLIENT_IDS.contains(&id) {
            return refuse("", "a client id that the actors use for no client");
        }
        if let Some(i) = c
            .requires
            .iter()
            .position(|r| vocabulary.parse_name(r).is_none())
        {
            return refuse(
                &format!("requires[{i}]"),
                "not a grant name the vocabulary declares",
            );
        }
        // A thing that the client's `groups` override names is a thing the vocabulary declares, for the same reason (ADR 0020,
        // "The claims of a token"; REQ-CLIENT-049).
        if let Some(i) = c.groups.iter().position(|t| !things.contains(t)) {
            return refuse(
                &format!("groups[{i}]"),
                "not a thing the vocabulary declares",
            );
        }
    }
    Ok(())
}

/// The client that the device approval page's sign-in is decided on is one the installation declares and that signs people
/// in: session answers `/device` with the fixed page for any other, and discovery would name a flow nobody can finish.
fn device_verification_client(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    if b.device_verification_client.is_empty() {
        return Ok(());
    }
    let signs_in = messages::<pb::InstallationClient>(v, "InstallationClient")?
        .iter()
        .any(|(id, c)| {
            *id == b.device_verification_client
                && (c.kind == "public" || c.kind == "confidential")
                && c.session_class != AGENT_CLASS
        });
    if signs_in {
        return Ok(());
    }
    Err(at(
        "Boundary",
        SINGLETON_ID,
        "device_verification_client",
        "is not a client of the installation that signs people in",
    ))
}

/// The client of the console (ADR 0111) is a public client that signs people in with the code flow alone, and all its
/// redirects are on one `https` host, the host that the console's cookie is for. That host is not the issuer's, where the
/// cookies of `session` live, and no other client has an address on it: whoever answers there is sent the console's cookie.
/// `session` answers the console with a refusal for a client that is none of this, but for the addresses of the other clients,
/// which it does not read.
///
/// A browser takes several spellings for one host: a name in Unicode is its `xn--` form, a dot at the end changes nothing, and
/// a number is an address. So the console's host is a name in the one form that is compared, and with a console the issuer's
/// is held to ASCII without the dot. The addresses of the clients are ASCII already (`authority_is_an_origin`).
fn console_client(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    if b.console_client.is_empty() {
        return Ok(());
    }
    let refuse = |rule: &str| Err(at("Boundary", SINGLETON_ID, "console_client", rule));
    let clients = messages::<pb::InstallationClient>(v, "InstallationClient")?;
    let Some((_, c)) = clients.iter().find(|(id, _)| *id == b.console_client) else {
        return refuse("is not a client of the installation that signs people in");
    };
    if c.kind != "public" || c.session_class == AGENT_CLASS {
        return refuse("is not a public client that signs people in");
    }
    if c.device_authorization {
        return refuse("is a client with the device authorization grant");
    }
    let hosts: BTreeSet<String> = c.redirects.iter().map(|r| host_of(r)).collect();
    let host = match hosts.first() {
        Some(h) if hosts.len() == 1 && c.redirects.iter().all(|r| r.starts_with("https://")) => h,
        _ => return refuse("is a client whose redirects are not all on one https host"),
    };
    let ends_in_a_name = host
        .rsplit('.')
        .next()
        .is_some_and(|l| l.starts_with(|c: char| c.is_ascii_lowercase()));
    if !host_name(host) || !ends_in_a_name {
        return refuse(
            "is a client whose host is not a name of ASCII letters, digits and '-' without a dot at its end",
        );
    }
    let issuer = host_of(&b.issuer);
    if !authority_is_an_origin(&b.issuer) || issuer.ends_with('.') {
        return refuse(
            "cannot be compared with the host of the issuer, which must be ASCII (write an internationalized name in its xn-- form) without a dot at its end",
        );
    }
    if *host == issuer {
        return refuse("is a client on the host of the issuer");
    }
    for (id, other) in clients.iter().filter(|(id, _)| *id != b.console_client) {
        let lists = [
            ("redirects", &other.redirects),
            ("post_logout_redirects", &other.post_logout_redirects),
        ];
        let on_it = |url: &str| host_of(url).trim_end_matches('.') == host;
        let taken = lists
            .iter()
            .find_map(|(field, urls)| {
                let i = urls.iter().position(|u| on_it(u))?;
                Some(format!("{field}[{i}]"))
            })
            .or_else(|| {
                on_it(&other.backchannel_logout_uri).then(|| "backchannel_logout_uri".to_owned())
            })
            .or_else(|| {
                let i = other.resources.iter().position(|r| on_it(&r.uri))?;
                Some(format!("resources[{i}].uri"))
            });
        if let Some(path) = taken {
            return Err(at(
                "InstallationClient",
                id,
                &path,
                "is on the host of the console, which is for the console alone",
            ));
        }
    }
    Ok(())
}

/// The host of a URL, in lower case and without the port: a cookie knows no port.
fn host_of(url: &str) -> String {
    let after_scheme = url.split_once("://").map_or("", |(_, rest)| rest);
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..end];
    let host = match authority.rfind(':') {
        Some(i) if !authority[i..].contains(']') => &authority[..i],
        _ => authority,
    };
    host.to_ascii_lowercase()
}

/// The acr values a set asks for are values the Boundary lists in `acr_values_supported`, the one list that `entry` shows in
/// discovery and `session` enforces `acr_values` against (REQ-AUTHN-009). `session` ignores a value it does not list, so a
/// passkey page that no request can reach, or a step-up rule whose challenge nothing enforces, is a set that looks right and
/// does not work: it is refused here, where the Boundary, the SignInMethods and the Policy are all in hand (no one actor reads
/// all three).
fn acr_values(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    let clients = messages::<pb::InstallationClient>(v, "InstallationClient")?;
    for (id, m) in messages::<pb::SignInMethods>(v, "SignInMethods")? {
        if !b.acr_values_supported.contains(&m.passkey_acr) {
            return Err(at(
                "SignInMethods",
                id,
                "passkey_acr",
                "is not in the Boundary's acr_values_supported",
            ));
        }
        // The client a registration is admitted for is one the installation declares and that signs people in: session
        // answers a registration for any other with the fixed page, so passkeys would look on and add nothing. The refusal
        // does not say which of the two it is.
        let signs_in = clients.iter().any(|(cid, c)| {
            *cid == m.registration_client
                && (c.kind == "public" || c.kind == "confidential")
                && c.session_class != AGENT_CLASS
        });
        if !signs_in {
            return Err(at(
                "SignInMethods",
                id,
                "registration_client",
                "is not a client of the installation that signs people in",
            ));
        }
    }
    if let Some(cedar) = opaque(v, "Policy") {
        let cedar =
            std::str::from_utf8(cedar).map_err(|_| at("Policy", SINGLETON_ID, "", "not UTF-8"))?;
        if let Some(i) = super::stepup::acr_values(cedar)
            .iter()
            .position(|a| !b.acr_values_supported.contains(a))
        {
            return Err(at(
                "Policy",
                SINGLETON_ID,
                "",
                &format!(
                    "the acr_values of the @step_up number {n} is not in the Boundary's acr_values_supported",
                    n = i + 1
                ),
            ));
        }
    }
    Ok(())
}

/// The card slot map of the KeyPlan: no two purposes in one slot, no enabled purpose without one (ADR 0006, "The slot plan").
/// key@ applies the same rules at its start, on the same vectors (REQ-PKI-037, REQ-PKI-038, REQ-PKI-042). And the token
/// certificate, when the Boundary turns it on (decision X1 A, ADR 0006 "Amendment of 2026-11-18"), is made by the node's
/// intermediate for the token-signing key: a plan without an ES384 key for each of the two is a set that publishes no chain and
/// says it does. Off, the plan needs no intermediate.
fn key_plans(b: &pb::Boundary, v: &dyn View) -> Result<(), String> {
    for (id, plan) in messages::<pb::KeyPlan>(v, "KeyPlan")? {
        let purposes: Vec<_> = plan
            .purposes
            .iter()
            .map(|p| super::slotplan::Purpose {
                name: &p.purpose,
                algorithm: &p.algorithm,
                slot: &p.slot,
            })
            .collect();
        super::slotplan::check("purposes", &purposes).map_err(|why| at("KeyPlan", id, "", &why))?;
        if b.token_certificate {
            let es384 = |name: &str| {
                plan.purposes
                    .iter()
                    .any(|p| p.purpose == name && p.algorithm == "ES384")
            };
            if !es384("x509-intermediate") || !es384("token-signing") {
                return Err(at(
                    "KeyPlan",
                    id,
                    "purposes",
                    "the Boundary turns the token certificate on, and the plan lists no ES384 key for both x509-intermediate and token-signing",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The rules held to the local installation (tests/installations/local/config, read as the block reads it) and to one
    //! change of it at a time: each rule passes a set and refuses one. A refusal is asserted by its kind, item, path and rule,
    //! never by a value.

    use super::*;

    type Set = BTreeMap<String, BTreeMap<String, Vec<u8>>>;

    macro_rules! local {
        ($file:literal) => {
            include_str!(concat!(
                "../../../../tests/installations/local/config/",
                $file
            ))
        };
    }

    /// The items of a typed kind's JSON document, each parsed into the message (the Protobuf JSON mapping) and encoded.
    fn typed<M: Message + serde::de::DeserializeOwned>(json: &str) -> BTreeMap<String, Vec<u8>> {
        let items: BTreeMap<String, serde_json::Value> = serde_json::from_str(json).unwrap();
        items
            .into_iter()
            .map(|(id, v)| (id, serde_json::from_value::<M>(v).unwrap().encode_to_vec()))
            .collect()
    }

    fn opaque_doc(payload: &str) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([(SINGLETON_ID.to_owned(), payload.as_bytes().to_vec())])
    }

    /// The local installation as the block serves it: every config kind has a document, an unconfigured one with no item.
    fn local() -> Set {
        let mut s = Set::new();
        s.insert(
            "boundary".into(),
            typed::<pb::Boundary>(local!("boundary.json")),
        );
        s.insert(
            "key-plan".into(),
            typed::<pb::KeyPlan>(local!("key-plan.json")),
        );
        s.insert(
            "token-lifetime".into(),
            typed::<pb::TokenLifetime>(local!("token-lifetime.json")),
        );
        s.insert(
            "audit-log".into(),
            typed::<pb::AuditLog>(local!("audit-log.json")),
        );
        s.insert(
            "audit-catalogue".into(),
            typed::<pb::AuditCatalogue>(local!("audit-catalogue.json")),
        );
        s.insert(
            "exchange-trust".into(),
            typed::<pb::ExchangeTrust>(local!("exchange-trust.json")),
        );
        s.insert(
            "upstream".into(),
            typed::<pb::Upstream>(local!("upstream.json")),
        );
        s.insert(
            "installation-client".into(),
            typed::<pb::InstallationClient>(local!("installation-client.json")),
        );
        s.insert(
            "front-host".into(),
            typed::<pb::FrontHost>(local!("front-host.json")),
        );
        s.insert(
            "sign-in-methods".into(),
            typed::<pb::SignInMethods>(local!("sign-in-methods.json")),
        );
        s.insert(
            "rate-bound".into(),
            typed::<pb::RateBound>(local!("rate-bound.json")),
        );
        s.insert(
            "kv-store".into(),
            typed::<pb::KvStore>(local!("kv-store.json")),
        );
        s.insert(
            "minter-bounds".into(),
            typed::<pb::MinterBounds>(local!("minter-bounds.json")),
        );
        s.insert(
            "installation-minter-target".into(),
            typed::<pb::InstallationMinterTarget>(local!("installation-minter-target.json")),
        );
        s.insert(
            "backup-plan".into(),
            typed::<pb::BackupPlan>(local!("backup-plan.json")),
        );
        s.insert(
            "program-trust".into(),
            typed::<pb::ProgramTrust>(local!("program-trust.json")),
        );
        s.insert(
            "program-keys".into(),
            typed::<pb::ProgramKeys>(local!("program-keys.json")),
        );
        s.insert("policy".into(), opaque_doc(local!("policy.cedar")));
        s.insert(
            "grant-vocabulary".into(),
            opaque_doc(local!("grant-vocabulary.yaml")),
        );
        for k in sluis_registry::kinds() {
            if k.class == Class::Config {
                s.entry(k.segment.to_owned()).or_default();
            }
        }
        s
    }

    /// Changes the item `id` of the kind `kind` (adding it when it is not there).
    fn edit<M: Message>(s: &mut Set, kind: &str, id: &str, f: impl FnOnce(&mut M)) {
        let bytes = s
            .get_mut(segment(kind))
            .unwrap()
            .entry(id.to_owned())
            .or_default();
        let mut m = M::decode_from_slice(bytes).unwrap();
        f(&mut m);
        *bytes = m.encode_to_vec();
    }

    /// The local set with one item changed.
    fn with<M: Message>(kind: &str, id: &str, f: impl FnOnce(&mut M)) -> Set {
        let mut s = local();
        edit(&mut s, kind, id, f);
        s
    }

    #[track_caller]
    fn passes(s: &Set) {
        if let Err(e) = check("dev", s) {
            panic!("refused: {e}");
        }
    }

    /// The refusal of `s`, which begins with `head` (the kind, the item and the path) and holds `rule`.
    #[track_caller]
    fn refused(s: &Set, head: &str, rule: &str) -> String {
        let e = check("dev", s).expect_err("the set must be refused");
        assert!(e.starts_with(head) && e.contains(rule), "{e}");
        e
    }

    fn secs(n: i64) -> buffa::MessageField<PbDuration, buffa::Inline<PbDuration>> {
        buffa::MessageField::some(PbDuration {
            seconds: n,
            ..PbDuration::default()
        })
    }

    fn purpose(name: &str, algorithm: &str) -> pb::KeyPurposePlan {
        pb::KeyPurposePlan {
            purpose: name.into(),
            algorithm: algorithm.into(),
            ..pb::KeyPurposePlan::default()
        }
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    // ---- The local installation and the hook -------------------------------------------------------------------------

    #[test]
    fn the_local_installation_passes() {
        passes(&local());
        // Its RateBound is `{"default": {}}` and not declared: the kind is optional, and every limit keeps its default.
        let s = local();
        assert_eq!(s["rate-bound"].len(), 1);
        let b = pb::Boundary::decode_from_slice(&s["boundary"][SINGLETON_ID]).unwrap();
        assert!(!b.declared_kinds.iter().any(|k| k == "RateBound"));
    }

    #[test]
    fn the_hook_reads_the_blocks_snapshot() {
        // The block's snapshot of no document: no Boundary, so the set is refused.
        let e = SetRules::new("dev")
            .check(&Snapshot::default())
            .unwrap_err();
        assert!(e.starts_with("Boundary:"), "{e}");
    }

    // ---- The shape of a document -------------------------------------------------------------------------------------

    #[test]
    fn an_item_that_is_not_the_kinds_message_is_refused() {
        let mut s = local();
        s.get_mut("boundary")
            .unwrap()
            .insert(SINGLETON_ID.into(), vec![0x0a, 0x05]);
        refused(&s, "Boundary default: ", "is not the kind's message");
    }

    #[test]
    fn a_singleton_has_one_item_default_and_a_keyed_kind_uses_names() {
        let mut s = local();
        let plan = s["key-plan"][SINGLETON_ID].clone();
        s.get_mut("key-plan").unwrap().insert("other".into(), plan);
        refused(
            &s,
            "KeyPlan: ",
            "a singleton kind has one item, with the id default",
        );

        let mut s = local();
        let plan = s.get_mut("key-plan").unwrap().remove(SINGLETON_ID).unwrap();
        s.get_mut("key-plan").unwrap().insert("plan".into(), plan);
        refused(&s, "KeyPlan: ", "a singleton kind");

        // Several clients, each by its name, pass (the local set has four); an id of two parts does not.
        let mut s = local();
        let c = s["installation-client"]["example-app"].clone();
        s.get_mut("installation-client")
            .unwrap()
            .insert("a/b".into(), c);
        let e = refused(
            &s,
            "InstallationClient: ",
            "an item's id is not one address part",
        );
        assert!(!e.contains("a/b"), "{e}");
    }

    // ---- Boundary ----------------------------------------------------------------------------------------------------

    #[test]
    fn a_boundary_url_without_user_information_and_space_passes_and_one_with_is_refused() {
        passes(&with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.issuer = "https://sluis.dev.local.test/path?q=a@b".into();
        }));
        let e = refused(
            &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.issuer = "https://admin:hunter2@sluis.dev.local.test".into();
            }),
            "Boundary default: issuer: ",
            "must not hold user information before the host",
        );
        assert!(!e.contains("hunter2"), "{e}");
        refused(
            &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.issuer = "https://sluis.dev .local.test".into();
            }),
            "Boundary default: issuer: ",
            "must be an http or https URL",
        );
    }

    /// verifies: REQ-ISO-073
    #[test]
    fn a_uid_block_past_the_uid_space_is_refused() {
        passes(&with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.uid_block = 1;
        }));
        refused(
            &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.uid_block = u32::MAX;
            }),
            "Boundary default: uid_block: ",
            "the block gives a pinned name no uid",
        );
    }

    #[test]
    fn a_declared_kind_is_a_config_kind_of_the_registry() {
        for name in ["Nothing", "UpstreamSecret"] {
            refused(
                &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                    b.declared_kinds.insert(0, name.into());
                }),
                "Boundary default: declared_kinds[0]: ",
                "not a config kind of the registry",
            );
        }
    }

    #[test]
    fn a_default_tenant_is_empty_or_one_address_part() {
        passes(&with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.default_tenant.clear();
        }));
        for bad in ["..", ".", "-"] {
            refused(
                &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                    b.default_tenant = bad.into();
                }),
                "Boundary default: default_tenant: ",
                "not a valid tenant id",
            );
        }
    }

    // ---- KeyPlan -----------------------------------------------------------------------------------------------------

    #[test]
    fn a_key_cache_ttl_at_the_maximum_passes_and_one_second_over_or_zero_is_refused() {
        passes(&with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
            p.cache_ttl = secs(3600);
        }));
        refused(
            &with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
                p.cache_ttl = secs(3601);
            }),
            "KeyPlan default: cache_ttl: ",
            "above the built-in maximum of one hour",
        );
        refused(
            &with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
                p.cache_ttl = secs(0);
            }),
            "KeyPlan default: cache_ttl: ",
            "must be above zero",
        );
    }

    /// verifies: REQ-KEYS-302
    #[test]
    fn a_recipient_is_a_label_and_a_thumbprint_is_refused_by_name() {
        let label = format!("{}q", "a".repeat(51));
        for (other, rule) in [
            // The canonical encodings of 32 bytes end with one of 16 characters.
            (
                format!("{}A", "a".repeat(42)),
                "is the thumbprint of a P-384 key alone",
            ),
            (
                format!("{}8", "-".repeat(42)),
                "is the thumbprint of a P-384 key alone",
            ),
            (format!("{}B", "a".repeat(42)), "is not the label of a pair"),
            (format!("{}b", "a".repeat(51)), "is not the label of a pair"),
            (String::new(), "is not the label of a pair"),
        ] {
            let e = refused(
                &with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
                    p.recipients = vec![label.clone(), other];
                }),
                "KeyPlan default: recipients[1]: ",
                rule,
            );
            assert!(!e.contains("aaaa"), "{e}");
        }
    }

    fn slot(slot: &str, purpose: &str) -> pb::SlotKey {
        pb::SlotKey {
            slot: slot.into(),
            purpose: purpose.into(),
            public_key: vec![1, 2, 3],
            ..pb::SlotKey::default()
        }
    }

    fn node(name: &str, slots: Vec<pb::SlotKey>) -> pb::NodeSlotMap {
        pb::NodeSlotMap {
            node: name.into(),
            slots,
            ..pb::NodeSlotMap::default()
        }
    }

    #[test]
    fn a_slot_map_names_each_node_slot_and_purpose_once_and_an_attestation_with_its_signer() {
        let mut attested = slot("9c", "x509-intermediate");
        attested.attestation = vec![4];
        attested.attestation_signer = vec![5];
        let good = vec![
            node(
                "node-1",
                vec![slot("9a", "token-signing"), attested.clone()],
            ),
            node("node-2", vec![slot("9a", "token-signing")]),
        ];
        passes(&with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
            p.slot_map = good.clone();
        }));
        let mut unsigned = attested.clone();
        unsigned.attestation_signer.clear();
        for (map, head, rule) in [
            (
                vec![node("..", vec![])],
                "KeyPlan default: slot_map[0].node: ",
                "not a node name",
            ),
            (
                vec![node("node-1", vec![]), node("node-1", vec![])],
                "KeyPlan default: slot_map[1].node: ",
                "listed twice",
            ),
            (
                vec![node(
                    "node-1",
                    vec![slot("9a", "token-signing"), slot("9a", "wrapping")],
                )],
                "KeyPlan default: slot_map[0].slots[1].slot: ",
                "listed twice",
            ),
            (
                vec![node(
                    "node-1",
                    vec![slot("9a", "token-signing"), slot("9c", "token-signing")],
                )],
                "KeyPlan default: slot_map[0].slots[1].purpose: ",
                "listed twice in the node",
            ),
            (
                vec![node("node-1", vec![unsigned])],
                "KeyPlan default: slot_map[0].slots[0].attestation_signer: ",
                "an attestation comes with its signer",
            ),
        ] {
            refused(
                &with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
                    p.slot_map = map;
                }),
                head,
                rule,
            );
        }
    }

    // ---- TokenLifetime -----------------------------------------------------------------------------------------------

    /// verifies: REQ-TOKEN-038, REQ-TOKEN-050
    #[test]
    fn the_lifetimes_hold_together_and_within_their_caps() {
        passes(&with(
            "TokenLifetime",
            SINGLETON_ID,
            |t: &mut pb::TokenLifetime| {
                t.id_token = secs(3600);
                t.access_token = secs(3600);
                t.human_session_absolute = secs(86400);
                t.refresh_idle = secs(86400);
            },
        ));
        type Change = fn(&mut pb::TokenLifetime);
        let cases: [(Change, &str, &str); 6] = [
            (
                |t| t.id_token = secs(3601),
                "TokenLifetime default: id_token: ",
                "above the built-in cap of one hour",
            ),
            (
                |t| t.access_token = secs(3601),
                "TokenLifetime default: access_token: ",
                "above the built-in cap of one hour",
            ),
            (
                |t| {
                    t.human_session_absolute = secs(500);
                    t.refresh_idle = secs(500);
                },
                "TokenLifetime default: id_token: ",
                "above human_session_absolute",
            ),
            (
                |t| t.human_session_absolute = secs(86401),
                "TokenLifetime default: human_session_absolute: ",
                "above the built-in cap of 24 hours",
            ),
            (
                |t| t.refresh_idle = secs(43201),
                "TokenLifetime default: refresh_idle: ",
                "above human_session_absolute",
            ),
            (
                |t| t.access_token = secs(-1),
                "TokenLifetime default: access_token: ",
                "must be above zero",
            ),
        ];
        for (change, head, rule) in cases {
            refused(&with("TokenLifetime", SINGLETON_ID, change), head, rule);
        }
    }

    /// The limits of an agent session: unset is the default, a maximum is accepted and a second above it is not, and
    /// neither the idle limit nor the access token is above the consent's limit, the defaults counted.
    ///
    /// verifies: REQ-TOKEN-050
    #[test]
    fn the_lifetimes_of_an_agent_session_hold_together_and_within_their_caps() {
        type Change = fn(&mut pb::TokenLifetime);
        let accepted: [Change; 4] = [
            |_| {},
            |t| {
                t.agent_access_token = secs(3600);
                t.agent_session_absolute = secs(90 * 86400);
                t.agent_refresh_idle = secs(90 * 86400);
            },
            |t| {
                t.agent_access_token = secs(600);
                t.agent_session_absolute = secs(600);
                t.agent_refresh_idle = secs(600);
            },
            |t| t.agent_session_absolute = secs(14 * 86400),
        ];
        for change in accepted {
            passes(&with("TokenLifetime", SINGLETON_ID, change));
        }
        let cases: [(Change, &str, &str); 8] = [
            (
                |t| t.agent_access_token = secs(3601),
                "agent_access_token",
                "above the built-in cap of one hour",
            ),
            (
                |t| t.agent_session_absolute = secs(90 * 86400 + 1),
                "agent_session_absolute",
                "above the built-in cap of 90 days",
            ),
            (
                |t| t.agent_refresh_idle = secs(90 * 86400 + 1),
                "agent_refresh_idle",
                "above the built-in cap of 90 days",
            ),
            (
                |t| {
                    t.agent_session_absolute = secs(86400);
                    t.agent_refresh_idle = secs(86401);
                },
                "agent_refresh_idle",
                "above agent_session_absolute",
            ),
            (
                |t| t.agent_session_absolute = secs(14 * 86400 - 1),
                "agent_refresh_idle",
                "above agent_session_absolute",
            ),
            (
                |t| {
                    t.agent_session_absolute = secs(1799);
                    t.agent_refresh_idle = secs(60);
                },
                "agent_access_token",
                "above agent_session_absolute",
            ),
            (
                |t| t.agent_access_token = secs(0),
                "agent_access_token",
                "must be above zero",
            ),
            (
                |t| t.agent_refresh_idle = secs(-1),
                "agent_refresh_idle",
                "must be above zero",
            ),
        ];
        for (change, field, rule) in cases {
            refused(
                &with("TokenLifetime", SINGLETON_ID, change),
                &format!("TokenLifetime default: {field}: "),
                rule,
            );
        }
    }

    #[test]
    fn a_boundary_caps_the_agent_sessions_of_a_client_at_twenty() {
        for n in [0, 1, 20] {
            passes(&with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.agent_sessions_per_client = n;
            }));
        }
        refused(
            &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.agent_sessions_per_client = 21;
            }),
            "Boundary default: agent_sessions_per_client: ",
            "above the built-in maximum of 20",
        );
    }

    /// An upstream says one way sluis learns that a person left, or none.
    #[test]
    fn an_upstream_names_no_other_way_to_learn_that_a_person_left() {
        for leavers in ["", "operator-hold"] {
            passes(&with("Upstream", "workforce", |u: &mut pb::Upstream| {
                u.leavers = leavers.into();
            }));
        }
        for leavers in ["directory", "operator-hold ", "Operator-Hold"] {
            refused(
                &with("Upstream", "workforce", |u: &mut pb::Upstream| {
                    u.leavers = leavers.into();
                }),
                "Upstream workforce: leavers: ",
                "",
            );
        }
    }

    #[test]
    fn the_agent_limits_are_the_ones_of_the_shared_file() {
        let f: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../kits/conformance/token/agent-limits.json"
        ))
        .unwrap();
        let n = |a: &str, b: &str| f[a][b].as_u64().unwrap();
        assert_eq!(AGENT_ACCESS.as_secs(), n("access_token", "default"));
        assert_eq!(AGENT_ACCESS_MAX.as_secs(), n("access_token", "maximum"));
        assert_eq!(AGENT_SESSION.as_secs(), n("session_absolute", "default"));
        assert_eq!(
            AGENT_SESSION_MAX.as_secs(),
            n("session_absolute", "maximum")
        );
        assert_eq!(AGENT_IDLE.as_secs(), n("refresh_idle", "default"));
        assert_eq!(AGENT_IDLE_MAX.as_secs(), n("refresh_idle", "maximum"));
        assert_eq!(
            u64::from(AGENT_SESSIONS),
            n("sessions_per_client", "default")
        );
        assert_eq!(
            u64::from(AGENT_SESSIONS_MAX),
            n("sessions_per_client", "maximum")
        );
    }

    // ---- AuditCatalogue ----------------------------------------------------------------------------------------------

    #[test]
    fn an_audit_catalogue_the_writer_could_not_use_is_refused_with_its_path() {
        type Change = Box<dyn FnOnce(&mut pb::AuditCatalogue)>;
        let cases: Vec<(Change, &str, &str)> = vec![
            (
                Box::new(|c| c.release = "latest".into()),
                "AuditCatalogue default: release: ",
                "not a semantic version",
            ),
            (
                Box::new(|c| c.release = "v0.0.0".into()),
                "AuditCatalogue default: release: ",
                "not a semantic version",
            ),
            (
                Box::new(|c| c.policy = 0),
                "AuditCatalogue default: policy: ",
                "required",
            ),
            (
                Box::new(|c| c.policy = sluis_audit::POLICY_VERSION + 1),
                "AuditCatalogue default: policy: ",
                "needs a newer reader",
            ),
            (
                Box::new(|c| {
                    let first = c.actions[0].clone();
                    c.actions.insert(1, first);
                }),
                "AuditCatalogue default: actions[1]: ",
                "twice",
            ),
            (
                Box::new(|c| c.actions = (0..=SCHEMAS_MAX).map(|i| format!("x.a{i}")).collect()),
                "AuditCatalogue default: actions: ",
                "too many",
            ),
            (
                Box::new(|c| c.actions.push("key.nothing".into())),
                "AuditCatalogue default: schemas: ",
                "an action has no schema",
            ),
            (
                Box::new(|c| {
                    c.actions.remove(0);
                }),
                "AuditCatalogue default: schemas: ",
                "a schema has no action",
            ),
            (
                Box::new(|c| c.schemas.clear()),
                "AuditCatalogue default: schemas: ",
                "required",
            ),
            (
                Box::new(|c| {
                    let first = c.schemas[0].clone();
                    c.schemas.push(first);
                }),
                "AuditCatalogue default: schemas[",
                ".name: twice",
            ),
            (
                Box::new(|c| c.schemas[1].json = " ".repeat(SCHEMA_MAX + 1)),
                "AuditCatalogue default: schemas[1].json: ",
                "too long",
            ),
            (
                Box::new(|c| c.schemas[1].name.clear()),
                "AuditCatalogue default: schemas[1].name: ",
                "required",
            ),
            (
                Box::new(|c| {
                    let s = c
                        .schemas
                        .iter_mut()
                        .find(|s| s.name != sluis_audit::DEFS_NAME)
                        .unwrap();
                    s.json = s
                        .json
                        .replacen("\"type\":\"object\"", "\"type\":\"nonsense\"", 1);
                }),
                "AuditCatalogue default: schemas: ",
                "a schema does not compile",
            ),
        ];
        for (change, head, rule) in cases {
            refused(&with("AuditCatalogue", SINGLETON_ID, change), head, rule);
        }
        // The local catalogue at the policy of this reader passes (the local set above).
        passes(&with(
            "AuditCatalogue",
            SINGLETON_ID,
            |c: &mut pb::AuditCatalogue| {
                c.policy = sluis_audit::POLICY_VERSION;
            },
        ));
    }

    // ---- ExchangeTrust and Upstream ----------------------------------------------------------------------------------

    fn trusted(issuer: &str, jwks_uri: &str) -> pb::TrustedIssuer {
        pb::TrustedIssuer {
            issuer: issuer.into(),
            audiences: strings(&["sluis"]),
            proof_kind: "github-oidc".into(),
            jwks_uri: jwks_uri.into(),
            ..pb::TrustedIssuer::default()
        }
    }

    #[test]
    fn an_exchange_issuer_and_its_key_set_are_urls_without_user_information() {
        passes(&with(
            "ExchangeTrust",
            SINGLETON_ID,
            |t: &mut pb::ExchangeTrust| {
                t.issuers = vec![
                    trusted("https://ci.example.com", ""),
                    trusted("https://idp.example.com", "https://idp.example.com/keys"),
                ];
            },
        ));
        refused(
            &with(
                "ExchangeTrust",
                SINGLETON_ID,
                |t: &mut pb::ExchangeTrust| {
                    t.issuers = vec![trusted("https://u:p@ci.example.com", "")];
                },
            ),
            "ExchangeTrust default: issuers[0].issuer: ",
            "must not hold user information",
        );
        refused(
            &with(
                "ExchangeTrust",
                SINGLETON_ID,
                |t: &mut pb::ExchangeTrust| {
                    t.issuers = vec![trusted(
                        "https://ci.example.com",
                        "https://ci.example.com/a b",
                    )];
                },
            ),
            "ExchangeTrust default: issuers[0].jwks_uri: ",
            "must be an http or https URL",
        );
    }

    /// The RSA key of RFC 7517 appendix A.1.
    const RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

    fn rsa_key(kid: &str) -> pb::TrustedKey {
        pb::TrustedKey {
            kid: kid.into(),
            kty: "RSA".into(),
            n: RSA_N.into(),
            e: "AQAB".into(),
            alg: "RS256".into(),
            r#use: "sig".into(),
            ..pb::TrustedKey::default()
        }
    }

    /// The P-256 key of RFC 7517 appendix A.1.
    fn ec_trusted(kid: &str) -> pb::TrustedKey {
        pb::TrustedKey {
            kid: kid.into(),
            kty: "EC".into(),
            crv: "P-256".into(),
            x: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4".into(),
            y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM".into(),
            ..pb::TrustedKey::default()
        }
    }

    fn cluster(issuer: &str, name: &str) -> pb::TrustedIssuer {
        pb::TrustedIssuer {
            proof_kind: KIND_K8S.into(),
            cluster: name.into(),
            keys: vec![rsa_key("k1")],
            ..trusted(issuer, "")
        }
    }

    /// The local set with these trust entries.
    fn with_trust(entries: Vec<pb::TrustedIssuer>) -> Set {
        with(
            "ExchangeTrust",
            SINGLETON_ID,
            |t: &mut pb::ExchangeTrust| t.issuers = entries,
        )
    }

    /// Takes the programs out of a set, and the rule of the local policy that names a key of one.
    fn without_keys(s: &mut Set) {
        const RULE: &str = "@id(\"photos-keeper-never-opens-root\")";
        s.get_mut("program-keys").unwrap().clear();
        let (before, rule) = local!("policy.cedar").split_once(RULE).unwrap();
        let (_, after) = rule.split_once(");\n").unwrap();
        s.insert("policy".into(), opaque_doc(&format!("{before}{after}")));
    }

    /// Takes the two kinds of programs out of a set, and the trust domain, which they need.
    fn without_programs(s: &mut Set) {
        s.get_mut("program-trust").unwrap().clear();
        without_keys(s);
        edit(s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.trust_domain.clear();
        });
    }

    /// verifies: REQ-WORKLOAD-012
    #[test]
    fn a_cluster_is_declared_once_with_its_name_an_audience_and_one_source_of_keys() {
        const A: &str = "https://a.example.com";
        const B: &str = "https://b.example.com";
        passes(&with_trust(vec![cluster(A, "a"), cluster(B, "b")]));
        passes(&with_trust(vec![pb::TrustedIssuer {
            keys: vec![],
            jwks_uri: "https://a.example.com/keys".into(),
            ..cluster(A, "a")
        }]));
        type Case = (Vec<pb::TrustedIssuer>, &'static str, &'static str);
        let cases: Vec<Case> = vec![
            (
                vec![cluster(A, "a"), cluster(B, "a")],
                "issuers[1].cluster: ",
                "the same cluster",
            ),
            (
                vec![cluster(A, "a"), cluster(A, "b")],
                "issuers[1].issuer: ",
                "the same issuer",
            ),
            (
                vec![cluster(A, "")],
                "issuers[0].cluster: ",
                "names its cluster",
            ),
            (
                vec![cluster(A, "..")],
                "issuers[0].cluster: ",
                "names its cluster",
            ),
            (
                vec![pb::TrustedIssuer {
                    audiences: vec![],
                    ..cluster(A, "a")
                }],
                "issuers[0].audiences: ",
                "names the audience",
            ),
            (
                vec![pb::TrustedIssuer {
                    keys: vec![],
                    ..cluster(A, "a")
                }],
                "issuers[0].keys: ",
                "has keys or a jwks_uri",
            ),
            (
                vec![pb::TrustedIssuer {
                    jwks_uri: "https://a.example.com/keys".into(),
                    ..cluster(A, "a")
                }],
                "issuers[0].keys: ",
                "not both",
            ),
            (
                vec![pb::TrustedIssuer {
                    cluster: "a".into(),
                    ..trusted(A, "")
                }],
                "issuers[0].cluster: ",
                "only an entry of the proof kind",
            ),
            (
                vec![pb::TrustedIssuer {
                    proof_kind: "k8s-sa".into(),
                    ..trusted(A, "")
                }],
                "issuers[0].proof_kind: ",
                "is not a proof kind",
            ),
            (
                vec![cluster("https://sluis.dev.local.test", "a")],
                "issuers[0].issuer: ",
                "the boundary's own issuer",
            ),
        ];
        for (entries, path, rule) in cases {
            refused(
                &with_trust(entries),
                &format!("ExchangeTrust default: {path}"),
                rule,
            );
        }
        // Without a trust domain a workload has no name.
        let mut s = with_trust(vec![cluster(A, "a")]);
        without_programs(&mut s);
        refused(&s, "Boundary default: trust_domain: ", "ExchangeTrust");
    }

    /// verifies: REQ-WORKLOAD-012
    #[test]
    fn a_key_of_a_trusted_issuer_is_a_whole_public_key_of_one_type() {
        let keys = |keys: Vec<pb::TrustedKey>| {
            with_trust(vec![pb::TrustedIssuer {
                keys,
                ..cluster("https://a.example.com", "a")
            }])
        };
        passes(&keys(vec![rsa_key("k1"), ec_trusted("k2")]));
        type Change = fn(&mut pb::TrustedKey);
        let rsa: [(Change, &str); 10] = [
            (|k| k.kid = String::new(), "kid"),
            (|k| k.kty = "oct".into(), "kty"),
            (|k| k.r#use = "enc".into(), "use"),
            (|k| k.alg = "ES256".into(), "alg"),
            (|k| k.crv = "P-256".into(), "crv"),
            (|k| k.n = String::new(), "n"),
            // 1024 bits.
            (|k| k.n = RSA_N[..171].into(), "n"),
            // The padding is not a part of the value.
            (|k| k.n = format!("{RSA_N}=="), "n"),
            (|k| k.e = "AQ".into(), "e"),
            // 2^31 + 1.
            (|k| k.e = "gAAAAQ".into(), "e"),
        ];
        let ec: [(Change, &str); 4] = [
            (|k| k.crv = "P-521".into(), "crv"),
            (|k| k.alg = "ES384".into(), "alg"),
            (|k| k.x.clone_from(&k.y), "x"),
            (|k| k.n = RSA_N.into(), "n"),
        ];
        for (key, changes) in [(rsa_key("k1"), &rsa[..]), (ec_trusted("k1"), &ec[..])] {
            for (change, member) in changes {
                let mut k = key.clone();
                change(&mut k);
                let e = check("dev", &keys(vec![k])).expect_err("the key must be refused");
                assert!(
                    e.starts_with(&format!(
                        "ExchangeTrust default: issuers[0].keys[0].{member}: "
                    )),
                    "{e}"
                );
            }
        }
        refused(
            &keys(vec![rsa_key("k1"), ec_trusted("k1")]),
            "ExchangeTrust default: issuers[0].keys[1].kid: ",
            "the same kid",
        );
    }

    /// verifies: REQ-SUBJ-044
    #[test]
    fn an_upstream_is_named_by_its_id_and_its_subject_claim_is_stable() {
        passes(&with("Upstream", "workforce", |u: &mut pb::Upstream| {
            u.name = "workforce".into();
            u.subject_claim = "oid".into();
        }));
        refused(
            &with("Upstream", "workforce", |u: &mut pb::Upstream| {
                u.name = "other".into();
            }),
            "Upstream workforce: name: ",
            "is not the id of the item",
        );
        // The block serves the item as it was signed: one that leaves its name out would reach the actors with none.
        refused(
            &with("Upstream", "workforce", |u: &mut pb::Upstream| {
                u.name = String::new();
            }),
            "Upstream workforce: name: ",
            "required: the id of the item",
        );
        for claim in MUTABLE_CLAIMS {
            let e = refused(
                &with("Upstream", "workforce", |u: &mut pb::Upstream| {
                    u.subject_claim = claim.into();
                }),
                "Upstream workforce: subject_claim: ",
                "is a claim that changes for a person",
            );
            // The whole refusal is the place and the rule: the claim is not named.
            assert_eq!(
                e,
                "Upstream workforce: subject_claim: is a claim that changes for a person; name a stable one such as sub or oid"
            );
        }
        refused(
            &with("Upstream", "workforce", |u: &mut pb::Upstream| {
                u.issuer = "http://u@127.0.0.1:8180/realms/x".into();
            }),
            "Upstream workforce: issuer: ",
            "must not hold user information",
        );
    }

    // ---- InstallationClient ------------------------------------------------------------------------------------------

    fn client(f: impl FnOnce(&mut pb::InstallationClient)) -> Set {
        with("InstallationClient", "example-app", f)
    }

    /// The local set with a copy of the item `from` of a keyed kind under the id `id`, named by it.
    fn copied<M: Message>(
        kind: &str,
        from: &str,
        id: &str,
        name: impl FnOnce(&mut M, &str),
    ) -> Set {
        let mut s = local();
        let mut m = M::decode_from_slice(&s[segment(kind)][from]).unwrap();
        name(&mut m, id);
        s.get_mut(segment(kind))
            .unwrap()
            .insert(id.to_owned(), m.encode_to_vec());
        s
    }

    /// The id of a client or an upstream makes the source name of its secret, `<segment>--<id>`, or the item is refused: the block
    /// would load it and refuse every read of its secret. The longest id is the block's bound less the segment and `--`.
    #[test]
    fn an_id_that_cannot_name_its_secret_is_refused() {
        let client = |id: &str| {
            copied(
                "InstallationClient",
                "example-app",
                id,
                |c: &mut pb::InstallationClient, id| {
                    c.id = id.into();
                },
            )
        };
        let upstream = |id: &str| {
            copied("Upstream", "workforce", id, |u: &mut pb::Upstream, id| {
                u.name = id.into();
            })
        };
        passes(&client(&"a".repeat(35)));
        passes(&client("app-1"));
        passes(&upstream(&"a".repeat(46)));
        for id in ["app_1", "1app", "a--b", "app-", "app.1", &"a".repeat(36)] {
            let e = refused(
                &client(id),
                &format!("InstallationClient {id}: "),
                "the id cannot name its secret (installation-client-secret--<id>)",
            );
            assert!(e.ends_with("at most 35 characters"), "{e}");
        }
        for id in ["work_force", &"a".repeat(47)] {
            let e = refused(
                &upstream(id),
                &format!("Upstream {id}: "),
                "the id cannot name its secret (upstream-secret--<id>)",
            );
            assert!(e.ends_with("at most 46 characters"), "{e}");
        }
    }

    /// The id of a client that has no secret may be the audience other systems know, colons included; one with a secret, and an item
    /// of another kind, may not.
    #[test]
    fn a_client_with_no_secret_may_have_a_colon_in_its_id() {
        let client = |from: &str, id: &str| {
            copied(
                "InstallationClient",
                from,
                id,
                |c: &mut pb::InstallationClient, id| c.id = id.into(),
            )
        };
        for id in [
            "cluster:main",
            "aws:reports:admin",
            "a.b_c",
            &"a".repeat(128),
        ] {
            passes(&client("sluis-cli", id));
        }
        for id in ["cluster:", ":main", "a::b", "a:B", "a/b", &"a".repeat(129)] {
            refused(
                &client("sluis-cli", id),
                "InstallationClient: ",
                "an item's id is not one address part",
            );
        }
        refused(
            &client("example-app", "aws:reports:admin"),
            "InstallationClient aws:reports:admin: ",
            "the id cannot name its secret (installation-client-secret--<id>)",
        );
        refused(
            &copied(
                "Upstream",
                "workforce",
                "work:force",
                |u: &mut pb::Upstream, id| {
                    u.name = id.into();
                },
            ),
            "Upstream: ",
            "an item's id is not one address part",
        );
    }

    /// The ids of the clients and upstreams of a set that passes are recorded for the secret reads, and only those.
    #[test]
    fn a_set_that_passes_records_its_clients_and_upstreams() {
        let d = Declared::default();
        let rules = SetRules::new("dev").recording(d.clone());
        assert_eq!(
            d.holds("installation-client-secret", "example-app"),
            Some(false)
        );
        let s = local();
        rules.check_and_record(&s).unwrap();
        assert_eq!(
            d.holds("installation-client-secret", "example-app"),
            Some(true)
        );
        assert_eq!(
            d.holds("installation-client-secret", "removed"),
            Some(false)
        );
        // A public client has no secret, so a read of one is answered as for a client that is not there.
        assert_eq!(
            d.holds("installation-client-secret", "sluis-cli"),
            Some(false)
        );
        assert_eq!(d.holds("upstream-secret", "workforce"), Some(true));
        // A parent key is one that a mint target names.
        assert_eq!(d.holds("minter-secret", "example-cache"), Some(true));
        assert_eq!(d.holds("minter-secret", "default"), Some(false));
        // A secret kind of no config item is not this rule's.
        assert_eq!(d.holds("slack-app-secret", "workforce"), None);
        // A set that is refused records nothing.
        let mut bad = local();
        bad.get_mut("installation-client").unwrap().clear();
        bad.get_mut("upstream").unwrap().clear();
        edit(
            &mut bad,
            "TokenLifetime",
            SINGLETON_ID,
            |t: &mut pb::TokenLifetime| {
                t.access_token = secs(7200);
            },
        );
        assert!(rules.check_and_record(&bad).is_err());
        assert_eq!(
            d.holds("installation-client-secret", "example-app"),
            Some(true)
        );
    }

    #[test]
    fn a_client_is_named_by_its_id() {
        passes(&client(|c| c.id = "example-app".into()));
        refused(
            &client(|c| c.id = "other".into()),
            "InstallationClient example-app: id: ",
            "is not the id of the item",
        );
        refused(
            &client(|c| c.id = String::new()),
            "InstallationClient example-app: id: ",
            "required: the id of the item",
        );
    }

    /// verifies: REQ-AUTHN-004
    #[test]
    fn a_redirect_is_https_or_http_on_a_loopback_ip_literal_with_a_host_form_action_can_name() {
        passes(&client(|c| {
            c.redirects = strings(&[
                "https://app.local.test/cb",
                "https://app.local.test:8443/cb?x=1",
                "http://127.0.0.1:8080/cb",
                "http://[::1]/cb",
                "https://[2001:db8::1]:443/cb",
            ]);
        }));
        for (bad, rule) in [
            (
                "http://app.local.test/cb",
                "must be https, or http on a loopback IP literal",
            ),
            (
                "http://localhost/cb",
                "http on localhost is for a public client with the native profile only",
            ),
            (
                "http://127.0.0.1:0/cb",
                "must be https, or http on a loopback IP literal",
            ),
            (
                "http://127.0.0.2/cb",
                "must be https, or http on a loopback IP literal",
            ),
            (
                "https://app_x.local.test/cb",
                "the host must be an IP literal or a name",
            ),
            (
                "https://app.local.test:99999/cb",
                "the host must be an IP literal or a name",
            ),
            (
                "https://user@app.local.test/cb",
                "must not hold user information",
            ),
            ("ftp://app.local.test/cb", "must be an http or https URL"),
        ] {
            let e = refused(
                &client(|c| c.redirects = strings(&["https://app.local.test/cb", bad])),
                "InstallationClient example-app: redirects[1]: ",
                rule,
            );
            assert!(!e.contains("app.local.test"), "{e}");
        }
    }

    /// A client of `kind` and `profile` with these `redirects`, in a set of `environment` that is otherwise sound.
    fn redirecting(environment: &str, kind: &str, profile: &str, redirects: &[&str]) -> Set {
        let mut s = local();
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.environment = environment.into();
        });
        edit(&mut s, "Upstream", "workforce", |u: &mut pb::Upstream| {
            u.issuer = "https://idp.example.com".into();
        });
        edit(
            &mut s,
            "InstallationClient",
            "example-app",
            |c: &mut pb::InstallationClient| {
                c.kind = kind.into();
                c.profile = profile.into();
                c.redirects = strings(redirects);
            },
        );
        s
    }

    /// verifies: REQ-AUTHN-004
    #[test]
    fn only_a_public_native_client_may_redirect_to_the_name_localhost() {
        for environment in ["development", "staging", "production"] {
            // The set rules that do not hold in production are not this test's: the item rule and the floor are.
            if environment != "production" {
                passes(&redirecting(
                    environment,
                    "public",
                    "native",
                    &[
                        "http://localhost/cb",
                        "http://localhost:8250/cb",
                        "http://127.0.0.1/cb",
                    ],
                ));
            }
            for (kind, profile) in [("public", "browser"), ("public", ""), ("confidential", "")] {
                let e = refused(
                    &redirecting(environment, kind, profile, &["http://localhost/cb"]),
                    "InstallationClient example-app: redirects[0]: ",
                    "http on localhost is for a public client with the native profile only",
                );
                assert!(!e.contains("localhost/cb"), "{e}");
            }
        }
        refused(
            &exchange(|c| c.redirects = strings(&["http://localhost/cb"])),
            "InstallationClient ci: redirects[0]: ",
            "http on localhost is for a public client with the native profile only",
        );
        for bad in [
            "http://localhost./cb",
            "http://LOCALHOST/cb",
            "http://app.localhost/cb",
            "http://localhost.example.org/cb",
            "http://localhost:0/cb",
            "http://localhost:65536/cb",
            "http://localhost:/cb",
        ] {
            refused(
                &redirecting("development", "public", "native", &[bad]),
                "InstallationClient example-app: redirects[0]: ",
                "must be https, or http on a loopback IP literal or on localhost",
            );
        }
    }

    /// verifies: REQ-CLIENT-050, REQ-POLICY-012, REQ-POLICY-025
    #[test]
    fn a_client_requires_grant_names_without_a_wildcard() {
        passes(&client(|c| {
            c.requires = strings(&["dev:example-app:user", "acme:example-app:admin"])
        }));
        refused(
            &client(|c| c.requires.clear()),
            "InstallationClient example-app: requires: ",
            "must name at least one grant",
        );
        for bad in ["*:example-app:user", "dev:*:user", "dev:example-app:us*"] {
            refused(
                &client(|c| c.requires = strings(&["dev:example-app:user", bad])),
                "InstallationClient example-app: requires[1]: ",
                "a wildcard is not allowed in requires",
            );
        }
        for bad in [
            "dev:example-app",
            "dev:example-app:user:extra",
            "dev::user",
            "devel:shared::example-a:act-as",
            "dev:example-app:user ",
        ] {
            let e = refused(
                &client(|c| c.requires = strings(&[bad])),
                "InstallationClient example-app: requires[0]: ",
                "is not a grant name",
            );
            assert!(!e.contains("extra") && !e.contains("example-a:"), "{e}");
        }
        // Five segments are a grant name (ADR 0055): the item passes, and the set refuses it as a name the local vocabulary
        // does not declare.
        refused(
            &client(|c| c.requires = strings(&["devel:shared:keycloak:example-a:act-as"])),
            "InstallationClient example-app: requires[0]: ",
            "not a grant name the vocabulary declares",
        );
    }

    /// verifies: REQ-TOKEN-038
    #[test]
    fn a_ttl_cap_lowers_a_token_and_never_raises_it() {
        passes(&client(|c| c.ttl_cap = secs(3600)));
        refused(
            &client(|c| c.ttl_cap = secs(3601)),
            "InstallationClient example-app: ttl_cap: ",
            "above the built-in cap of one hour",
        );
        refused(
            &client(|c| c.ttl_cap = secs(0)),
            "InstallationClient example-app: ttl_cap: ",
            "must be above zero",
        );
    }

    /// verifies: REQ-CLIENT-020, REQ-CLIENT-051
    #[test]
    fn only_a_public_client_has_a_profile_browser_or_native() {
        passes(&with(
            "InstallationClient",
            "sluis-cli",
            |c: &mut pb::InstallationClient| {
                c.profile.clear();
                c.redirects = strings(&["https://cli.local.test/cb"]);
            },
        ));
        refused(
            &with(
                "InstallationClient",
                "sluis-cli",
                |c: &mut pb::InstallationClient| {
                    c.profile = "desktop".into();
                },
            ),
            "InstallationClient sluis-cli: profile: ",
            "a public client is browser or native",
        );
        refused(
            &client(|c| c.profile = "browser".into()),
            "InstallationClient example-app: profile: ",
            "only a public client has a profile",
        );
    }

    fn exchange(f: impl FnOnce(&mut pb::InstallationClient)) -> Set {
        with(
            "InstallationClient",
            "ci",
            |c: &mut pb::InstallationClient| {
                c.id = "ci".into();
                c.kind = "exchange".into();
                c.requires = strings(&["dev:example-app:user"]);
                f(c);
            },
        )
    }

    /// verifies: REQ-CLIENT-020, REQ-CLIENT-046
    #[test]
    fn an_exchange_client_gets_no_id_token_and_no_code() {
        passes(&exchange(|_| {}));
        refused(
            &exchange(|c| c.signing_alg = "ES384".into()),
            "InstallationClient ci: signing_alg: ",
            "an exchange client gets no ID token",
        );
        refused(
            &exchange(|c| c.pkce = "required".into()),
            "InstallationClient ci: pkce: ",
            "an exchange client is given no code to bind",
        );
        refused(
            &exchange(|c| c.redirects = strings(&["https://ci.example.com/callback"])),
            "InstallationClient ci: redirects: ",
            "an exchange client signs no person in",
        );
    }

    fn resource(uri: &str) -> pb::ClientResource {
        pb::ClientResource {
            uri: uri.into(),
            display_name: "Example database".into(),
            ..pb::ClientResource::default()
        }
    }

    /// verifies: REQ-TOKEN-021
    #[test]
    fn a_resource_client_declares_resources_by_an_absolute_https_uri() {
        passes(&exchange(|c| {
            let mut r = resource("https://db.example.test/mcp?v=1");
            r.requires = strings(&["dev:example-app:admin"]);
            r.ttl_cap = secs(3600);
            r.agents = true;
            c.resources = vec![r, resource("https://db.example.test:8443")];
        }));
        let long = format!("https://db.example.test/{}", "a".repeat(256));
        for (uri, rule) in [
            ("http://db.example.test/", "https"),
            ("http://127.0.0.1/", "https"),
            ("db.example.test/mcp", "http or https URL"),
            ("urn:example:db", "http or https URL"),
            ("https:///path", "host"),
            ("https://user@db.example.test/", "user information"),
            ("https://db.example.test/#part", "fragment"),
            ("https://db.example.test/a b", "http or https URL"),
            ("https://db.example.test/\u{e9}", "printable ASCII"),
            (long.as_str(), "at most 256 bytes"),
        ] {
            refused(
                &exchange(|c| c.resources = vec![resource(uri)]),
                "InstallationClient ci: resources[0].uri: ",
                rule,
            );
        }
    }

    #[test]
    fn only_a_resource_client_declares_resources_and_each_is_within_bounds() {
        refused(
            &client(|c| c.resources = vec![resource("https://db.example.test/")]),
            "InstallationClient example-app: resources: ",
            "only a resource client",
        );
        refused(
            &exchange(|c| {
                c.resources = (0..17)
                    .map(|i| resource(&format!("https://db.example.test/{i}")))
                    .collect();
            }),
            "InstallationClient ci: resources: ",
            "at most 16",
        );
        for name in ["", "  ", "two\nlines", &"n".repeat(129)] {
            refused(
                &exchange(|c| {
                    let mut r = resource("https://db.example.test/");
                    r.display_name = name.into();
                    c.resources = vec![r];
                }),
                "InstallationClient ci: resources[0].display_name: ",
                "a name",
            );
        }
        for (name, rule) in [
            ("dev:example-app:*", "a wildcard"),
            ("admin", "is not a grant name"),
            (
                "dev:no-such-thing:admin",
                "not a grant name the vocabulary declares",
            ),
        ] {
            refused(
                &exchange(|c| {
                    let mut r = resource("https://db.example.test/");
                    r.requires = strings(&[name]);
                    c.resources = vec![r];
                }),
                "InstallationClient ci: resources[0].requires[0]: ",
                rule,
            );
        }
        for bad in [0, 3601] {
            refused(
                &exchange(|c| {
                    let mut r = resource("https://db.example.test/");
                    r.ttl_cap = secs(bad);
                    c.resources = vec![r];
                }),
                "InstallationClient ci: resources[0].ttl_cap: ",
                "",
            );
        }
    }

    #[test]
    fn a_resource_uri_is_declared_once_over_all_clients() {
        let uri = "https://db.example.test/";
        refused(
            &exchange(|c| c.resources = vec![resource(uri), resource(uri)]),
            "InstallationClient ci: resources[1].uri: ",
            "declared more than once",
        );
        let mut s = exchange(|c| c.resources = vec![resource(uri)]);
        edit(
            &mut s,
            "InstallationClient",
            "example-db",
            |c: &mut pb::InstallationClient| {
                c.resources = vec![resource(uri)];
            },
        );
        refused(
            &s,
            "InstallationClient example-db: resources[0].uri: ",
            "declared more than once",
        );
    }

    // ---- Agent clients and scopes ------------------------------------------------------------------------------------

    fn agent(c: &mut pb::InstallationClient) {
        c.session_class = "agent".into();
        c.display_name = "Example agent".into();
    }

    /// A public client that no document of the local installation names, so that it can be made an agent.
    fn other_client(f: impl FnOnce(&mut pb::InstallationClient)) -> Set {
        with("InstallationClient", "oidf-suite", f)
    }

    #[test]
    fn a_session_class_is_human_or_agent_and_only_a_client_that_signs_people_in_can_be_an_agent() {
        for class in ["", "human"] {
            passes(&client(|c| c.session_class = class.into()));
            passes(&exchange(|c| c.session_class = class.into()));
        }
        passes(&other_client(agent));
        for class in ["Agent", "robot", " "] {
            refused(
                &client(|c| c.session_class = class.into()),
                "InstallationClient example-app: session_class: ",
                "is human or agent",
            );
        }
        refused(
            &exchange(agent),
            "InstallationClient ci: session_class: ",
            "an exchange client signs no person in",
        );
        refused(
            &client(|c| {
                agent(c);
                c.device_authorization = true;
            }),
            "InstallationClient example-app: device_authorization: ",
            "an agent client has no device authorization grant",
        );
    }

    #[test]
    fn an_agent_client_has_a_name_that_a_person_is_shown() {
        refused(
            &client(|c| c.session_class = "agent".into()),
            "InstallationClient example-app: display_name: ",
            "an agent client has a name",
        );
        for name in ["  ", "two\nlines", "a\u{202e}b", &"n".repeat(129)] {
            refused(
                &client(|c| c.display_name = name.into()),
                "InstallationClient example-app: display_name: ",
                "a name",
            );
        }
    }

    #[test]
    fn an_agent_client_is_neither_the_device_verification_client_nor_the_registration_client() {
        let mut s = other_client(agent);
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.device_verification_client = "oidf-suite".into();
        });
        refused(
            &s,
            "Boundary default: device_verification_client: ",
            "is not a client of the installation that signs people in",
        );
        let mut s = other_client(agent);
        edit(
            &mut s,
            "SignInMethods",
            SINGLETON_ID,
            |m: &mut pb::SignInMethods| m.registration_client = "oidf-suite".into(),
        );
        refused(
            &s,
            "SignInMethods default: registration_client: ",
            "is not a client of the installation that signs people in",
        );
    }

    fn scope(name: &str, changes: bool) -> pb::ResourceScope {
        pb::ResourceScope {
            name: name.into(),
            text: "Read the example database".into(),
            changes,
            ..pb::ResourceScope::default()
        }
    }

    fn with_scopes(uri: &str, scopes: Vec<pb::ResourceScope>) -> pb::ClientResource {
        let mut r = resource(uri);
        r.agents = true;
        r.scopes = scopes;
        r
    }

    fn scoped(scopes: Vec<pb::ResourceScope>) -> Set {
        exchange(|c| c.resources = vec![with_scopes("https://other.example.test/", scopes)])
    }

    #[test]
    fn a_resource_with_agents_declares_scopes_and_each_is_within_bounds() {
        let mut needs = scope("example:write_all-1.x", true);
        needs.requires = strings(&["dev:example-app:admin"]);
        passes(&scoped(vec![scope("example.read", false), needs]));
        passes(&scoped(vec![]));
        refused(
            &exchange(|c| {
                let mut r = with_scopes("https://other.example.test/", vec![scope("a", false)]);
                r.agents = false;
                c.resources = vec![r];
            }),
            "InstallationClient ci: resources[0].scopes: ",
            "only a resource with agents",
        );
        refused(
            &scoped((0..17).map(|i| scope(&format!("s{i}"), false)).collect()),
            "InstallationClient ci: resources[0].scopes: ",
            "at most 16",
        );
        let long = "a".repeat(65);
        for name in ["", "Read", "a b", "a/b", "a\"b", "\u{e9}", long.as_str()] {
            refused(
                &scoped(vec![scope(name, false)]),
                "InstallationClient ci: resources[0].scopes[0].name: ",
                "",
            );
        }
        for name in RESERVED_SCOPES {
            refused(
                &scoped(vec![scope(name, false)]),
                "InstallationClient ci: resources[0].scopes[0].name: ",
                "a name that sluis or OpenID Connect uses",
            );
        }
        refused(
            &scoped(vec![scope("a", false), scope("a", false)]),
            "InstallationClient ci: resources[0].scopes[1].name: ",
            "names a scope twice",
        );
        for text in ["", "  ", "two\nlines", "a\u{202e}b", &"t".repeat(257)] {
            let mut s = scope("a", false);
            s.text = text.into();
            refused(
                &scoped(vec![s]),
                "InstallationClient ci: resources[0].scopes[0].text: ",
                "",
            );
        }
        for (name, rule) in [
            ("dev:example-app:*", "a wildcard"),
            ("admin", "is not a grant name"),
            (
                "dev:no-such-thing:admin",
                "not a grant name the vocabulary declares",
            ),
        ] {
            let mut s = scope("a", false);
            s.requires = strings(&[name]);
            refused(
                &scoped(vec![s]),
                "InstallationClient ci: resources[0].scopes[0].requires[0]: ",
                rule,
            );
        }
    }

    #[test]
    fn a_scope_name_means_the_same_at_every_resource() {
        let two = |second: bool| {
            exchange(|c| {
                c.resources = vec![
                    with_scopes("https://other.example.test/", vec![scope("a", false)]),
                    with_scopes("https://other.example.test/b", vec![scope("a", second)]),
                ];
            })
        };
        passes(&two(false));
        refused(
            &two(true),
            "InstallationClient ci: resources[1].scopes[0].changes: ",
            "differs from the same scope name",
        );
    }

    #[test]
    fn a_client_whose_tokens_sluis_takes_itself_is_declared_for_no_agent() {
        for id in OWN_AUDIENCES {
            let named = |agents: bool| {
                copied(
                    "InstallationClient",
                    "kv",
                    id,
                    |c: &mut pb::InstallationClient, id| {
                        c.id = id.into();
                        c.kind = "exchange".into();
                        c.requires = strings(&["dev:example-app:user"]);
                        let mut r = resource("https://other.example.test/");
                        r.agents = agents;
                        c.resources = vec![r];
                    },
                )
            };
            passes(&named(false));
            refused(
                &named(true),
                &format!("InstallationClient {id}: resources[0].agents: "),
                "never one of an agent",
            );
        }
    }

    /// verifies: REQ-AUTHN-120
    #[test]
    fn only_a_client_that_signs_people_in_can_have_the_device_authorization_grant() {
        for id in ["sluis-cli", "example-app"] {
            passes(&with(
                "InstallationClient",
                id,
                |c: &mut pb::InstallationClient| c.device_authorization = true,
            ));
        }
        refused(
            &exchange(|c| c.device_authorization = true),
            "InstallationClient ci: device_authorization: ",
            "an exchange client signs no person in",
        );
    }

    /// verifies: REQ-AUTHN-102, REQ-CLIENT-020
    #[test]
    fn only_a_confidential_client_can_take_the_nonce_in_place_of_pkce() {
        passes(&client(|c| c.pkce = "nonce".into()));
        refused(
            &with(
                "InstallationClient",
                "sluis-cli",
                |c: &mut pb::InstallationClient| {
                    c.pkce = "nonce".into();
                },
            ),
            "InstallationClient sluis-cli: pkce: ",
            "only a confidential client can take the nonce in place of PKCE",
        );
        refused(
            &exchange(|c| c.pkce = "nonce".into()),
            "InstallationClient ci: pkce: ",
            "only a confidential client",
        );
    }

    /// verifies: REQ-CLIENT-049
    #[test]
    fn the_groups_override_is_a_list_of_thing_names_each_once() {
        passes(&client(|c| c.groups = strings(&["example-app"])));
        for (groups, head, rule) in [
            (
                &["example-app", "ex*"][..],
                "InstallationClient example-app: groups[1]: ",
                "a wildcard is not allowed in groups",
            ),
            (
                &["dev:example-app"][..],
                "InstallationClient example-app: groups[0]: ",
                "is not a thing name",
            ),
            (
                &["example-app", "example-app"][..],
                "InstallationClient example-app: groups[1]: ",
                "names a thing twice",
            ),
        ] {
            refused(&client(|c| c.groups = strings(groups)), head, rule);
        }
    }

    // ---- FrontHost, SignInMethods, RateBound -------------------------------------------------------------------------

    fn front(f: impl FnOnce(&mut pb::FrontHost)) -> Set {
        with("FrontHost", SINGLETON_ID, f)
    }

    #[test]
    fn origins_a_browser_serializes_below_the_rp_id_pass_and_others_are_refused() {
        passes(&front(|f| {
            f.origins = strings(&[
                "https://local.test",
                "https://sluis.dev.local.test:8443",
                "https://audit.dev.local.test",
            ]);
        }));
        passes(&front(|f| {
            f.rp_id = "localhost".into();
            f.origins = strings(&["http://localhost:8080"]);
        }));
        for (bad, rule) in [
            ("http://sluis.dev.local.test", "not a web origin"),
            ("https://sluis.dev.local.test:443", "not a web origin"),
            ("https://sluis.dev.local.test:0", "not a web origin"),
            ("https://sluis.dev.local.test:08443", "not a web origin"),
            ("https://other.test", "is not the rp_id or a host below it"),
            (
                "https://notlocal.test",
                "is not the rp_id or a host below it",
            ),
        ] {
            let e = refused(
                &front(|f| f.origins = strings(&["https://local.test", bad])),
                "FrontHost default: origins[1]: ",
                rule,
            );
            assert!(!e.contains("other.test") && !e.contains(":443"), "{e}");
        }
    }

    #[test]
    fn rp_id_is_a_lower_case_host_name_and_never_an_address_and_rp_name_has_no_control_character() {
        refused(
            &front(|f| {
                f.rp_id = "10.0.0.1".into();
                f.origins = strings(&["https://10.0.0.1"]);
            }),
            "FrontHost default: rp_id: ",
            "is not a lower-case host name",
        );
        passes(&front(|f| f.rp_name = "sluis, local: é".into()));
        refused(
            &front(|f| f.rp_name = "sluis\u{7}local".into()),
            "FrontHost default: rp_name: ",
            "must have no control character",
        );
    }

    #[test]
    fn the_recheck_is_between_an_hour_and_ninety_days_and_the_registration_client_is_a_client_id() {
        for n in [3600, 90 * 86400] {
            passes(&with(
                "SignInMethods",
                SINGLETON_ID,
                |m: &mut pb::SignInMethods| {
                    m.upstream_recheck = secs(n);
                },
            ));
        }
        passes(&with(
            "SignInMethods",
            SINGLETON_ID,
            |m: &mut pb::SignInMethods| {
                m.upstream_recheck = buffa::MessageField::none();
            },
        ));
        for n in [3599, 90 * 86400 + 1] {
            refused(
                &with(
                    "SignInMethods",
                    SINGLETON_ID,
                    |m: &mut pb::SignInMethods| {
                        m.upstream_recheck = secs(n);
                    },
                ),
                "SignInMethods default: upstream_recheck: ",
                "must be between 1 hour and 90 days",
            );
        }
        refused(
            &with(
                "SignInMethods",
                SINGLETON_ID,
                |m: &mut pb::SignInMethods| {
                    m.registration_client = "..".into();
                },
            ),
            "SignInMethods default: registration_client: ",
            "is not a client id",
        );
    }

    fn limit(
        n: u32,
        window: i64,
    ) -> buffa::MessageField<pb::RateLimit, buffa::Inline<pb::RateLimit>> {
        buffa::MessageField::some(pb::RateLimit {
            limit: n,
            window: secs(window),
            ..pb::RateLimit::default()
        })
    }

    /// verifies: REQ-KV-001
    #[test]
    fn a_kv_store_has_a_short_name_and_settings_within_the_bounds_of_the_release() {
        let stores = |id: &str, f: &dyn Fn(&mut pb::KvStore)| {
            let mut s = local();
            let mut k = pb::KvStore::default();
            f(&mut k);
            // Beside the store `dev`, which rules of the local policy name.
            s.get_mut("kv-store")
                .unwrap()
                .insert(id.to_owned(), k.encode_to_vec());
            s
        };
        // No store, a store that keeps every default, and one at each bound.
        passes(&local());
        passes(&stores("infra", &|_| {}));
        passes(&stores(&"a_-9".repeat(8), &|k| {
            k.groups = (0..16).map(|i| format!("g{i}")).collect();
            k.max_versions = 100;
            k.cas_required = true;
            k.soft_delete_retention = secs(365 * 86400);
        }));
        passes(&stores("infra", &|k| k.soft_delete_retention = secs(3600)));
        passes(&stores("-a", &|_| {}));
        passes(&stores("a-b", &|_| {}));

        for id in ["-", "in.fra", &"a".repeat(33)] {
            refused(
                &stores(id, &|_| {}),
                &format!("KvStore {id}: "),
                "the name of a store",
            );
        }
        type Edit = fn(&mut pb::KvStore);
        let cases: [(Edit, &str, &str); 7] = [
            (
                |k| k.groups = vec!["Infra".into()],
                "groups[0]: ",
                "is not a group name",
            ),
            (
                |k| k.groups = vec!["a".into(), "b".into(), "a".into()],
                "groups[2]: ",
                "is listed twice",
            ),
            (
                |k| k.groups = (0..17).map(|i| format!("g{i}")).collect(),
                "groups: ",
                "too many items",
            ),
            (
                |k| k.max_versions = 101,
                "max_versions: ",
                "must be at most 100",
            ),
            (
                |k| k.soft_delete_retention = secs(3599),
                "soft_delete_retention: ",
                "between 1 hour and 365 days",
            ),
            (
                |k| k.soft_delete_retention = secs(365 * 86400 + 1),
                "soft_delete_retention: ",
                "between 1 hour and 365 days",
            ),
            (
                |k| k.soft_delete_retention = secs(0),
                "soft_delete_retention: ",
                "must be above zero",
            ),
        ];
        for (edit, path, rule) in cases {
            refused(
                &stores("infra", &edit),
                &format!("KvStore infra: {path}"),
                rule,
            );
        }
    }

    fn plan(f: impl FnOnce(&mut pb::BackupPlan)) -> Set {
        with("BackupPlan", SINGLETON_ID, f)
    }

    /// verifies: REQ-BACKUP-007, REQ-BACKUP-039, REQ-BACKUP-053
    #[test]
    fn a_backup_plan_has_times_within_their_bounds() {
        passes(&plan(|p| p.interval = secs(300)));
        passes(&plan(|p| {
            p.interval = secs(31 * 86400);
            p.retention = secs(31 * 86400);
            p.audit_log_copy_interval = secs(300);
        }));
        passes(&plan(|p| p.retention = secs(3660 * 86400)));
        type Edit = fn(&mut pb::BackupPlan);
        let cases: [(Edit, &str, &str); 8] = [
            (
                |p| p.interval = secs(299),
                "interval",
                "between 5 minutes and 31 days",
            ),
            (
                |p| p.interval = secs(31 * 86400 + 1),
                "interval",
                "between 5 minutes and 31 days",
            ),
            (|p| p.interval = secs(0), "interval", "must be above zero"),
            (
                |p| p.audit_log_copy_interval = secs(299),
                "audit_log_copy_interval",
                "between 5 minutes and 31 days",
            ),
            (
                |p| p.audit_log_copy_interval = secs(31 * 86400 + 1),
                "audit_log_copy_interval",
                "between 5 minutes and 31 days",
            ),
            (
                |p| p.retention = secs(3660 * 86400 + 1),
                "retention",
                "at most 10 years",
            ),
            (
                |p| p.retention = secs(86399),
                "retention",
                "is shorter than the interval",
            ),
            (
                |p| p.retention = secs(-1),
                "retention",
                "must be above zero",
            ),
        ];
        for (edit, path, rule) in cases {
            refused(&plan(edit), &format!("BackupPlan default: {path}: "), rule);
        }
    }

    /// verifies: REQ-BACKUP-007
    #[test]
    fn a_backup_plan_always_wraps_for_a_recovery_key_and_for_each_key_once() {
        type Edit = fn(&mut pb::BackupPlan);
        // The local plan: a restore key, then a recovery key.
        let cases: [(Edit, &str, &str); 9] = [
            (
                |p| {
                    p.recipients.pop();
                },
                "recipients",
                "must have a recovery key",
            ),
            (
                |p| p.recipients.clear(),
                "recipients",
                "must have a recovery key",
            ),
            (
                |p| p.recipients[0].role = "owner".into(),
                "recipients[0].role",
                "must be restore or recovery",
            ),
            (
                |p| p.recipients[1].public_key = p.recipients[0].public_key.clone(),
                "recipients[1].public_key",
                "is listed twice",
            ),
            (
                |p| p.recipients[1].public_key.clear(),
                "recipients[1].public_key",
                NOT_A_PAIR,
            ),
            (
                // The point of the P-384 half alone.
                |p| {
                    let key = &mut p.recipients[1].public_key;
                    key.drain(..key.len() - P384_POINT_LEN);
                },
                "recipients[1].public_key",
                NOT_A_PAIR,
            ),
            (
                // A point that is not on the curve.
                |p| {
                    if let Some(b) = p.recipients[1].public_key.last_mut() {
                        *b ^= 1;
                    }
                },
                "recipients[1].public_key",
                NOT_A_PAIR,
            ),
            (
                |p| p.recipients[1].public_key.push(0),
                "recipients[1].public_key",
                NOT_A_PAIR,
            ),
            (
                |p| {
                    let r = p.recipients[0].clone();
                    p.recipients.extend(std::iter::repeat_n(r, 15));
                },
                "recipients",
                "too many items",
            ),
        ];
        for (edit, path, rule) in cases {
            refused(&plan(edit), &format!("BackupPlan default: {path}: "), rule);
        }
    }

    /// verifies: REQ-BACKUP-007, REQ-BACKUP-020, REQ-BACKUP-039, REQ-BACKUP-053
    #[test]
    fn production_needs_a_whole_backup_plan_and_another_environment_may_have_none() {
        let environment = |s: &mut Set, name: &str| {
            edit(s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.environment = name.into();
            });
            // Its other floors: https outside development.
            edit(s, "Upstream", "workforce", |u: &mut pb::Upstream| {
                u.issuer = "https://idp.example.com".into();
            });
        };
        // Whole, it passes in production; the restore key, the interval and the retention may be left out elsewhere.
        let mut s = local();
        environment(&mut s, "production");
        passes(&s);
        type Edit = fn(&mut pb::BackupPlan);
        let cases: [(Edit, &str, &str); 3] = [
            (
                |p| p.interval = buffa::MessageField::none(),
                "interval",
                "production needs one",
            ),
            (
                |p| p.retention = buffa::MessageField::none(),
                "retention",
                "production needs one",
            ),
            (
                |p| {
                    p.recipients.remove(0);
                },
                "recipients",
                "production needs a restore key",
            ),
        ];
        for (edit, path, rule) in cases {
            let mut s = plan(edit);
            passes(&s);
            environment(&mut s, "staging");
            passes(&s);
            environment(&mut s, "production");
            refused(&s, &format!("BackupPlan default: {path}: "), rule);
        }
        let mut s = local();
        s.get_mut("backup-plan").unwrap().clear();
        passes(&s);
        environment(&mut s, "production");
        refused(&s, "BackupPlan: ", "production needs a backup plan");
    }

    /// A pair of plan-pair-cases.json: its public octets and its label.
    fn shared_pair(name: &str) -> (Vec<u8>, String) {
        use base64::Engine as _;
        let f: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/testdata/signed-config/plan-pair-cases.json"
        ))
        .unwrap();
        let of = |what: &str| expand_pair_case(format!("{{{{{what}:{name}}}}}"), &f["pairs"]);
        let public = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(of("pair"))
            .unwrap();
        (public, of("label"))
    }

    /// Puts the public values of the pairs of plan-pair-cases.json into a payload. A pair is the ML-KEM-1024 half of a key
    /// of the public vectors and the P-384 point of an SPKI of the case file.
    fn expand_pair_case(mut payload: String, pairs: &serde_json::Value) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use sluis_backup::pair::PAIR_PUBLIC_LEN;

        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/testdata/key/pair-wrap-vectors.json"
        ))
        .unwrap();
        for (name, pair) in pairs.as_object().unwrap() {
            let hex = vectors["keys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|k| k["name"] == pair["mlkem"])
                .unwrap()["public"]
                .as_str()
                .unwrap();
            let mlkem: Vec<u8> = (0..PAIR_PUBLIC_LEN - P384_POINT_LEN)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            let spki = B64.decode(pair["spki"].as_str().unwrap()).unwrap();
            let point = &spki[P384_SPKI_HEAD.len()..];
            let public = [mlkem.as_slice(), point].concat();
            let label = PairRecipient::from_bytes(&public)
                .unwrap()
                .label()
                .to_owned();
            let mut compressed = vec![
                0x30, 0x46, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x32, 0x00,
            ];
            compressed.push(2 | (point[96] & 1));
            compressed.extend_from_slice(&point[1..=48]);
            let mut bad_mlkem = public.clone();
            bad_mlkem[..2].fill(0xff);
            let mut bad_point = public.clone();
            bad_point[PAIR_PUBLIC_LEN - 1] ^= 1;
            for (what, value) in [
                ("label", label),
                ("pair", B64.encode(&public)),
                ("spki", pair["spki"].as_str().unwrap().to_owned()),
                ("compressed", B64.encode(&compressed)),
                ("short", B64.encode(&public[..PAIR_PUBLIC_LEN - 1])),
                ("badmlkem", B64.encode(&bad_mlkem)),
                ("badpoint", B64.encode(&bad_point)),
            ] {
                payload = payload.replace(&format!("{{{{{what}:{name}}}}}"), &value);
            }
        }
        assert!(!payload.contains("{{"), "a placeholder is left");
        payload
    }

    /// A plan with the recovery key alone, and `until` in the field.
    fn one_key_plan(until: &str) -> Set {
        let until = until.to_owned();
        plan(|p| {
            p.recipients.retain(|r| r.role == BACKUP_RECOVERY);
            p.one_recovery_key_until = until;
        })
    }

    fn production(s: &mut Set) {
        edit(s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.environment = "production".into();
        });
        edit(s, "Upstream", "workforce", |u: &mut pb::Upstream| {
            u.issuer = "https://idp.example.com".into();
        });
    }

    /// The load judges no date against a clock, so a date long past and one far away load as any other.
    ///
    /// verifies: REQ-BACKUP-007, REQ-BACKUP-101
    #[test]
    fn production_takes_the_recovery_key_alone_only_with_the_date() {
        let mut s = one_key_plan("");
        passes(&s);
        production(&mut s);
        refused(
            &s,
            "BackupPlan default: recipients: ",
            "production needs a restore key",
        );
        for until in ["2028-02-29", "1999-01-01", "9999-12-31"] {
            let mut s = one_key_plan(until);
            passes(&s);
            production(&mut s);
            passes(&s);
        }
    }

    /// verifies: REQ-BACKUP-102
    #[test]
    fn the_date_is_refused_beside_a_second_recipient_in_every_environment() {
        type Edit = fn(&mut pb::BackupPlan);
        // The local plan has a restore key and a recovery key. The second case has two recovery keys.
        let cases: [Edit; 2] = [|_| (), |p| p.recipients[0].role = BACKUP_RECOVERY.into()];
        for second in cases {
            let mut s = plan(|p| {
                second(p);
                p.one_recovery_key_until = "2027-06-30".into();
            });
            for name in ["development", "production"] {
                if name == "production" {
                    production(&mut s);
                }
                refused(
                    &s,
                    "BackupPlan default: one_recovery_key_until: ",
                    "take it out",
                );
            }
        }
    }

    #[test]
    fn the_date_is_a_calendar_date() {
        for bad in [
            "2027-13-01",
            "2027-00-10",
            "2027-02-29",
            "2100-02-29",
            "2027-04-31",
            "2027-01-00",
            "2027-1-1",
            "27-01-01",
            "2027/01/01",
            "2027-01-01T00:00:00Z",
            "+027-01-01",
            "tomorrow",
        ] {
            refused(
                &one_key_plan(bad),
                "BackupPlan default: one_recovery_key_until: ",
                "is not a calendar date",
            );
        }
        for (date, day) in [
            ("1970-01-01", 0),
            ("1969-12-31", -1),
            ("2000-02-29", 11_016),
            ("2000-03-01", 11_017),
            ("2026-12-28", 20_815),
        ] {
            assert_eq!(calendar_day(date), Some(day), "{date}");
        }
    }

    /// Noon of the given day, counted from 1970-01-01.
    fn noon(day: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(day * 86_400 + 43_200)
    }

    /// verifies: REQ-BACKUP-100, REQ-BACKUP-103
    #[test]
    fn the_date_against_a_clock() {
        // 2026-12-28.
        let now = noon(20_815);
        assert_eq!(one_recovery_key_refusal("", now), None);
        assert_eq!(one_recovery_key_refusal("2026-12-28", now), None);
        // 366 days after.
        assert_eq!(one_recovery_key_refusal("2027-12-29", now), None);
        let past = one_recovery_key_refusal("2026-12-27", now).unwrap();
        assert!(past.contains("has passed"), "{past}");
        let far = one_recovery_key_refusal("2027-12-30", now).unwrap();
        assert!(far.contains("more than 366 days"), "{far}");

        // What store@ warns of.
        assert!(one_recovery_key_passed(&one_key_plan("2026-12-27"), now));
        for quiet in ["", "2026-12-28", "2030-01-01"] {
            assert!(
                !one_recovery_key_passed(&one_key_plan(quiet), now),
                "{quiet:?}"
            );
        }
    }

    /// The cases of a plan, which key@ reads too (actors/key/internal/keyd/pair_plan_test.go): the same KeyPlans are accepted
    /// and the same refused, naming the field, its index and the rule. A BackupPlan is judged here alone.
    ///
    /// verifies: REQ-KEYS-295, REQ-KEYS-302, REQ-KEYS-303, REQ-KEYS-362, REQ-KEYS-380, REQ-BACKUP-107
    #[test]
    fn the_shared_cases_of_plans_are_judged_as_key_judges_them() {
        let f: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/testdata/signed-config/plan-pair-cases.json"
        ))
        .unwrap();
        let cases = f["cases"].as_array().unwrap();
        assert!(cases.len() >= 30, "a sweep over nothing proves nothing");
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let kind = c["kind"].as_str().unwrap();
            let payload = expand_pair_case(c["payload"].to_string(), &f["pairs"]);
            let mut s = Set::new();
            match kind {
                "KeyPlan" => s.insert("key-plan".into(), typed::<pb::KeyPlan>(&payload)),
                "BackupPlan" => s.insert("backup-plan".into(), typed::<pb::BackupPlan>(&payload)),
                other => panic!("{name}: {other}"),
            };
            let got = check_kind(kind, &s);
            match c["refused_path"].as_str() {
                None => assert!(got.is_ok(), "{name}: {got:?}"),
                Some(path) => {
                    let e = got.expect_err(name);
                    assert!(
                        e.starts_with(&format!("{kind} default: {path}: "))
                            && e.contains(c["rule"].as_str().unwrap()),
                        "{name}: {e}"
                    );
                }
            }
        }
    }

    /// The schema of the kind refuses a recipient listed twice before a document reaches this rule, so it is asked here.
    #[test]
    fn a_recipient_listed_twice_is_refused() {
        let one = format!("{}a", "a".repeat(51));
        let e = refused(
            &with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
                p.recipients = vec![one.clone(), one.clone()];
            }),
            "KeyPlan default: recipients[1]: ",
            "is listed twice",
        );
        assert!(!e.contains("aaaa"), "{e}");
    }

    /// verifies: REQ-KEYS-287
    #[test]
    fn production_refuses_a_board_whose_backup_recovery_key_gets_no_wrap() {
        let production = |s: &mut Set| {
            edit(s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.environment = "production".into();
            });
            edit(s, "Upstream", "workforce", |u: &mut pb::Upstream| {
                u.issuer = "https://idp.example.com".into();
            });
        };
        let backup =
            pb::BackupPlan::decode_from_slice(&local()["backup-plan"][SINGLETON_ID]).unwrap();
        let recovery = backup
            .recipients
            .iter()
            .position(|r| r.role == BACKUP_RECOVERY)
            .unwrap();
        let key = backup.recipients[recovery].public_key.clone();
        let id = PairRecipient::from_bytes(&key).unwrap().label().to_owned();
        let (node, label) = shared_pair("n1");
        let board = |with_recovery: bool| {
            with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
                p.recipients = vec![label.clone()];
                p.node_keys = vec![node.clone()];
                if with_recovery {
                    p.recipients.push(id.clone());
                    p.recovery_keys = vec![key.clone()];
                }
            })
        };

        // Without recovery_keys: refused in production, and only there.
        let mut s = board(false);
        passes(&s);
        production(&mut s);
        refused(
            &s,
            &format!("BackupPlan default: recipients[{recovery}].public_key: "),
            "recovery_keys does not list",
        );
        // With it, production passes.
        let mut s = board(true);
        production(&mut s);
        passes(&s);
        // A KeyPlan without recipients (AWS) is not concerned.
        let mut s = local();
        production(&mut s);
        passes(&s);
    }

    /// verifies: REQ-KV-040
    #[test]
    fn a_rule_that_names_an_undeclared_kv_store_or_group_refuses_the_set() {
        let rule = |text: &str| {
            let mut s = local();
            let policy = format!("{}\n{text}\n", local!("policy.cedar"));
            s.insert("policy".into(), opaque_doc(&policy));
            s
        };
        for resource in [
            r#"resource in KvStore::"dev""#,
            r#"resource in KvGroup::"local""#,
            r#"resource in KvNode::"dev/any/path""#,
        ] {
            passes(&rule(&format!(
                r#"@id("new-rule") forbid (principal, action == Action::"kv.read", {resource});"#
            )));
        }
        for (resource, says) in [
            (r#"KvStore::"dve""#, r#"the KV store "dve""#),
            (r#"KvNode::"dve/team""#, r#"the KV store "dve""#),
            (r#"KvGroup::"lokal""#, r#"the KV group "lokal""#),
            // A store is not a group and a group is not a store.
            (r#"KvStore::"local""#, r#"the KV store "local""#),
            (r#"KvGroup::"dev""#, r#"the KV group "dev""#),
        ] {
            for head in [
                "principal, action, resource in ",
                "principal, action, resource) when { resource in ",
            ] {
                let end = if head.ends_with("{ resource in ") {
                    " };"
                } else {
                    ");"
                };
                refused(
                    &rule(&format!(r#"@id("new-rule") forbid ({head}{resource}{end}"#)),
                    r#"Policy default: the rule "new-rule" names "#,
                    &format!("{says}, which no KvStore document declares"),
                );
            }
        }
        // A mint target is held to the same rule.
        let mint = |target: &str| {
            rule(&format!(
                r#"@id("new-rule") permit (principal is Workload, action == Action::"credential.mint", resource == MintTarget::"{target}");"#
            ))
        };
        passes(&mint("example-cache"));
        refused(
            &mint("example-cahce"),
            r#"Policy default: the rule "new-rule" names "#,
            r#"the target "example-cahce", which no InstallationMinterTarget document declares"#,
        );
        // The other way round: the store goes and the rules stay.
        let mut s = local();
        s.insert("kv-store".into(), BTreeMap::new());
        refused(
            &s,
            "Policy default: the rule \"kv-",
            "which no KvStore document declares",
        );
        s.insert("policy".into(), opaque_doc("// no rule names a store\n"));
        passes(&s);
    }

    // ---- ProgramTrust and ProgramKeys --------------------------------------------------------------------------------

    fn program_trust_with(f: impl FnOnce(&mut pb::ProgramTrust)) -> Set {
        with("ProgramTrust", SINGLETON_ID, f)
    }

    fn photos(f: impl FnOnce(&mut pb::ProgramKeys)) -> Set {
        with("ProgramKeys", "photos", f)
    }

    fn program_issuer(issuer: &str, cluster: &str) -> pb::ProgramIssuer {
        pb::ProgramIssuer {
            issuer: issuer.into(),
            cluster: cluster.into(),
            keys: vec![ec_trusted("k1")],
            ..pb::ProgramIssuer::default()
        }
    }

    fn identity(cluster: &str, namespace: &str, service_account: &str) -> pb::ProgramIdentity {
        pb::ProgramIdentity {
            cluster: cluster.into(),
            namespace: namespace.into(),
            service_account: service_account.into(),
            open: strings(&["root"]),
            ..pb::ProgramIdentity::default()
        }
    }

    /// The two kinds are optional together: without programs nothing is trusted, and trust alone serves nobody yet.
    #[test]
    fn an_installation_has_programs_or_none() {
        passes(&local());
        let mut s = local();
        without_programs(&mut s);
        passes(&s);
        let mut s = local();
        without_keys(&mut s);
        passes(&s);
        // Programs without the clusters they are on.
        let mut s = local();
        s.get_mut("program-trust").unwrap().clear();
        refused(&s, "ProgramKeys photos: ", "needs a ProgramTrust document");
        // Without a trust domain a workload has no name.
        let mut s = local();
        without_keys(&mut s);
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.trust_domain.clear();
        });
        refused(
            &s,
            "Boundary default: trust_domain: ",
            "required: the set has a ProgramTrust",
        );
        let mut s = local();
        let trust = s["program-trust"][SINGLETON_ID].clone();
        s.get_mut("program-trust")
            .unwrap()
            .insert("second".into(), trust);
        refused(&s, "ProgramTrust: ", "a singleton kind has one item");
    }

    #[test]
    fn a_cluster_of_programs_is_named_once_with_its_issuer_and_its_keys() {
        const A: &str = "https://a.example.com";
        const B: &str = "https://b.example.com";
        let of = |issuers: Vec<pb::ProgramIssuer>| {
            let mut s = program_trust_with(|t| t.issuers = issuers);
            without_keys(&mut s);
            s
        };
        passes(&of(vec![program_issuer(A, "a"), program_issuer(B, "b")]));
        let many = |n: usize| -> Vec<_> {
            (0..n)
                .map(|i| program_issuer(&format!("https://c{i}.example.com"), &format!("c{i}")))
                .collect()
        };
        passes(&of(many(64)));
        let keyed = |keys: Vec<pb::TrustedKey>| {
            vec![pb::ProgramIssuer {
                keys,
                ..program_issuer(A, "a")
            }]
        };
        let bits_1024 = pb::TrustedKey {
            n: RSA_N[..172].into(),
            ..rsa_key("k1")
        };
        let off_the_curve = pb::TrustedKey {
            y: ec_trusted("k1").x,
            ..ec_trusted("k1")
        };
        let for_encryption = pb::TrustedKey {
            r#use: "enc".into(),
            ..rsa_key("k1")
        };
        for (issuers, path, rule) in [
            (vec![], "issuers: ", "1 to 64"),
            (many(65), "issuers: ", "1 to 64"),
            (
                vec![program_issuer(A, "a"), program_issuer(A, "b")],
                "issuers[1].issuer: ",
                "the same issuer",
            ),
            (
                vec![program_issuer(A, "a"), program_issuer(B, "a")],
                "issuers[1].cluster: ",
                "the same cluster",
            ),
            (
                vec![program_issuer(A, "")],
                "issuers[0].cluster: ",
                "names its cluster",
            ),
            (
                vec![program_issuer(A, "..")],
                "issuers[0].cluster: ",
                "names its cluster",
            ),
            (
                vec![program_issuer("https://u:p@a.example.com", "a")],
                "issuers[0].issuer: ",
                "user information",
            ),
            (
                vec![program_issuer("http://a.example.com", "a")],
                "issuers[0].issuer: ",
                "must be https",
            ),
            (
                vec![program_issuer("https://sluis.dev.local.test", "a")],
                "issuers[0].issuer: ",
                "the boundary's own issuer",
            ),
            (
                keyed(vec![]),
                "issuers[0].keys: ",
                "the public keys of its issuer",
            ),
            (
                keyed((0..33).map(|i| ec_trusted(&format!("k{i}"))).collect()),
                "issuers[0].keys: ",
                "at most 32",
            ),
            (
                keyed(vec![ec_trusted("k1"), rsa_key("k1")]),
                "issuers[0].keys[1].kid: ",
                "the same kid",
            ),
            (keyed(vec![bits_1024]), "issuers[0].keys[0].n: ", "2048"),
            (
                keyed(vec![off_the_curve]),
                "issuers[0].keys[0].x: ",
                "not on the curve",
            ),
            (
                keyed(vec![for_encryption]),
                "issuers[0].keys[0].use: ",
                "use is sig",
            ),
        ] {
            refused(&of(issuers), &format!("ProgramTrust default: {path}"), rule);
        }
    }

    /// A token for the keys of a program opens no other door of sluis, and a token for another door is none for the keys.
    ///
    /// verifies: REQ-KEYS-322
    #[test]
    fn a_cluster_has_one_issuer_in_both_kinds_of_trust() {
        const A: &str = "https://a.example.com";
        const B: &str = "https://b.example.com";
        let both = |entry: pb::TrustedIssuer| {
            let mut s = with_trust(vec![entry]);
            without_keys(&mut s);
            edit(
                &mut s,
                "ProgramTrust",
                SINGLETON_ID,
                |t: &mut pb::ProgramTrust| {
                    t.issuers = vec![
                        program_issuer("https://z.example.com", "z"),
                        program_issuer(A, "a"),
                    ];
                },
            );
            s
        };
        passes(&both(cluster(A, "a")));
        passes(&both(cluster(B, "b")));
        for entry in [cluster(B, "a"), cluster(A, "b"), trusted(A, "")] {
            refused(
                &both(entry),
                "ProgramTrust default: issuers[1]: ",
                "an entry of ExchangeTrust has",
            );
        }
    }

    /// verifies: REQ-KEYS-321
    #[test]
    fn the_audience_of_programs_is_one_that_nothing_else_of_sluis_takes() {
        const FREE: &str = "https://keys.example.com";
        let audience = |a: &str| program_trust_with(|t| t.audience = a.into());
        for good in [FREE, "keys", "api://keys", &"a".repeat(512)] {
            passes(&audience(good));
        }
        for bad in ["", "a b", "k\u{e9}ys", "a\n", &"a".repeat(513)] {
            refused(
                &audience(bad),
                "ProgramTrust default: audience: ",
                "is 1 to 512 characters",
            );
        }
        let head = "ProgramTrust default: audience: ";
        refused(
            &audience("https://sluis.dev.local.test"),
            head,
            "is the boundary's own issuer",
        );
        // The services of sluis itself, also where no client of that name is declared.
        for own in OWN_AUDIENCES {
            let mut s = audience(own);
            s.get_mut("installation-client").unwrap().remove(own);
            refused(&s, head, "is an audience of sluis itself");
        }
        refused(&audience("sluis-cli"), head, "is the id of a client");
        let mut s = exchange(|c| c.resources = vec![resource("https://api.example.com/x")]);
        passes(&s);
        edit(
            &mut s,
            "ProgramTrust",
            SINGLETON_ID,
            |t: &mut pb::ProgramTrust| t.audience = "https://api.example.com/x".into(),
        );
        refused(&s, head, "is the URI of a client's resource");
        // Every entry of ExchangeTrust, whatever its proof kind, and each of its audiences.
        for entry in [
            cluster("https://a.example.com", "a"),
            trusted("https://ci.example.com", ""),
        ] {
            let mut entry = entry;
            entry.audiences = strings(&["sluis", FREE]);
            let mut s = with_trust(vec![trusted("https://first.example.com", ""), entry]);
            passes(&s);
            edit(
                &mut s,
                "ProgramTrust",
                SINGLETON_ID,
                |t: &mut pb::ProgramTrust| t.audience = FREE.into(),
            );
            refused(&s, head, "an entry of ExchangeTrust takes");
        }
    }

    #[test]
    fn a_program_has_a_short_name_and_keys_that_are_listed_once() {
        let named = |id: &str| {
            let mut s = local();
            let p = pb::ProgramKeys {
                keys: strings(&["root"]),
                ..pb::ProgramKeys::default()
            };
            s.get_mut("program-keys")
                .unwrap()
                .insert(id.to_owned(), p.encode_to_vec());
            s
        };
        let long = "a_-9".repeat(8);
        for good in ["music", "-a", "_", &long] {
            passes(&named(good));
            passes(&photos(|p| p.keys.push(good.into())));
        }
        for bad in ["-", "a.b", &"a".repeat(33)] {
            refused(
                &named(bad),
                &format!("ProgramKeys {bad}: "),
                "the name of a program is 1 to 32 characters",
            );
        }
        for bad in ["", "-", "Root", "a.b", "a b", &"a".repeat(33)] {
            refused(
                &photos(|p| p.keys.push(bad.into())),
                "ProgramKeys photos: keys[2]: ",
                "the name of a key is 1 to 32 characters",
            );
        }
        refused(
            &photos(|p| p.keys.push("root".into())),
            "ProgramKeys photos: keys[2]: ",
            "is listed twice",
        );
        passes(&photos(|p| p.keys.extend((0..62).map(|i| format!("k{i}")))));
        refused(
            &photos(|p| p.keys.extend((0..63).map(|i| format!("k{i}")))),
            "ProgramKeys photos: keys: ",
            "1 to 64 keys",
        );
        refused(
            &photos(|p| *p = pb::ProgramKeys::default()),
            "ProgramKeys photos: keys: ",
            "1 to 64 keys",
        );
        // A program whose keys nobody reaches.
        passes(&photos(|p| p.identities.clear()));
    }

    #[test]
    fn an_identity_is_one_that_can_exist_with_rights_to_keys_that_are_listed() {
        let first = |f: fn(&mut pb::ProgramIdentity)| photos(|p| f(&mut p.identities[0]));
        type Case = (fn(&mut pb::ProgramIdentity), &'static str, &'static str);
        let cases: [Case; 13] = [
            (
                |i| {
                    i.open.clear();
                    i.seal.clear();
                },
                ": ",
                "has no right",
            ),
            (
                |i| i.open.push("other".into()),
                ".open[2]: ",
                "is a key that keys does not list",
            ),
            (
                |i| i.seal.push("photos.root".into()),
                ".seal[0]: ",
                "is a key that keys does not list",
            ),
            (
                |i| i.open.push("root".into()),
                ".open[2]: ",
                "is listed twice",
            ),
            (
                |i| i.cluster = "away".into(),
                ".cluster: ",
                "a cluster that ProgramTrust does not name",
            ),
            (
                |i| i.cluster.clear(),
                ".cluster: ",
                "is not the name of a cluster",
            ),
            (
                |i| i.namespace.clear(),
                ".namespace: ",
                "is not a namespace",
            ),
            (
                |i| i.namespace = "Photos".into(),
                ".namespace: ",
                "is not a namespace",
            ),
            (
                |i| i.namespace = "a.b".into(),
                ".namespace: ",
                "is not a namespace",
            ),
            (
                |i| i.namespace = "a".repeat(64),
                ".namespace: ",
                "is not a namespace",
            ),
            (
                |i| i.service_account.clear(),
                ".service_account: ",
                "is not the name of a ServiceAccount",
            ),
            (
                |i| i.service_account = "photos_1".into(),
                ".service_account: ",
                "is not the name of a ServiceAccount",
            ),
            (
                |i| i.service_account = "..".into(),
                ".service_account: ",
                "is not the name of a ServiceAccount",
            ),
        ];
        for (f, path, rule) in cases {
            refused(
                &first(f),
                &format!("ProgramKeys photos: identities[0]{path}"),
                rule,
            );
        }
        passes(&first(|i| i.service_account = "photos.v2".into()));
        // The same name in another namespace, or on another cluster, is another identity.
        passes(&photos(|p| {
            p.identities.push(identity("home", "music", "photos"))
        }));
        let mut two = photos(|p| p.identities.push(identity("away", "photos", "photos")));
        edit(
            &mut two,
            "ProgramTrust",
            SINGLETON_ID,
            |t: &mut pb::ProgramTrust| {
                t.issuers
                    .push(program_issuer("https://away.example.com", "away"));
            },
        );
        passes(&two);
        refused(
            &photos(|p| {
                p.identities
                    .extend((0..63).map(|i| identity("home", "photos", &format!("a{i}"))));
            }),
            "ProgramKeys photos: identities: ",
            "at most 64",
        );
        // Twice in one program, and in two.
        refused(
            &photos(|p| p.identities.push(identity("home", "photos", "photos"))),
            "ProgramKeys photos: identities[2]: ",
            "listed twice",
        );
        let mut s = local();
        edit(&mut s, "ProgramKeys", "music", |p: &mut pb::ProgramKeys| {
            p.keys = strings(&["root"]);
            p.identities = vec![identity("home", "photos", "photos")];
        });
        refused(
            &s,
            "ProgramKeys photos: identities[0]: ",
            "the program \"music\" lists the same identity",
        );
    }

    /// verifies: REQ-KEYS-320
    #[test]
    fn a_rule_that_names_an_undeclared_program_or_key_refuses_the_set() {
        let rule = |resource: &str| {
            let mut s = local();
            let text = format!(
                "{}\n@id(\"new-rule\") forbid (principal, action == Action::\"program.open\", resource in {resource});\n",
                local!("policy.cedar")
            );
            s.insert("policy".into(), opaque_doc(&text));
            s
        };
        for good in [
            r#"Program::"photos""#,
            r#"ProgramKey::"photos.root""#,
            r#"ProgramKey::"photos.index""#,
        ] {
            passes(&rule(good));
        }
        for (bad, says) in [
            (r#"Program::"fotos""#, r#"the program "fotos""#),
            (r#"Program::"photos.root""#, r#"the program "photos.root""#),
            (
                r#"ProgramKey::"photos.rot""#,
                r#"the key of a program "photos.rot""#,
            ),
            (
                r#"ProgramKey::"fotos.root""#,
                r#"the key of a program "fotos.root""#,
            ),
            (r#"ProgramKey::"root""#, r#"the key of a program "root""#),
        ] {
            refused(
                &rule(bad),
                r#"Policy default: the rule "new-rule" names "#,
                &format!("{says}, which no ProgramKeys document declares"),
            );
        }
    }

    /// verifies: REQ-SEC-046
    #[test]
    fn a_rate_limit_is_within_the_bounds_the_release_builds_in() {
        passes(&with("RateBound", SINGLETON_ID, |r: &mut pb::RateBound| {
            r.token_client = limit(1, 1);
            r.recovery_address = limit(100_000, 3600);
        }));
        refused(
            &with("RateBound", SINGLETON_ID, |r: &mut pb::RateBound| {
                r.device_address = limit(0, 60);
            }),
            "RateBound default: device_address.limit: ",
            "must be between 1 and 100000",
        );
        for (l, head, rule) in [
            (
                limit(0, 60),
                "RateBound default: token_address.limit: ",
                "must be between 1 and 100000",
            ),
            (
                limit(100_001, 60),
                "RateBound default: token_address.limit: ",
                "must be between 1 and 100000",
            ),
            (
                limit(10, 3601),
                "RateBound default: token_address.window: ",
                "must be between 1 second and 1 hour",
            ),
            (
                limit(10, 0),
                "RateBound default: token_address.window: ",
                "must be above zero",
            ),
        ] {
            refused(
                &with("RateBound", SINGLETON_ID, |r: &mut pb::RateBound| {
                    r.token_address = l;
                }),
                head,
                rule,
            );
        }
    }

    #[test]
    fn the_device_verification_client_is_a_client_that_signs_people_in() {
        let set = |id: &str| {
            let id = id.to_owned();
            with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.device_verification_client = id;
            })
        };
        passes(&set("sluis-cli"));
        passes(&set(""));
        for id in ["nobody", "ci"] {
            refused(
                &set(id),
                "Boundary default: device_verification_client: ",
                "is not a client of the installation that signs people in",
            );
        }
        refused(
            &set(".."),
            "Boundary default: device_verification_client: ",
            "is not a client id",
        );
    }

    /// verifies: REQ-SUBJ-090
    #[test]
    fn the_console_client_is_a_public_client_on_one_host_of_its_own() {
        const HEAD: &str = "Boundary default: console_client: ";
        let set = |id: &str, f: &dyn Fn(&mut pb::InstallationClient)| {
            let mut s = other_client(f);
            edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.console_client = id.into();
            });
            s
        };
        let as_is = |_: &mut pb::InstallationClient| {};
        passes(&set("", &as_is));
        // As it is, another client has an address on its host.
        refused(
            &set("oidf-suite", &as_is),
            "InstallationClient oidf-confidential: redirects[0]: ",
            "is on the host of the console, which is for the console alone",
        );
        passes(&set("oidf-suite", &|c| {
            c.redirects = vec![
                "https://console.example.test/a".into(),
                "https://CONSOLE.example.test:8443/b".into(),
            ];
        }));
        refused(&set("..", &as_is), HEAD, "is not a client id");
        refused(
            &set("nobody", &as_is),
            HEAD,
            "is not a client of the installation that signs people in",
        );
        // A confidential client, an exchange client, and an agent.
        for id in ["example-app", "sessions"] {
            refused(
                &set(id, &as_is),
                HEAD,
                "is not a public client that signs people in",
            );
        }
        refused(
            &set("oidf-suite", &agent),
            HEAD,
            "is not a public client that signs people in",
        );
        refused(
            &set("oidf-suite", &|c| c.device_authorization = true),
            HEAD,
            "is a client with the device authorization grant",
        );
        for redirects in [
            vec!["https://a.example.test/", "https://b.example.test/"],
            vec!["https://a.example.test/", "http://127.0.0.1/"],
            vec!["http://127.0.0.1/"],
            vec![],
        ] {
            refused(
                &set("oidf-suite", &|c| {
                    c.redirects = redirects.iter().map(|r| (*r).to_owned()).collect();
                }),
                HEAD,
                "is a client whose redirects are not all on one https host",
            );
        }
        for own in [
            "https://sluis.dev.local.test/console",
            "https://Sluis.dev.local.test:8443/",
        ] {
            refused(
                &set("oidf-suite", &|c| c.redirects = vec![own.into()]),
                HEAD,
                "is a client on the host of the issuer",
            );
        }
        // A spelling that a browser reads as another host: a dot at the end, and an address in any form.
        for host in [
            "console.example.test.",
            "127.0.0.1",
            "[::1]",
            "0x7f000001",
            "2130706433",
            "a..example.test",
        ] {
            refused(
                &set("oidf-suite", &|c| {
                    c.redirects = vec![format!("https://{host}:8443/")];
                }),
                HEAD,
                "is a client whose host is not a name of ASCII letters",
            );
        }
    }

    /// The issuer's host in a spelling that is not the one that is compared: the console's client is on its `xn--` form or on
    /// the name without the dot, and would share the issuer's host.
    ///
    /// verifies: REQ-SUBJ-097
    #[test]
    fn a_console_needs_an_issuer_whose_host_can_be_compared() {
        for (issuer, console) in [
            (
                "https://b\u{fc}cher.example.test",
                "xn--bcher-kva.example.test",
            ),
            ("https://sluis.example.test.", "sluis.example.test"),
            ("https://Sluis.Example.Test.:8443/", "sluis.example.test"),
            // A full-width letter, which a browser reads as the plain one.
            ("https://\u{ff53}luis.example.test", "sluis.example.test"),
            ("https://%73luis.example.test", "sluis.example.test"),
        ] {
            let on = |client: &str| {
                let mut s = other_client(|c| c.redirects = vec![format!("https://{console}/")]);
                edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                    b.issuer = issuer.into();
                    b.console_client = client.into();
                });
                s
            };
            passes(&on(""));
            refused(
                &on("oidf-suite"),
                "Boundary default: console_client: ",
                "cannot be compared with the host of the issuer",
            );
        }
    }

    /// No other client has an address on the console's host, in any spelling that a client may use.
    ///
    /// verifies: REQ-SUBJ-097
    #[test]
    fn no_other_client_is_on_the_host_of_the_console() {
        const RULE: &str = "is on the host of the console";
        let set = |f: &dyn Fn(&mut pb::InstallationClient)| {
            let mut s = other_client(|c| {
                c.redirects = vec!["https://console.example.test/callback".into()];
                c.post_logout_redirects = vec!["https://console.example.test/".into()];
            });
            edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.console_client = "oidf-suite".into();
            });
            edit(&mut s, "InstallationClient", "example-app", f);
            s
        };
        passes(&set(&|_| ()));
        passes(&set(&|c| {
            c.redirects.push("https://a.console.example.test/".into());
        }));
        for url in [
            "https://console.example.test/other",
            "https://CONSOLE.example.test:8443/",
            "https://console.example.test.",
        ] {
            refused(
                &set(&|c| c.redirects = vec!["https://app.example.test/".into(), url.into()]),
                "InstallationClient example-app: redirects[1]: ",
                RULE,
            );
            refused(
                &set(&|c| c.post_logout_redirects = vec![url.into()]),
                "InstallationClient example-app: post_logout_redirects[0]: ",
                RULE,
            );
            refused(
                &set(&|c| c.backchannel_logout_uri = url.into()),
                "InstallationClient example-app: backchannel_logout_uri: ",
                RULE,
            );
            let mut s = set(&|_| ());
            edit(
                &mut s,
                "InstallationClient",
                "ci",
                |c: &mut pb::InstallationClient| {
                    c.id = "ci".into();
                    c.kind = "exchange".into();
                    c.requires = strings(&["dev:example-app:user"]);
                    c.resources = vec![resource("https://ci.example.test/"), resource(url)];
                },
            );
            refused(&s, "InstallationClient ci: resources[1].uri: ", RULE);
        }
        // Without a console the host is one like any other.
        let mut s = set(&|c| c.redirects.push("https://console.example.test/".into()));
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.console_client.clear();
        });
        passes(&s);
    }

    // ---- Policy and GrantVocabulary ----------------------------------------------------------------------------------

    #[test]
    fn a_policy_is_utf8_and_a_vocabulary_is_one_policy_reads() {
        let mut s = local();
        s.insert(
            "policy".into(),
            opaque_doc("permit (principal, action, resource);\n"),
        );
        passes(&s);
        s.get_mut("policy")
            .unwrap()
            .insert(SINGLETON_ID.into(), vec![0xff, 0xfe]);
        refused(&s, "Policy default: ", "not UTF-8");

        let mut s = local();
        s.insert("grant-vocabulary".into(), opaque_doc("not: a vocabulary\n"));
        refused(
            &s,
            "GrantVocabulary default: ",
            "is not a vocabulary policy reads",
        );
    }

    // ---- The rules of the set ----------------------------------------------------------------------------------------

    #[test]
    fn the_boundary_is_the_one_of_the_bootstrap_file() {
        let e = check("prod", &local()).unwrap_err();
        assert_eq!(
            e,
            "Boundary default: name: is not the boundary of the bootstrap file"
        );
        let mut s = local();
        s.get_mut("boundary").unwrap().clear();
        refused(&s, "Boundary: ", "the set has no Boundary");
    }

    #[test]
    fn a_declared_kind_has_items_and_is_one_store_has_rules_for() {
        // A declared kind whose document is empty is a kind that is not configured.
        let mut s = local();
        s.get_mut("upstream").unwrap().clear();
        refused(
            &s,
            "Upstream: ",
            "the Boundary declares the kind, and its document has no item",
        );
        let mut s = local();
        s.insert("policy".into(), opaque_doc(" \n"));
        refused(&s, "Policy: ", "the Boundary declares the kind");
        // Not declared, it may be empty, and a Policy that is not configured is not read.
        let mut s = local();
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.declared_kinds
                .retain(|k| k != "Upstream" && k != "Policy");
        });
        s.get_mut("upstream").unwrap().clear();
        s.insert("policy".into(), opaque_doc("{}"));
        passes(&s);
        // RateBound declared: its `{"default": {}}` passes, and an empty document does not.
        let mut s = local();
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.declared_kinds.push("RateBound".into());
        });
        passes(&s);
        s.get_mut("rate-bound").unwrap().clear();
        refused(&s, "RateBound: ", "the Boundary declares the kind");
        // A config kind store@ has no rules for.
        refused(
            &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.declared_kinds.push("Branding".into());
            }),
            "Boundary default: declared_kinds[11]: ",
            "is a kind store@ has no rules for",
        );
    }

    /// verifies: REQ-POLICY-013
    #[test]
    fn a_set_that_declares_no_grant_vocabulary_is_refused() {
        refused(
            &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.declared_kinds.retain(|k| k != "GrantVocabulary");
            }),
            "Boundary default: declared_kinds: ",
            "must declare GrantVocabulary",
        );
    }

    /// verifies: REQ-SEC-037
    #[test]
    fn plain_http_is_for_development_and_only_on_a_loopback_ip_literal() {
        // Development: the local upstream on 127.0.0.1 passes; one on a name does not.
        refused(
            &with("Upstream", "workforce", |u: &mut pb::Upstream| {
                u.issuer = "http://keycloak.local.test/realms/x".into();
            }),
            "Upstream workforce: issuer: ",
            "must be https, or http on a loopback IP literal",
        );
        refused(
            &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.issuer = "http://localhost:8443".into();
            }),
            "Boundary default: issuer: ",
            "must be https, or http on a loopback IP literal",
        );
        refused(
            &with(
                "ExchangeTrust",
                SINGLETON_ID,
                |t: &mut pb::ExchangeTrust| {
                    t.issuers = vec![trusted("http://ci.local.test", "")];
                },
            ),
            "ExchangeTrust default: issuers[0].issuer: ",
            "must be https, or http",
        );
        refused(
            &with(
                "ExchangeTrust",
                SINGLETON_ID,
                |t: &mut pb::ExchangeTrust| {
                    t.issuers = vec![trusted(
                        "https://ci.local.test",
                        "http://ci.local.test/keys",
                    )];
                },
            ),
            "ExchangeTrust default: issuers[0].jwks_uri: ",
            "must be https, or http",
        );

        // Staging: https everywhere, but the loopback redirect of a public native client.
        let mut s = local();
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.environment = "staging".into();
        });
        refused(
            &s,
            "Upstream workforce: issuer: ",
            "must be https outside development",
        );
        edit(&mut s, "Upstream", "workforce", |u: &mut pb::Upstream| {
            u.issuer = "https://idp.example.com".into();
        });
        passes(&s);
        edit(
            &mut s,
            "InstallationClient",
            "sluis-cli",
            |c: &mut pb::InstallationClient| {
                c.profile = "browser".into();
            },
        );
        refused(
            &s,
            "InstallationClient sluis-cli: redirects[0]: ",
            "must be https outside development",
        );
        let mut s = local();
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.environment = "production".into();
            b.issuer = "http://127.0.0.1".into();
        });
        refused(
            &s,
            "Boundary default: issuer: ",
            "must be https outside development",
        );
    }

    /// verifies: REQ-AUTHN-090
    #[test]
    fn a_post_logout_redirect_is_held_to_the_rules_of_a_redirect() {
        passes(&client(|c| {
            c.post_logout_redirects = strings(&[
                "https://app.local.test/bye",
                "http://127.0.0.1/bye",
                "http://[::1]:8080/bye",
            ]);
        }));
        for (bad, rule) in [
            (
                "http://app.local.test/bye",
                "must be https, or http on a loopback IP literal",
            ),
            (
                "http://localhost/bye",
                "must be https, or http on a loopback IP literal",
            ),
            (
                "https://app_x.local.test/bye",
                "the host must be an IP literal or a name",
            ),
            (
                "https://user@app.local.test/bye",
                "must not hold user information",
            ),
            ("app.local.test/bye", "must be an http or https URL"),
        ] {
            let e = refused(
                &client(|c| {
                    c.post_logout_redirects = strings(&["https://app.local.test/bye", bad]);
                }),
                "InstallationClient example-app: post_logout_redirects[1]: ",
                rule,
            );
            assert!(!e.contains("app.local.test"), "{e}");
        }
        refused(
            &exchange(|c| c.post_logout_redirects = strings(&["https://ci.example.com/bye"])),
            "InstallationClient ci: post_logout_redirects: ",
            "an exchange client signs no person in",
        );

        // Outside development plain http is for the loopback address of a public native client alone.
        let mut s = local();
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.environment = "staging".into();
        });
        edit(&mut s, "Upstream", "workforce", |u: &mut pb::Upstream| {
            u.issuer = "https://idp.example.com".into();
        });
        edit(
            &mut s,
            "InstallationClient",
            "sluis-cli",
            |c: &mut pb::InstallationClient| {
                c.post_logout_redirects = strings(&["http://127.0.0.1/bye"]);
            },
        );
        passes(&s);
        edit(
            &mut s,
            "InstallationClient",
            "example-app",
            |c: &mut pb::InstallationClient| {
                c.post_logout_redirects = strings(&["http://127.0.0.1/bye"]);
            },
        );
        refused(
            &s,
            "InstallationClient example-app: post_logout_redirects[0]: ",
            "must be https outside development",
        );
    }

    /// Where sluis posts a logout token (ADR 0060).
    #[test]
    fn a_back_channel_logout_address_is_https_or_loopback_in_development_alone() {
        for good in [
            "https://app.local.test/logout",
            "https://app.local.test:8443/logout?tenant=a",
            "http://127.0.0.1:8080/logout",
            "http://[::1]/logout",
        ] {
            passes(&client(|c| c.backchannel_logout_uri = good.into()));
        }
        for (bad, rule) in [
            (
                "http://app.local.test/logout",
                "must be https, or http on a loopback IP literal",
            ),
            (
                "http://localhost/logout",
                "must be https, or http on a loopback IP literal",
            ),
            (
                "https://user@app.local.test/logout",
                "must not hold user information",
            ),
            (
                "https://app.local.test/logout#f",
                "must not hold a fragment",
            ),
            ("app.local.test/logout", "must be an http or https URL"),
        ] {
            let e = refused(
                &client(|c| c.backchannel_logout_uri = bad.into()),
                "InstallationClient example-app: backchannel_logout_uri: ",
                rule,
            );
            assert!(!e.contains("app.local.test"), "{e}");
        }
        refused(
            &exchange(|c| c.backchannel_logout_uri = "https://ci.example.com/logout".into()),
            "InstallationClient ci: backchannel_logout_uri: ",
            "an exchange client signs no person in",
        );

        // Outside development it is https, for a native client too.
        let mut s = local();
        edit(&mut s, "Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.environment = "staging".into();
        });
        edit(&mut s, "Upstream", "workforce", |u: &mut pb::Upstream| {
            u.issuer = "https://idp.example.com".into();
        });
        edit(
            &mut s,
            "InstallationClient",
            "sluis-cli",
            |c: &mut pb::InstallationClient| {
                c.backchannel_logout_uri = "http://127.0.0.1/logout".into();
            },
        );
        refused(
            &s,
            "InstallationClient sluis-cli: backchannel_logout_uri: ",
            "must be https outside development",
        );
    }

    /// verifies: REQ-CLIENT-047, REQ-DATA-082
    #[test]
    fn a_client_that_wants_rs256_needs_the_key_plan_to_list_the_purpose() {
        let mut s = client(|c| c.signing_alg = "RS256".into());
        refused(
            &s,
            "InstallationClient example-app: signing_alg: ",
            "RS256 needs the KeyPlan to list the purpose token-signing-rs256",
        );
        // The purpose listed under another algorithm is no RS256 key either.
        let mut other = s.clone();
        edit(
            &mut other,
            "KeyPlan",
            SINGLETON_ID,
            |p: &mut pb::KeyPlan| {
                p.purposes.push(purpose("token-signing-rs256", "ES384"));
            },
        );
        refused(
            &other,
            "InstallationClient example-app: signing_alg: ",
            "RS256 needs the KeyPlan to list the purpose token-signing-rs256",
        );
        edit(&mut s, "KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
            p.purposes.push(purpose("token-signing-rs256", "RS256"));
        });
        passes(&s);
    }

    #[test]
    fn a_client_of_a_reserved_id_is_refused() {
        for id in RESERVED_CLIENT_IDS {
            let mut s = local();
            let mut c =
                pb::InstallationClient::decode_from_slice(&s["installation-client"]["example-app"])
                    .unwrap();
            c.id = id.into();
            s.get_mut("installation-client")
                .unwrap()
                .insert(id.into(), c.encode_to_vec());
            refused(
                &s,
                &format!("InstallationClient {id}: "),
                "a client id that the actors use for no client",
            );
        }
    }

    /// verifies: REQ-CLIENT-049, REQ-POLICY-010, REQ-DATA-082
    #[test]
    fn a_client_names_grants_and_things_the_vocabulary_declares() {
        refused(
            &client(|c| c.requires = strings(&["dev:example-app:user", "dev:billing:user"])),
            "InstallationClient example-app: requires[1]: ",
            "not a grant name the vocabulary declares",
        );
        refused(
            &client(|c| c.groups = strings(&["billing"])),
            "InstallationClient example-app: groups[0]: ",
            "not a thing the vocabulary declares",
        );
    }

    #[test]
    fn the_passkey_acr_is_listed_and_the_registration_client_signs_people_in() {
        refused(
            &with(
                "SignInMethods",
                SINGLETON_ID,
                |m: &mut pb::SignInMethods| {
                    m.passkey_acr = "urn:sluis:acr:other".into();
                },
            ),
            "SignInMethods default: passkey_acr: ",
            "is not in the Boundary's acr_values_supported",
        );
        // A public client signs people in, as the local confidential one does.
        passes(&with(
            "SignInMethods",
            SINGLETON_ID,
            |m: &mut pb::SignInMethods| {
                m.registration_client = "sluis-cli".into();
            },
        ));
        refused(
            &with(
                "SignInMethods",
                SINGLETON_ID,
                |m: &mut pb::SignInMethods| {
                    m.registration_client = "nobody".into();
                },
            ),
            "SignInMethods default: registration_client: ",
            "is not a client of the installation that signs people in",
        );
        let mut s = exchange(|_| {});
        edit(
            &mut s,
            "SignInMethods",
            SINGLETON_ID,
            |m: &mut pb::SignInMethods| {
                m.registration_client = "ci".into();
            },
        );
        refused(
            &s,
            "SignInMethods default: registration_client: ",
            "is not a client of the installation that signs people in",
        );
    }

    #[test]
    fn every_step_up_acr_of_the_policy_is_one_the_boundary_lists() {
        // The Boundary drops the acr that the local policy's step-up rule asks for.
        let e = refused(
            &with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
                b.acr_values_supported
                    .retain(|a| a != "urn:example:acr:mfa");
            }),
            "Policy default: ",
            "the acr_values of the @step_up number 1 is not in the Boundary's acr_values_supported",
        );
        assert!(!e.contains("urn:example"), "{e}");
        let rule = |acr: &str| {
            format!(
                "@id(\"extra\")\n@step_up(\"acr_values={acr} max_age=300\")\nforbid (principal is Person, action == Action::\"token.issue\", resource is Client);\n"
            )
        };
        let mut s = local();
        s.insert(
            "policy".into(),
            opaque_doc(&format!(
                "{}\n{}",
                local!("policy.cedar"),
                rule("urn:sluis:acr:unlisted")
            )),
        );
        refused(
            &s,
            "Policy default: ",
            "the acr_values of the @step_up number 2",
        );
        // A rule for a listed acr, and an unlisted one in a comment, pass: the comment is not an annotation.
        s.insert(
            "policy".into(),
            opaque_doc(&format!(
                "{}\n{}// {}",
                local!("policy.cedar"),
                rule("urn:sluis:acr:passkey"),
                rule("urn:sluis:acr:unlisted").replace('\n', " ")
            )),
        );
        passes(&s);
    }

    #[test]
    fn the_slot_map_of_the_key_plan_has_one_purpose_per_slot() {
        let e = refused(
            &with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
                let mut pin = purpose("pin-release", "ES384");
                pin.slot = "9a".into();
                p.purposes.push(pin);
            }),
            "KeyPlan default: card slot map: purposes[4].slot: ",
            "shared with",
        );
        assert!(!e.contains("9a"), "{e}");
        refused(
            &with("KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
                p.purposes.push(purpose("custom", "ES256"));
            }),
            "KeyPlan default: card slot map: purposes[4]: ",
            "no slot",
        );
    }

    /// verifies: REQ-PKI-058, REQ-PKI-059, REQ-DATA-082
    #[test]
    fn the_token_certificate_needs_the_intermediate_only_when_it_is_on() {
        let mut s = with("Boundary", SINGLETON_ID, |b: &mut pb::Boundary| {
            b.token_certificate = true;
        });
        refused(
            &s,
            "KeyPlan default: purposes: ",
            "the Boundary turns the token certificate on",
        );
        edit(&mut s, "KeyPlan", SINGLETON_ID, |p: &mut pb::KeyPlan| {
            p.purposes.push(purpose("x509-intermediate", "ES384"));
        });
        passes(&s);
        // Off, the intermediate is not needed (the local set has none).
        passes(&local());
    }

    fn a_target() -> pb::InstallationMinterTarget {
        let r2 = pb::R2Target {
            account: "0123456789abcdef0123456789abcdef".into(),
            bucket: "example-cache".into(),
            prefixes: vec!["linux/".into()],
            access: "read-write".into(),
            parent: "build-cache".into(),
            ..pb::R2Target::default()
        };
        pb::InstallationMinterTarget {
            r2: r2.into(),
            ..pb::InstallationMinterTarget::default()
        }
    }

    fn mint_secs(seconds: i64) -> PbDuration {
        PbDuration {
            seconds,
            ..PbDuration::default()
        }
    }

    fn said(r: F) -> Result<(), String> {
        r.map_err(|f| format!("{}: {}", f.path, f.rule))
    }

    #[test]
    fn a_target_names_one_bucket_and_one_parent_key() {
        let of = |id: &str, change: fn(&mut pb::InstallationMinterTarget)| {
            let mut t = a_target();
            change(&mut t);
            said(minter_target(id, &t))
        };
        assert_eq!(of("build-cache", |_| ()), Ok(()));
        for id in ["", "-a", "A", "a.b", "a/b", &"a".repeat(64)] {
            assert!(of(id, |_| ()).is_err(), "{id}");
        }
        let life = |s: i64| {
            let mut t = a_target();
            t.lifetime = mint_secs(s).into();
            said(minter_target("build-cache", &t))
        };
        assert_eq!((life(900), life(43_200)), (Ok(()), Ok(())));
        for s in [-1, 0, 899, 43_201] {
            assert!(life(s).unwrap_err().starts_with("lifetime: "), "{s}");
        }
        let r2 = |change: fn(&mut pb::R2Target)| {
            let mut t = a_target();
            let mut r = t.r2.as_option().cloned().unwrap();
            change(&mut r);
            t.r2 = r.into();
            said(minter_target("build-cache", &t))
        };
        type Change = fn(&mut pb::R2Target);
        for bad in [
            "/", "/linux/", "a//b/", "a//", ".", "./a", "a/..", "a/../b/",
        ] {
            let mut t = a_target();
            let mut r = t.r2.as_option().cloned().unwrap();
            r.prefixes = vec![bad.into()];
            t.r2 = r.into();
            assert!(
                said(minter_target("build-cache", &t))
                    .unwrap_err()
                    .starts_with("r2.prefixes[0]: has no empty part"),
                "{bad}"
            );
        }
        for (prefix, refused) in [
            ("users/a@example.com/", true),
            ("a@b.c", true),
            ("users/@example.com/x", true),
            ("users/a@example/", false),
            ("a@.com/", false),
            ("@b.cc", false),
            ("v1.2/", false),
        ] {
            let mut t = a_target();
            let mut r = t.r2.as_option().cloned().unwrap();
            r.prefixes = vec![prefix.into()];
            t.r2 = r.into();
            assert_eq!(
                said(minter_target("build-cache", &t)).is_err(),
                refused,
                "{prefix}"
            );
        }
        // A quote or a backslash is refused wherever it stands.
        for bad in ["a\"b/", "a\\b/", "\"", "\\"] {
            let mut t = a_target();
            let mut r = t.r2.as_option().cloned().unwrap();
            r.prefixes = vec![bad.into()];
            t.r2 = r.into();
            assert!(
                said(minter_target("build-cache", &t))
                    .unwrap_err()
                    .starts_with("r2.prefixes[0]: holds no \" and no \\"),
                "{bad}"
            );
        }
        // A target's prefix is a string prefix, so it need not end in "/", and dots inside a part are a name.
        for good in ["linux/amd", "a/..b/", ".cache/"] {
            let mut t = a_target();
            let mut r = t.r2.as_option().cloned().unwrap();
            r.prefixes = vec![good.into()];
            t.r2 = r.into();
            assert_eq!(said(minter_target("build-cache", &t)), Ok(()), "{good}");
        }
        let cases: [(&str, Change); 9] = [
            ("account", |r| {
                r.account = "ABCDEF6789abcdef0123456789abcdef".into()
            }),
            ("jurisdiction", |r| r.jurisdiction = "us".into()),
            ("bucket", |r| r.bucket = "a.b".into()),
            ("bucket", |r| r.bucket = "ab-".into()),
            ("prefixes[1]", |r| r.prefixes.push(String::new())),
            ("prefixes[1]", |r| r.prefixes.push("linux/".into())),
            ("prefixes[1]", |r| r.prefixes.push("a\n".into())),
            ("access", |r| r.access = "admin-read-write".into()),
            ("parent", |r| r.parent = "../x".into()),
        ];
        for (path, change) in cases {
            assert!(
                r2(change).unwrap_err().starts_with(&format!("r2.{path}: ")),
                "{path}"
            );
        }
        assert!(of("build-cache", |t| t.r2 = None.into()).is_err());
    }

    fn a_bound() -> pb::R2Bound {
        pb::R2Bound {
            account: "0123456789abcdef0123456789abcdef".into(),
            bucket: "example-cache".into(),
            prefixes: vec!["linux/".into()],
            access: "read-write".into(),
            parents: vec!["build-cache".into()],
            ..pb::R2Bound::default()
        }
    }

    #[test]
    fn the_limits_name_buckets_and_no_life_over_twelve_hours() {
        let of = |change: fn(&mut pb::R2Bound)| {
            let mut b = a_bound();
            change(&mut b);
            said(minter_bounds(&pb::MinterBounds {
                r2: vec![b],
                ..pb::MinterBounds::default()
            }))
        };
        assert_eq!(of(|_| ()), Ok(()));
        assert_eq!(of(|b| b.max_lifetime = mint_secs(43_200).into()), Ok(()));
        assert_eq!(of(|b| b.prefixes.clear()), Ok(()));
        for s in [899, 43_201] {
            let mut b = a_bound();
            b.max_lifetime = mint_secs(s).into();
            let m = pb::MinterBounds {
                r2: vec![b],
                ..pb::MinterBounds::default()
            };
            assert!(
                said(minter_bounds(&m))
                    .unwrap_err()
                    .starts_with("r2[0].max_lifetime: "),
                "{s}"
            );
        }
        type Change = fn(&mut pb::R2Bound);
        for (bad, rule) in [
            ("linux", "ends in /"),
            ("/linux/", "has no empty part"),
            ("linux//", "has no empty part"),
            ("linux/../", "has no empty part"),
            ("./", "has no empty part"),
            ("a\"b/", "holds no \" and no \\"),
            ("a\\b/", "holds no \" and no \\"),
        ] {
            let mut b = a_bound();
            b.prefixes = vec![bad.into()];
            let m = pb::MinterBounds {
                r2: vec![b],
                ..pb::MinterBounds::default()
            };
            assert!(
                said(minter_bounds(&m))
                    .unwrap_err()
                    .starts_with(&format!("r2[0].prefixes[0]: {rule}")),
                "{bad}"
            );
        }
        let parents: [(&str, Change); 3] = [
            ("parents", |b| b.parents.clear()),
            ("parents[1]", |b| b.parents.push("build-cache".into())),
            ("parents[0]", |b| b.parents = vec!["../x".into()]),
        ];
        for (path, change) in parents {
            let mut b = a_bound();
            change(&mut b);
            let m = pb::MinterBounds {
                r2: vec![b],
                ..pb::MinterBounds::default()
            };
            assert!(
                said(minter_bounds(&m))
                    .unwrap_err()
                    .starts_with(&format!("r2[0].{path}: ")),
                "{path}"
            );
        }
        assert!(of(|b| b.access = String::new()).is_err());
        assert!(of(|b| b.bucket = "a.b".into()).is_err());
        // No entry is a valid document that allows nothing.
        assert_eq!(said(minter_bounds(&pb::MinterBounds::default())), Ok(()));
    }

    // verifies: REQ-EXCH-049
    #[test]
    fn a_target_outside_the_limits_is_refused() {
        let id = "example-cache";
        let target = |change: fn(&mut pb::InstallationMinterTarget, &mut pb::R2Target)| {
            let mut s = local();
            edit(
                &mut s,
                "InstallationMinterTarget",
                id,
                |t: &mut pb::InstallationMinterTarget| {
                    let mut r = t.r2.as_option().cloned().unwrap();
                    change(t, &mut r);
                    t.r2 = r.into();
                },
            );
            s
        };
        let said = |s: &Set, rule: &str| {
            refused(s, "InstallationMinterTarget example-cache: ", rule);
        };
        passes(&local());
        // Less than the limits is within them.
        passes(&target(|_, r| r.access = "read".into()));
        // The parent key is one that the entry lists: another service's key is refused, a listed one is not.
        said(
            &target(|_, r| r.parent = "another-service".into()),
            "r2.parent: is not a parent key that MinterBounds lists",
        );
        let mut listed = target(|_, r| r.parent = "another-service".into());
        edit(
            &mut listed,
            "MinterBounds",
            SINGLETON_ID,
            |m: &mut pb::MinterBounds| m.r2[0].parents.push("another-service".into()),
        );
        passes(&listed);
        let mut without = local();
        edit(
            &mut without,
            "MinterBounds",
            SINGLETON_ID,
            |m: &mut pb::MinterBounds| m.r2[0].parents.clear(),
        );
        refused(
            &without,
            "MinterBounds default: ",
            "r2[0].parents: names at least one",
        );
        passes(&target(|_, r| r.prefixes = vec!["linux/amd64/".into()]));
        said(
            &target(|_, r| r.bucket = "another".into()),
            "r2.bucket: no entry of MinterBounds allows this bucket",
        );
        said(
            &target(|_, r| r.jurisdiction = "eu".into()),
            "r2.bucket: no entry of MinterBounds allows this bucket",
        );
        said(
            &target(|_, r| r.prefixes = vec!["linux/".into(), "lin".into()]),
            "r2.prefixes[1]: is outside the prefixes",
        );
        said(
            &target(|_, r| r.prefixes.clear()),
            "r2.prefixes: is required",
        );
        said(
            &target(|t, _| t.lifetime = mint_secs(3601).into()),
            "lifetime: is longer than MinterBounds allows",
        );
        let mut read_only = local();
        edit(
            &mut read_only,
            "MinterBounds",
            SINGLETON_ID,
            |m: &mut pb::MinterBounds| m.r2[0].access = "read".into(),
        );
        said(&read_only, "r2.access: MinterBounds allows read only");
        // A missing document allows nothing.
        let mut none = local();
        none.get_mut(segment("MinterBounds")).unwrap().clear();
        said(
            &none,
            "the set has no MinterBounds, so no target is allowed",
        );
    }
}

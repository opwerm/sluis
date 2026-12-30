//! The vectors in `tests/testdata/key/pair-wrap-vectors.json`, which the Go tests of key@'s package `wrap` read too. Half of the wraps in it are
//! made here and half there. Their keys are public test data.

use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;

use atoom_key_pair::Software;
use serde::{Deserialize, Serialize};

use super::*;
use crate::json::hex;
use crate::tests::Agree;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    note: String,
    form: String,
    keys: Vec<Key>,
    wraps: Vec<Wrap>,
    refused: Vec<Refusal>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    name: String,
    mlkem1024_seed: String,
    p384_private: String,
    public: String,
    label: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wrap {
    name: String,
    made_by: String,
    /// Of the archive alone, whose form needs no maker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    form: Option<String>,
    key: String,
    /// Of the others: the name of the pair that made the wrap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maker: Option<String>,
    boundary: String,
    tenant: String,
    purpose: String,
    generation: u32,
    recipient: String,
    binding: String,
    enc: String,
    wrapped: String,
    data_key: String,
}

/// A wrap of the file with something changed: what the case does not say is the wrap's.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Refusal {
    name: String,
    wrap: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maker: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    boundary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    purpose: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wrapped: Option<String>,
    want: String,
    agreements: usize,
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/testdata/key/pair-wrap-vectors.json")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "{s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

impl Vectors {
    fn load() -> Self {
        let v: Self = serde_json::from_slice(&std::fs::read(path()).unwrap()).unwrap();
        assert_eq!(v.form, DATA_KEY_FORM);
        v
    }

    fn key(&self, name: &str) -> &Key {
        self.keys.iter().find(|k| k.name == name).unwrap()
    }

    fn wrap(&self, name: &str) -> &Wrap {
        self.wraps.iter().find(|w| w.name == name).unwrap()
    }

    fn maker(&self, w: &Wrap) -> &Key {
        self.key(w.maker.as_deref().unwrap())
    }
}

/// The pair of `k` with its P-384 half behind `agree`.
fn behind<A>(k: &Key, agree: A) -> PairKey<A>
where
    A: Fn(&[u8; P384_SIZE]) -> std::result::Result<Zeroizing<Vec<u8>>, AgreeError>,
{
    let seed = unhex(&k.mlkem1024_seed).try_into().unwrap();
    PairKey::new(&seed, &k.software().public_key(), agree).unwrap()
}

impl Key {
    fn software(&self) -> Software {
        Software::new(&unhex(&self.p384_private).try_into().unwrap()).unwrap()
    }

    fn recipient(&self) -> PairRecipient {
        PairRecipient::from_bytes(&unhex(&self.public)).unwrap()
    }

    /// The pair with its P-384 half in software, and the count of the agreements that it was asked for.
    fn private(&self) -> (PairKey<Agree>, Rc<Cell<usize>>) {
        let (half, asked) = (self.software(), Rc::new(Cell::new(0)));
        let count = Rc::clone(&asked);
        let agree: Agree = Box::new(move |peer| {
            count.set(count.get() + 1);
            half.agree(peer)
        });
        (behind(self, agree), asked)
    }
}

impl Wrap {
    fn context(&self) -> WrapContext<'_> {
        WrapContext {
            boundary: &self.boundary,
            tenant: &self.tenant,
            purpose: &self.purpose,
            generation: self.generation,
            recipient: &self.recipient,
        }
    }
}

impl Refusal {
    fn of(&self, wrap: &Wrap) -> Wrap {
        let or = |mine: &Option<String>, its: &str| mine.clone().unwrap_or_else(|| its.to_owned());
        Wrap {
            key: or(&self.key, &wrap.key),
            maker: self.maker.clone().or_else(|| wrap.maker.clone()),
            boundary: or(&self.boundary, &wrap.boundary),
            tenant: or(&self.tenant, &wrap.tenant),
            purpose: or(&self.purpose, &wrap.purpose),
            generation: self.generation.unwrap_or(wrap.generation),
            recipient: or(&self.recipient, &wrap.recipient),
            enc: or(&self.enc, &wrap.enc),
            wrapped: or(&self.wrapped, &wrap.wrapped),
            ..wrap.clone()
        }
    }
}

#[test]
fn every_wrap_of_the_vectors_opens_and_is_bound_to_the_octets_of_the_file() {
    let v = Vectors::load();
    for k in &v.keys {
        let to = k.recipient();
        assert_eq!(to.label(), k.label, "{}", k.name);
        assert!(is_label(to.label()));
        let own = k.private().0;
        assert_eq!(own.public().as_bytes().as_slice(), unhex(&k.public));
    }
    for w in &v.wraps {
        let k = v.key(&w.key);
        let (own, asked) = k.private();
        let c = w.context();
        assert_eq!(hex(&binding(LABELS.wrap, &c).unwrap()), w.binding);
        let (enc, wrapped) = (unhex(&w.enc), unhex(&w.wrapped));
        if w.maker.is_none() {
            assert_eq!(w.form.as_deref(), Some(PAIR_METHOD), "{}", w.name);
            let key = own.open(&unhex(&w.binding), &enc, &wrapped).unwrap();
            assert_eq!(hex(&key), w.data_key, "{}", w.name);
            continue;
        }
        let maker = v.maker(w).recipient();
        let key = open_data_key_with_pair(&own, &maker, &enc, &wrapped, &c).unwrap();
        assert_eq!(hex(key.as_bytes()), w.data_key, "{}", w.name);
        assert_eq!(asked.get(), 2, "{}", w.name);

        // A new wrap of the same key is another one, and is bound to the same octets.
        let (theirs, sealed) = v.maker(w).private();
        let made = wrap_data_key_for_pair(&theirs, &k.recipient(), &key, &c).unwrap();
        assert_eq!((made.enc.len(), made.wrapped.len()), (1665, 48));
        assert_ne!(hex(&made.enc), w.enc);
        assert_eq!(sealed.get(), 1, "{}", w.name);
        let again = own.open_from(
            theirs.public(),
            &unhex(&w.binding),
            &made.enc,
            &made.wrapped,
        );
        assert_eq!(hex(&again.unwrap()), w.data_key, "{}", w.name);
    }
    let by = |who| v.wraps.iter().filter(|w| w.made_by == who).count();
    assert_eq!((by("go"), by("rust"), v.wraps.len()), (2, 2, 4));
}

#[test]
fn every_refused_case_of_the_vectors_is_refused_for_its_reason_and_at_its_place() {
    let v = Vectors::load();
    assert!(v.refused.len() >= 30, "{} cases", v.refused.len());
    for r in &v.refused {
        let w = r.of(v.wrap(&r.wrap));
        let (own, asked) = v.key(&w.key).private();
        let maker = v.maker(&w).recipient();
        let (enc, wrapped) = (unhex(&w.enc), unhex(&w.wrapped));
        let got = open_data_key_with_pair(&own, &maker, &enc, &wrapped, &w.context());
        assert_eq!(got.unwrap_err().code(), r.want, "{}", r.name);
        assert_eq!(asked.get(), r.agreements, "{}", r.name);
    }
}

/// The wrap of an archive key has the context of an archive, and a form that needs no maker.
#[test]
fn the_archive_key_of_the_vectors_opens_as_the_stanza_of_an_archive() {
    let v = Vectors::load();
    let w = v.wrap("archive");
    let k = v.key(&w.key);
    let (own, asked) = k.private();
    let stanza = |enc: &str, wrapped: &str| {
        Stanza::new(PAIR_METHOD, &w.recipient, unhex(enc), unhex(wrapped)).unwrap()
    };
    let good = stanza(&w.enc, &w.wrapped);
    let key = open_pair(&LABELS, &good, &w.boundary, &own).unwrap();
    assert_eq!(hex(key.as_bytes()), w.data_key);
    assert_eq!(asked.get(), 1);

    let to = k.recipient();
    assert!(to.is_recipient_of(&good));
    let made = to.wrap(&LABELS, &key, &w.boundary).unwrap();
    assert!(to.is_recipient_of(&made) && made != good);
    let again = open_pair(&LABELS, &made, &w.boundary, &own).unwrap();
    assert_eq!(again.as_bytes(), key.as_bytes());

    // Another boundary or other labels, and the wrap of a data key.
    let refused = |labels: &Labels, stanza: &Stanza, boundary: &str| {
        open_pair(labels, stanza, boundary, &own)
            .unwrap_err()
            .code()
    };
    assert_eq!(refused(&LABELS, &good, "stage"), "unwrap");
    let labels = Labels {
        wrap: "example-wrap-v1",
        ..LABELS
    };
    assert_eq!(refused(&labels, &good, &w.boundary), "unwrap");
    let labels = Labels {
        purpose: "data",
        ..LABELS
    };
    assert_eq!(refused(&labels, &good, &w.boundary), "unwrap");
    let tenant = v.wrap("tenant");
    let data = stanza(&tenant.enc, &tenant.wrapped);
    assert_eq!(refused(&LABELS, &data, &w.boundary), "unwrap");

    // Of another pair or another method: the P-384 half is not asked.
    asked.set(0);
    let other = v
        .keys
        .iter()
        .find(|o| o.name != k.name)
        .unwrap()
        .recipient();
    let theirs = other.wrap(&LABELS, &key, &w.boundary).unwrap();
    assert!(!to.is_recipient_of(&theirs));
    assert_eq!(refused(&LABELS, &theirs, &w.boundary), "recipient");
    // The same octets under the name of a later form, which the format takes for an unknown method.
    let later = Stanza::new(
        "atoom-key-pair-v2",
        &w.recipient,
        unhex(&w.enc),
        unhex(&w.wrapped),
    )
    .unwrap();
    assert!(!to.is_recipient_of(&later));
    assert_eq!(refused(&LABELS, &later, &w.boundary), "unwrap");
    assert_eq!(asked.get(), 0);
}

/// The thumbprint, the lengths of the point and of the wrapped key of the form for a P-384 key alone.
#[test]
fn a_stanza_for_a_pair_does_not_take_the_parts_of_the_older_form() {
    let label = Vectors::load().wrap("archive").recipient.clone();
    let thumbprint = "A".repeat(43);
    for (recipient, enc, wrapped) in [
        (&thumbprint, 1665, 48),
        (&label, 97, 48),
        (&label, 1665, 40),
        (&label, 97, 40),
    ] {
        let got = Stanza::new(PAIR_METHOD, recipient, vec![4; enc], vec![1; wrapped]);
        assert_eq!(got.unwrap_err().code(), "header", "{recipient}, {enc}");
    }
}

#[test]
fn a_failed_agreement_is_no_wrap_that_does_not_open() {
    let v = Vectors::load();
    let w = v.wrap("tenant");
    let k = v.key(&w.key);
    let (enc, wrapped) = (unhex(&w.enc), unhex(&w.wrapped));
    let maker = v.maker(w).recipient();
    let silent = behind(k, |_| Err("the card was not touched".into()));
    let e = open_data_key_with_pair(&silent, &maker, &enc, &wrapped, &w.context()).unwrap_err();
    assert_eq!(e.code(), "agree");
    assert!(e.to_string().ends_with("the card was not touched"), "{e}");
    let short = behind(k, |_| Ok(Zeroizing::new(vec![0x5a; 47])));
    let e = open_data_key_with_pair(&short, &maker, &enc, &wrapped, &w.context()).unwrap_err();
    assert_eq!(e.code(), "agree");
    assert!(!format!("{e} {e:?}").contains("90"), "{e:?}");

    // The maker's half can fail too, and nothing is made then.
    let key = DataKey::from_bytes(Zeroizing::new([7; KEY]));
    let e = wrap_data_key_for_pair(&silent, &k.recipient(), &key, &w.context()).unwrap_err();
    assert_eq!(e.code(), "agree");
}

#[test]
fn what_no_reader_opens_is_not_wrapped() {
    let v = Vectors::load();
    let w = v.wrap("tenant");
    let k = v.key(&w.key);
    let to = k.recipient();
    let key = DataKey::from_bytes(Zeroizing::new([7; KEY]));
    let (maker, sealed) = v.maker(w).private();
    let by = v.maker(w).recipient();
    let code = |to: &PairRecipient, c: &WrapContext<'_>| {
        let made = wrap_data_key_for_pair(&maker, to, &key, c);
        assert_eq!(sealed.get(), 0);
        made.unwrap_err().code()
    };
    let c = w.context();
    let other = v.keys.iter().find(|o| o.name != k.name).unwrap();
    assert_eq!(code(&other.recipient(), &c), "recipient");
    let long = "a".repeat(usize::from(u16::MAX) + 1);
    for c in [
        WrapContext {
            boundary: &long,
            ..c
        },
        WrapContext { tenant: &long, ..c },
        WrapContext {
            purpose: &long,
            ..c
        },
    ] {
        assert_eq!(code(&to, &c), "crypto");
        let (own, asked) = k.private();
        let (enc, wrapped) = (unhex(&w.enc), unhex(&w.wrapped));
        let got = open_data_key_with_pair(&own, &by, &enc, &wrapped, &c);
        assert_eq!((got.unwrap_err().code(), asked.get()), ("crypto", 0));
    }
    // A key of the boundary is one with no tenant, in either spelling.
    let none = WrapContext { tenant: "", ..c };
    let none = wrap_data_key_for_pair(&maker, &to, &key, &none).unwrap();
    let dash = WrapContext { tenant: "-", ..c };
    let own = k.private().0;
    let opened = open_data_key_with_pair(&own, &by, &none.enc, &none.wrapped, &dash).unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
}

#[test]
fn a_recipient_is_both_public_halves() {
    let v = Vectors::load();
    let good = unhex(&v.keys[0].public);
    PairRecipient::from_bytes(&good).unwrap();
    let mut off_the_curve = good.clone();
    off_the_curve[1664] ^= 1;
    let mut not_reduced = good.clone();
    not_reduced[..3].fill(0xff);
    for bad in [
        &good[..1664],
        &good[1568..],
        &good[..1568],
        &[good.clone(), vec![0]].concat(),
        &off_the_curve,
        &not_reduced,
        &[],
    ] {
        let e = PairRecipient::from_bytes(bad).unwrap_err();
        assert_eq!(e.code(), "header", "{} octets", bad.len());
    }
}

#[test]
fn a_label_has_one_spelling() {
    let good = Vectors::load().keys[0].label.clone();
    assert!(is_label(&good));
    for bad in [
        String::new(),
        good[1..].to_owned(),
        format!("{good}a"),
        good.to_uppercase(),
        good.replacen(|_| true, "1", 1),
        good.replacen(|_| true, "=", 1),
        format!("{}b", &good[..51]),
        format!("{}é", &good[..50]),
    ] {
        assert!(!is_label(&bad), "{bad}");
    }
}

#[test]
fn nothing_prints_a_key() {
    let v = Vectors::load();
    let w = v.wrap("tenant");
    let (own, _) = v.key(&w.key).private();
    let maker = v.maker(w).recipient();
    let (enc, wrapped) = (unhex(&w.enc), unhex(&w.wrapped));
    let key = open_data_key_with_pair(&own, &maker, &enc, &wrapped, &w.context()).unwrap();
    assert_eq!(format!("{key:?}"), "DataKey(..)");
    assert_eq!(format!("{own:?}"), format!("Private({})", w.recipient));
}

/// Writes the two wraps that Rust makes. Their random parts differ each time, so it is run by hand, after the Go half of the file
/// (`go test -tags sluis_test ./actors/key/internal/wrap -run TestTheVectorsForAPair -update`).
#[test]
#[ignore = "writes a file of the vectors"]
fn write_the_pair_wraps_of_the_vectors() {
    let mut v = Vectors::load();
    v.wraps.retain(|w| w.made_by != "rust");
    let own = "own";
    let to = v.key(own).recipient();
    // The first is a wrap that a pair made for itself.
    for (name, by, tenant, purpose, generation, first) in [
        ("boundary", own, "-", "chain", 7, 0x80),
        ("kv-store", "maker", "team", "secret", 202_612, 0xe0),
    ] {
        let context = WrapContext {
            boundary: "prod",
            tenant,
            purpose,
            generation,
            recipient: to.label(),
        };
        let key = std::array::from_fn(|i| first + u8::try_from(i).unwrap());
        let key = DataKey::from_bytes(Zeroizing::new(key));
        let maker = v.key(by).private().0;
        let made = wrap_data_key_for_pair(&maker, &to, &key, &context).unwrap();
        v.wraps.push(Wrap {
            name: name.into(),
            made_by: "rust".into(),
            form: None,
            key: own.into(),
            maker: Some(by.into()),
            boundary: context.boundary.into(),
            tenant: tenant.into(),
            purpose: purpose.into(),
            generation,
            recipient: to.label().into(),
            binding: hex(&binding(LABELS.wrap, &context).unwrap()),
            enc: hex(&made.enc),
            wrapped: hex(&made.wrapped),
            data_key: hex(key.as_bytes()),
        });
    }
    let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
    std::fs::write(path(), text).unwrap();
}

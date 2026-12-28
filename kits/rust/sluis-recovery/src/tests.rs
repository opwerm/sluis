#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure

use std::path::PathBuf;

use aws_lc_rs::digest::{SHA256, digest};
use base64::engine::general_purpose::STANDARD;

use super::*;

/// The least work factor of the tests that make their own files, where scrypt takes 4 KiB.
const LOW: u32 = 1;
const PASSPHRASE: &str = "throw-away passphrase";
const CONTENT: &[u8] = b"what a passphrase protects";

fn testdata(path: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../tests/testdata/key");
    std::fs::read(root.join(path)).unwrap()
}

fn never() -> Result<Zeroizing<Vec<u8>>, Error> {
    panic!("the passphrase was asked for")
}

fn answer(passphrase: impl AsRef<[u8]>) -> impl FnOnce() -> Result<Zeroizing<Vec<u8>>, Error> {
    let passphrase = Zeroizing::new(passphrase.as_ref().to_vec());
    move || Ok(passphrase)
}

/// The parts of a file, so that a test can write a wrong one with a right MAC.
#[derive(Clone)]
struct Parts {
    version: String,
    /// The lines between the version and the MAC. `WRAPPED` stands for the wrapped file key.
    stanzas: String,
    salt: [u8; SALT],
    factor: u32,
    /// The greatest factor that gets a wrap that opens. Above it the test asks only whether the cost is accepted.
    sealed_up_to: u32,
    content: Vec<u8>,
}

impl Parts {
    fn new() -> Self {
        Self {
            version: "age-encryption.org/v1\n".into(),
            stanzas: "-> scrypt SALT FACTOR\nWRAPPED\n".into(),
            salt: [7; SALT],
            factor: LOW,
            sealed_up_to: 20,
            content: CONTENT.to_vec(),
        }
    }

    fn with(change: impl FnOnce(&mut Self)) -> Vec<u8> {
        let mut parts = Self::new();
        change(&mut parts);
        parts.file()
    }

    fn stanzas(text: &str) -> Vec<u8> {
        Self::with(|p| p.stanzas = text.into())
    }

    /// The file of the parts, closed as the format says.
    fn file(&self) -> Vec<u8> {
        let file_key = Zeroizing::new([3; FILE_KEY]);
        let mut salt = SCRYPT_LABEL.to_vec();
        salt.extend(self.salt);
        // A factor that is refused before it is used needs no wrap that opens.
        let wrapped = match Cost::of(self.factor).filter(|_| self.factor <= self.sealed_up_to) {
            Some(cost) => {
                let salt = salt.as_slice().try_into().unwrap();
                let key = scrypt::derive(PASSPHRASE.as_bytes(), salt, cost).unwrap();
                let key = UnboundKey::new(&CHACHA20_POLY1305, &key[..]).unwrap();
                seal(key, 0, &file_key[..])
            }
            None => vec![0; WRAPPED],
        };
        let b64 = |octets: &[u8]| STANDARD_NO_PAD.encode(octets);
        let stanzas = self
            .stanzas
            .replace("SALT", &b64(&self.salt))
            .replace("FACTOR", &self.factor.to_string())
            .replace("WRAPPED", &b64(&wrapped));
        let mut file = format!("{}{stanzas}---", self.version).into_bytes();
        let key: hmac::Key = derived(&file_key, b"", b"header", hmac::HMAC_SHA256).unwrap();
        let mac = b64(hmac::sign(&key, &file).as_ref());
        file.extend(format!(" {mac}\n").into_bytes());
        let nonce = [5; NONCE];
        file.extend(nonce);
        let key: UnboundKey = derived(&file_key, &nonce, b"payload", &CHACHA20_POLY1305).unwrap();
        file.extend(seal(key, 1, &self.content));
        file
    }
}

fn seal(key: UnboundKey, last: u8, plain: &[u8]) -> Vec<u8> {
    let mut nonce = [0; 12];
    nonce[11] = last;
    let mut sealed = plain.to_vec();
    LessSafeKey::new(key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut sealed,
        )
        .unwrap();
    sealed
}

/// Opens a file of the tests with their passphrase.
fn opened(file: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    open_from(file, LOW, || None, answer(PASSPHRASE))
}

/// The refusal of a file before the passphrase is asked for.
#[track_caller]
fn refused(file: &[u8]) -> Error {
    open_from(file, LOW, || None, never).unwrap_err()
}

/// ritueel's two vector sets, through the public function: the work factor is 18, so this takes 256 MiB.
///
/// verifies: REQ-BACKUP-096
#[test]
fn the_files_of_ritueel_open_to_their_contents() {
    let manifest: serde_json::Value =
        serde_json::from_slice(&testdata("recovery-pair/manifest.json")).unwrap();
    let passphrase = manifest["passphrase"].as_str().unwrap();
    for (file, content) in [
        ("pair.age.b64", "content.json"),
        ("pair-leading-zero.age.b64", "content-leading-zero.json"),
    ] {
        let file = STANDARD
            .decode(testdata(&format!("recovery-pair/{file}")).trim_ascii())
            .unwrap();
        let got = open(&file, answer(passphrase)).unwrap();
        assert_eq!(*got, testdata(&format!("recovery-pair/{content}")));
    }
}

/// A public test file of age: its keys and values, and the file itself.
struct Case {
    name: String,
    keys: Vec<(String, String)>,
    file: Vec<u8>,
}

impl Case {
    fn get(&self, key: &str) -> Option<&str> {
        self.keys
            .iter()
            .find_map(|(k, v)| (k == key).then_some(v.as_str()))
    }

    fn all() -> Vec<Self> {
        let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../tests/testdata/key/age/testdata");
        let mut cases: Vec<Self> = std::fs::read_dir(folder)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let octets = std::fs::read(&path).unwrap();
                let end = octets.windows(2).position(|w| w == b"\n\n").unwrap();
                let keys = std::str::from_utf8(&octets[..end])
                    .unwrap()
                    .lines()
                    .map(|l| l.split_once(": ").unwrap())
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect();
                Self {
                    name: path.file_name().unwrap().to_str().unwrap().to_owned(),
                    keys,
                    file: octets[end + 2..].to_vec(),
                }
            })
            .collect();
        // Those whose recipient is an X25519 key are in one file, without that key.
        let others: serde_json::Value =
            serde_json::from_slice(&testdata("age/other-recipients.json")).unwrap();
        for case in others["cases"].as_array().unwrap() {
            let member = |name: &str| case[name].as_str().unwrap().to_owned();
            let file_key = others["file_key"].as_str().unwrap().to_owned();
            cases.push(Self {
                name: member("name"),
                keys: vec![
                    ("expect".into(), member("expect")),
                    ("file key".into(), file_key),
                ],
                file: STANDARD.decode(member("file")).unwrap(),
            });
        }
        cases.sort_by(|a, b| a.name.cmp(&b.name));
        cases
    }

    /// Opens the file as far as it goes. The passphrases of the cases are shorter than one that [`open`] takes.
    fn open(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        Sealed::read(&self.file, LOW)?.open(self.get("passphrase").unwrap_or_default().as_bytes())
    }

    /// Opens what stands after the stanzas with the file key that the case gives, for the cases whose stanza is of another recipient.
    fn open_with_its_file_key(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let hex = self.get("file key").unwrap();
        let mut file_key = Zeroizing::new([0; FILE_KEY]);
        for (i, octet) in file_key.iter_mut().enumerate() {
            *octet = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        let start = self
            .file
            .windows(4)
            .position(|w| w == b"\n---")
            .ok_or(Error::MacLine)?
            + 1;
        let (mac, after) = mac_line(&self.file[start..]).ok_or(Error::MacLine)?;
        check_header(&file_key, &self.file[..start + MAC_MARK.len()], &mac)?;
        Payload::read(after)?.open(&file_key)
    }
}

/// What each public test file of age gives here.
///
/// verifies: REQ-BACKUP-097
#[test]
fn the_public_test_files_of_age_open_or_are_refused_as_they_say() {
    use Error::{
        Arguments, Armoured, ContentDamaged, CutShort, Empty, HeaderDamaged, MacLine, NotOpened,
        Recipient, Recipients, Salt, TooCostly, Version, WorkFactor, WrappedKey,
    };

    // The file as it is.
    let whole = [
        ("armor_scrypt", Some(Armoured)), // age opens it, and it is not of the form that is read here
        ("empty", Some(Version)),
        ("header_crlf", Some(Version)),
        ("scrypt", None),
        ("scrypt_and_x25519", Some(Recipient)), // X25519 is the first of the two
        ("scrypt_bad_tag", Some(NotOpened)),
        ("scrypt_double", Some(Recipients)),
        ("scrypt_extra_argument", Some(Arguments)),
        ("scrypt_long_file_key", Some(WrappedKey)),
        ("scrypt_no_match", Some(NotOpened)),
        ("scrypt_not_canonical_body", Some(WrappedKey)),
        ("scrypt_not_canonical_salt", Some(Salt)),
        ("scrypt_salt_long", Some(Salt)),
        ("scrypt_salt_missing", Some(Arguments)),
        ("scrypt_salt_short", Some(Salt)),
        ("scrypt_uppercase", Some(Recipient)),
        ("scrypt_work_factor_23", Some(TooCostly)),
        ("scrypt_work_factor_hex", Some(WorkFactor)),
        ("scrypt_work_factor_leading_garbage", Some(WorkFactor)),
        ("scrypt_work_factor_leading_plus", Some(WorkFactor)),
        ("scrypt_work_factor_leading_zero_decimal", Some(WorkFactor)),
        ("scrypt_work_factor_leading_zero_octal", Some(WorkFactor)),
        ("scrypt_work_factor_missing", Some(Arguments)),
        ("scrypt_work_factor_negative", Some(WorkFactor)),
        ("scrypt_work_factor_overflow", Some(TooCostly)),
        ("scrypt_work_factor_trailing_garbage", Some(WorkFactor)),
        ("scrypt_work_factor_wrong", Some(NotOpened)),
        ("scrypt_work_factor_zero", Some(WorkFactor)),
        ("version_unsupported", Some(Version)),
    ];
    // The stanza is of another recipient, so the file is refused for that, and the rest is opened with the file key of the case.
    let rest = [
        ("hmac_bad", HeaderDamaged),
        ("hmac_extra_space", MacLine),
        ("hmac_garbage", MacLine),
        ("hmac_missing", MacLine),
        ("hmac_no_space", MacLine),
        ("hmac_not_canonical", MacLine),
        ("hmac_trailing_space", MacLine),
        ("hmac_truncated", MacLine),
        ("stream_bad_tag", ContentDamaged),
        ("stream_empty_payload", Empty), // age opens it to nothing, and an empty content is refused here
        ("stream_missing_tag", CutShort),
        ("stream_no_chunks", CutShort),
        ("stream_no_final", ContentDamaged),
        ("stream_no_nonce", CutShort),
        ("stream_short_chunk", CutShort),
        ("stream_short_nonce", CutShort),
        ("stream_two_final_chunks_short", ContentDamaged),
    ];

    let cases = Case::all();
    assert_eq!(cases.len(), whole.len() + rest.len());
    for case in cases {
        let name = case.name.as_str();
        if let Some((_, why)) = whole.iter().find(|(n, _)| *n == name) {
            match (case.open(), why) {
                (Ok(content), None) => {
                    assert_eq!(case.get("expect"), Some("success"), "{name}");
                    let hash: String = digest(&SHA256, &content)
                        .as_ref()
                        .iter()
                        .map(|octet| format!("{octet:02x}"))
                        .collect();
                    assert_eq!(case.get("payload"), Some(hash.as_str()), "{name}");
                }
                (got, why) => assert_eq!(got.err(), *why, "{name}"),
            }
        } else {
            let (_, why) = rest.iter().find(|(n, _)| *n == name).unwrap();
            assert_eq!(refused(&case.file), Recipient, "{name}");
            let got = case.open_with_its_file_key().map(|_| ());
            assert_eq!(got.unwrap_err(), *why, "{name}");
        }
    }
}

#[test]
fn a_file_of_the_tests_opens() {
    assert_eq!(*opened(&Parts::new().file()).unwrap(), CONTENT);
    for len in [1, CONTENT_MAX] {
        let file = Parts::with(|p| p.content = vec![b'x'; len]);
        assert_eq!(opened(&file).unwrap().len(), len);
    }
}

/// verifies: REQ-BACKUP-097
#[test]
fn another_form_is_refused_before_the_passphrase() {
    let good = Parts::new().file();
    let two = "-> scrypt SALT FACTOR\nWRAPPED\n-> scrypt SALT FACTOR\nWRAPPED\n";
    let grease_after = "-> scrypt SALT FACTOR\nWRAPPED\n-> x-grease 1\n\n";
    let grease_before = "-> x-grease 1\n\n-> scrypt SALT FACTOR\nWRAPPED\n";
    let mut armoured = b"-----BEGIN AGE ENCRYPTED FILE-----\n".to_vec();
    armoured.extend(STANDARD.encode(&good).into_bytes());
    let salt = STANDARD_NO_PAD.encode([7; SALT]);
    // The last character of a salt of 16 octets holds four bits that are zero.
    let loose = format!("-> scrypt {}x FACTOR\nWRAPPED\n", &salt[..21]);
    let cut = |octets: usize| good[..good.len() - octets].to_vec();
    let sealed = CONTENT.len() + TAG;

    let cases = [
        (
            "the size",
            [good.clone(), vec![0; FILE_MAX]].concat(),
            Error::TooLarge,
        ),
        ("armour", armoured, Error::Armoured),
        ("nothing", Vec::new(), Error::Version),
        (
            "version 2",
            Parts::with(|p| p.version = "age-encryption.org/v2\n".into()),
            Error::Version,
        ),
        (
            "a carriage return",
            Parts::with(|p| p.version = "age-encryption.org/v1\r\n".into()),
            Error::Version,
        ),
        ("no stanza", Parts::stanzas(""), Error::Recipient),
        (
            "no arrow",
            Parts::stanzas("scrypt SALT FACTOR\nWRAPPED\n"),
            Error::Recipient,
        ),
        (
            "X25519",
            Parts::stanzas("-> X25519 WRAPPED\nWRAPPED\n"),
            Error::Recipient,
        ),
        (
            "grease before",
            Parts::stanzas(grease_before),
            Error::Recipient,
        ),
        (
            "grease after",
            Parts::stanzas(grease_after),
            Error::Recipients,
        ),
        ("two", Parts::stanzas(two), Error::Recipients),
        (
            "two spaces",
            Parts::stanzas("-> scrypt SALT  FACTOR\nWRAPPED\n"),
            Error::Arguments,
        ),
        (
            "a space at the end",
            Parts::stanzas("-> scrypt SALT FACTOR \nWRAPPED\n"),
            Error::Arguments,
        ),
        (
            "a padded salt",
            Parts::stanzas("-> scrypt SALT== FACTOR\nWRAPPED\n"),
            Error::Salt,
        ),
        ("a loose salt", Parts::stanzas(&loose), Error::Salt),
        (
            "a factor with a zero",
            Parts::stanzas("-> scrypt SALT 01\nWRAPPED\n"),
            Error::WorkFactor,
        ),
        (
            "a factor and a carriage return",
            Parts::stanzas("-> scrypt SALT FACTOR\r\nWRAPPED\n"),
            Error::WorkFactor,
        ),
        (
            "no body",
            Parts::stanzas("-> scrypt SALT FACTOR\n"),
            Error::WrappedKey,
        ),
        (
            "an empty body",
            Parts::stanzas("-> scrypt SALT FACTOR\n\n"),
            Error::WrappedKey,
        ),
        (
            "a padded body",
            Parts::stanzas("-> scrypt SALT FACTOR\nWRAPPED=\n"),
            Error::WrappedKey,
        ),
        (
            "a longer body",
            Parts::stanzas("-> scrypt SALT FACTOR\nWRAPPEDAAAA\n"),
            Error::WrappedKey,
        ),
        (
            "a line more",
            Parts::stanzas("-> scrypt SALT FACTOR\nWRAPPED\n\n"),
            Error::MacLine,
        ),
        ("no content", cut(sealed), Error::CutShort),
        ("half a nonce", cut(sealed + 8), Error::CutShort),
        ("half a tag", cut(sealed - 8), Error::CutShort),
        (
            "an empty content",
            Parts::with(|p| p.content.clear()),
            Error::Empty,
        ),
        (
            "a long content",
            Parts::with(|p| p.content = vec![b'x'; CONTENT_MAX + 1]),
            Error::ContentTooLarge,
        ),
    ];
    let mut words: Vec<(Error, String)> = Vec::new();
    let mut wrong = Vec::new();
    for (name, file, why) in cases {
        // Not `refused`, so that one run names every case that goes wrong.
        let asked = Error::Passphrase;
        let got = open_from(&file, LOW, || None, || Err(asked)).unwrap_err();
        if got != why {
            wrong.push(format!("{name}: {got:?} and not {why:?}"));
        }
        if !words.iter().any(|(e, _)| *e == why) {
            words.push((why, why.to_string()));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Each kind of refusal has its own words.
    for (i, (_, text)) in words.iter().enumerate() {
        assert!(words[..i].iter().all(|(_, other)| other != text), "{text}");
    }
}

/// The limits of the public function: another view of the memory, and nothing else, is given here.
///
/// verifies: REQ-BACKUP-097
#[test]
fn the_cost_is_judged_before_the_passphrase() {
    let of = |factor| Parts::with(|p| p.factor = factor);
    let judged = |factor: u32, available: Option<u64>| {
        open_from(&of(factor), LEAST, || available, || Err(Error::Passphrase)).unwrap_err()
    };
    let asked = Error::Passphrase; // what the question answers here
    // The factor stands in the file: no key is derived for one above 20.
    assert_eq!(judged(17, None), Error::TooWeak);
    assert_eq!(judged(21, None), asked);
    assert_eq!(judged(22, None), asked);
    assert_eq!(judged(23, None), Error::TooCostly);
    assert_eq!(judged(u32::MAX, None), Error::TooCostly);
    assert_eq!(open(&of(17), never).unwrap_err(), Error::TooWeak);
    assert_eq!(open(&of(23), never).unwrap_err(), Error::TooCostly);

    // 4 GiB, and two blocks of 1 KiB.
    let needed = 4 * 1024 * 1024 * 1024 + 2048;
    assert_eq!(judged(22, Some(needed)), asked);
    let available = needed - 1;
    let why = judged(22, Some(available));
    assert_eq!(why, Error::TooLittleMemory { needed, available });
    let why = judged(22, Some(300 * 1024 * 1024)).to_string();
    assert!(why.contains("more than 4096 MiB"), "{why}");
    assert!(why.contains("300 MiB are available"), "{why}");
}

/// AWS-LC takes the limit that is made of [`Cost::memory`], also above the one that it has of its own.
#[test]
fn the_memory_is_what_the_library_counts() {
    for (factor, mib) in [(18, 256), (20, 1024), (22, 4096)] {
        let cost = Cost::of(factor).unwrap();
        assert_eq!(cost.memory(), mib * 1024 * 1024 + 2048);
    }
    for factor in [0, 23, u32::MAX] {
        assert!(Cost::of(factor).is_none());
    }
    // 64 MiB, twice the limit that AWS-LC has of its own.
    let file = Parts::with(|p| p.factor = 16);
    assert_eq!(*opened(&file).unwrap(), CONTENT);
}

/// verifies: REQ-BACKUP-098
#[test]
fn a_passphrase_outside_the_rule_is_refused_before_scrypt() {
    // Every file here is valid, and none is locked with one of these: the answer of scrypt would be another one.
    let file = Parts::new().file();
    let tried = |passphrase: &[u8]| {
        open_from(&file, LOW, || None, answer(passphrase))
            .map(|_| ())
            .unwrap_err()
    };
    let long = |len| vec![b'x'; len];
    let accents = "é".repeat(PASSPHRASE_MIN_CHARACTERS - 1);
    let mut taken = Vec::new();
    for (name, passphrase) in [
        ("empty", Vec::new()),
        ("14 characters", long(14)),
        ("14 characters of two octets", accents.into_bytes()),
        ("1025 octets", long(1025)),
        ("not UTF-8", [long(20), vec![0xff]].concat()),
        ("a control character", b"fifteen or more\x1b[A".to_vec()),
    ] {
        if tried(&passphrase) != Error::Passphrase {
            taken.push(name);
        }
    }
    assert!(taken.is_empty(), "{taken:?}");
    for (name, passphrase) in [
        ("15 characters", long(15)),
        ("1024 octets", long(1024)),
        ("nothing is trimmed", format!(" {PASSPHRASE}").into_bytes()),
        (
            "nothing is trimmed at the end",
            format!("{PASSPHRASE} ").into_bytes(),
        ),
    ] {
        assert_eq!(tried(&passphrase), Error::NotOpened, "{name}");
    }
    let says = Error::Passphrase.to_string();
    assert!(says.contains("15 characters to 1024 octets"), "{says}");

    let failed = open_from(&file, LOW, || None, || Err(Error::Library)).unwrap_err();
    assert_eq!(failed, Error::Library, "the error of the question itself");
}

/// Sets one octet of a file to another value, which is a letter: in the header it stays base64.
fn altered(file: &[u8], at: usize) -> Vec<u8> {
    let mut file = file.to_vec();
    file[at] = if file[at] == b'A' { b'B' } else { b'A' };
    file
}

/// verifies: REQ-BACKUP-098
#[test]
fn a_wrong_passphrase_and_a_damaged_file_are_told_apart() {
    let good = Parts::new().file();
    let wrong = open_from(&good, LOW, || None, answer("another passphrase")).unwrap_err();
    assert_eq!(wrong, Error::NotOpened);
    assert!(wrong.to_string().contains("wrong passphrase"));

    let at = |text: &[u8]| good.windows(text.len()).position(|w| w == text).unwrap();
    // The first character of each value: any other letter there is canonical too.
    let salt = at(b"scrypt ") + 7;
    let wrapped = at(b" 1\n") + 3;
    for place in [salt, wrapped] {
        assert_eq!(opened(&altered(&good, place)).unwrap_err(), wrong);
    }
    let factor = Parts::with(|p| p.stanzas = p.stanzas.replace("FACTOR", "2"));
    assert_eq!(opened(&factor).unwrap_err(), wrong);
    let mac = at(b"--- ") + 4;
    assert_eq!(
        opened(&altered(&good, mac)).unwrap_err(),
        Error::HeaderDamaged
    );
    let payload = good.len() - CONTENT.len() - TAG - NONCE;
    for place in [payload, payload + NONCE, good.len() - 1] {
        assert_eq!(
            opened(&altered(&good, place)).unwrap_err(),
            Error::ContentDamaged
        );
    }
    assert_eq!(
        opened(&good[..good.len() - 1]).unwrap_err(),
        Error::ContentDamaged
    );
    let more = [&good[..], b"\n"].concat();
    assert_eq!(opened(&more).unwrap_err(), Error::ContentDamaged);
}

/// A chunk that is not marked as the last one does not open: what came after it was cut off.
#[test]
fn a_chunk_that_is_not_the_last_is_refused() {
    let good = Parts::new().file();
    let start = good.len() - CONTENT.len() - TAG;
    let file_key = Zeroizing::new([3; FILE_KEY]);
    let nonce = &good[start - NONCE..start];
    let key = || derived(&file_key, nonce, b"payload", &CHACHA20_POLY1305).unwrap();
    assert_eq!(good[start..], seal(key(), 1, CONTENT));
    let cut = [&good[..start], &seal(key(), 0, CONTENT)].concat();
    assert_eq!(opened(&cut).unwrap_err(), Error::ContentDamaged);
}

/// Numbers that look random and are the same in each run (splitmix64).
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn octet(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// verifies: REQ-BACKUP-097
#[test]
fn a_changed_file_never_opens() {
    let good = Parts::new().file();
    // Up to the content most changes are of the form, so the characters of the form are taken more often than others.
    let of_the_form = b"0123456789+/=ABCabc -\n\r>";
    let mut numbers = Numbers(1);
    let mut reached = std::collections::HashSet::new();
    let mut tried = 0;
    while tried < 20_000 {
        let mut file = good.clone();
        for _ in 0..=numbers.below(3) {
            let octet = match numbers.below(2) {
                0 => of_the_form[numbers.below(of_the_form.len())],
                _ => numbers.octet(),
            };
            let at = numbers.below(file.len());
            match numbers.below(6) {
                0 => file.insert(at, octet),
                1 => drop(file.remove(at)),
                2 => file.truncate(at.max(1)),
                3 => {
                    let from = numbers.below(at + 1);
                    let part = file[from..at].to_vec();
                    file.extend(part);
                }
                _ => file[at] = octet,
            }
        }
        if file == good {
            continue;
        }
        tried += 1;
        // A changed factor may cost up to 22: what costs more than the tests spend counts as refused.
        let least_memory = || Some(Cost::of(12).unwrap().memory());
        match open_from(&file, LOW, least_memory, answer(PASSPHRASE)) {
            Ok(_) => panic!("a changed file opens: {file:?}"),
            Err(e) => drop(reached.insert(std::mem::discriminant(&e))),
        }
    }
    // The changes got to every step of the reader, not only to its first lines.
    for step in [
        Error::Version,
        Error::MacLine,
        Error::NotOpened,
        Error::HeaderDamaged,
        Error::ContentDamaged,
    ] {
        assert!(reached.contains(&std::mem::discriminant(&step)), "{step}");
    }

    // And what has nothing of the form.
    for _ in 0..5_000 {
        let file: Vec<u8> = (0..numbers.below(300)).map(|_| numbers.octet()).collect();
        assert!(opened(&file).is_err());
    }
}

/// Takes 4 GiB: `cargo test -p sluis-recovery -- --ignored`.
#[test]
#[ignore = "takes 4 GiB of memory"]
fn a_file_with_a_greater_work_factor_opens() {
    for factor in [20, 22] {
        let file = Parts::with(|p| (p.factor, p.sealed_up_to) = (factor, factor));
        let content = open(&file, answer(PASSPHRASE)).unwrap();
        assert_eq!(*content, CONTENT, "{factor}");
    }
}

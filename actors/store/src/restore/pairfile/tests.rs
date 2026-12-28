#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure

use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::*;

/// The contents of ritueel's two public vector sets of a recovery pair in software. The second has a `p384_private` that
/// begins with a zero octet. Every key in them is a test key that anybody can read.
const VECTORS: [&[u8]; 2] = [
    include_bytes!("../../../../../tests/testdata/key/recovery-pair/content.json"),
    include_bytes!("../../../../../tests/testdata/key/recovery-pair/content-leading-zero.json"),
];

/// The order of P-384, big-endian.
const ORDER: [u8; SCALAR] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// The members of a valid content, as octets, in the order of [`MEMBERS`].
fn members(content: &[u8]) -> [Vec<u8>; 4] {
    let v: Value = serde_json::from_slice(content).unwrap();
    MEMBERS.map(|(name, _)| STANDARD.decode(v[name].as_str().unwrap()).unwrap())
}

/// The canonical content of members that may be wrong.
fn content(members: &[Vec<u8>; 4]) -> Vec<u8> {
    let text = members.each_ref().map(|m| STANDARD.encode(m));
    spelled(text.each_ref().map(String::as_str)).to_vec()
}

/// The words of a refusal, which hold nothing of the content: no run of eight characters of a member.
#[track_caller]
fn refusal(file: &[u8]) -> String {
    let e = read(file).map(|_| ()).unwrap_err();
    assert!(e.downcast_ref::<Refused>().is_some(), "{e:?}");
    let said = format!("{e:#} {e:?}");
    for member in members(VECTORS[0]).iter().chain(&members(VECTORS[1])) {
        for part in STANDARD.encode(member).as_bytes().as_chunks::<8>().0 {
            assert!(!said.contains(std::str::from_utf8(part).unwrap()), "{said}");
        }
    }
    e.to_string()
}

fn says(why: &str) -> String {
    format!("--identity: the pair file {why}")
}

/// verifies: REQ-BACKUP-092
#[test]
fn the_public_vectors_of_a_recovery_pair_open_to_their_public_halves() {
    for vector in VECTORS {
        let [mlkem, seed, point, scalar] = members(vector);
        let pair = read(vector).unwrap();
        assert_eq!(
            pair.key.public().as_bytes().as_slice(),
            [mlkem.clone(), point.clone()].concat()
        );
        // The canonical form is one: the writer spells the same octets.
        assert_eq!(content(&[mlkem, seed, point, scalar]), vector);
    }
    assert_eq!(members(VECTORS[1])[3][0], 0, "the case has no leading zero");
}

/// One case for each thing that is refused, each with words of its own.
///
/// verifies: REQ-BACKUP-092
#[test]
fn each_fault_of_a_pair_file_is_refused_with_its_own_words() {
    let good = String::from_utf8(VECTORS[0].to_vec()).unwrap();
    let with = |from: &str, to: &str| {
        let changed = good.replacen(from, to, 1);
        assert_ne!(changed, good);
        changed.into_bytes()
    };
    let seed = "\"mlkem1024_seed\":";
    let whole_seed = {
        let at = good.find(seed).unwrap();
        let end = good[at..].find("\",").unwrap() + 2;
        good[at..at + end].to_owned()
    };
    let members = good[1..].strip_suffix(",\"version\":1}").unwrap();
    let reordered = format!("{{\"version\":1,{members}}}").into_bytes();

    for (what, file, why) in [
        (
            "a space",
            with(",\"version\"", ", \"version\""),
            NOT_CANONICAL,
        ),
        ("a line end", [VECTORS[0], b"\n"].concat(), NOT_CANONICAL),
        (
            "an escape",
            with("\"p384\"", "\"p\\u00384\""),
            NOT_CANONICAL,
        ),
        ("members in another order", reordered, NOT_CANONICAL),
        ("a part of it", VECTORS[0][..1000].to_vec(), NOT_CANONICAL),
        ("no object", b"[1]".to_vec(), NOT_CANONICAL),
        (
            "a number",
            with(&whole_seed, "\"mlkem1024_seed\":7,"),
            NOT_CANONICAL,
        ),
        ("no UTF-8", with("{", "{\u{0}"), NOT_CANONICAL),
        ("version 2", with(":1}", ":2}"), VERSION),
        ("version 1.0", with(":1}", ":1.0}"), VERSION),
        ("a text as the version", with(":1}", ":\"1\"}"), VERSION),
        (
            "version 2 with another member",
            with(":1}", ":2,\"z\":1}"),
            VERSION,
        ),
        ("an unknown member", with(":1}", ":1,\"z\":1}"), UNKNOWN),
        (
            "the version twice",
            with(":1}", ":1,\"version\":1}"),
            REPEATED,
        ),
        (
            "the seed twice",
            with(&whole_seed, &format!("{whole_seed}{whole_seed}")),
            REPEATED,
        ),
        ("no seed", with(&whole_seed, ""), MISSING),
        ("no version", with(",\"version\":1", ""), MISSING),
        ("nothing", b"{}".to_vec(), MISSING),
        ("4097 octets", vec![b'{'; MAX + 1], TOO_LARGE),
    ] {
        assert_eq!(refusal(&file), says(why), "{what}");
    }
    // At the limit it is read.
    assert_eq!(refusal(&[b'{'; MAX]), says(NOT_CANONICAL));
}

/// verifies: REQ-BACKUP-092
#[test]
fn a_member_of_another_length_or_a_wrong_key_is_refused() {
    let good = members(VECTORS[0]);
    for (i, (name, len)) in MEMBERS.iter().enumerate() {
        let why = says(&format!(
            "has a member {name} that is not {len} octets in base64 with padding"
        ));
        for change in [
            |m: &mut Vec<u8>| m.push(0),
            |m: &mut Vec<u8>| m.truncate(m.len() - 1),
            Vec::clear,
        ] {
            let mut bad = good.clone();
            change(&mut bad[i]);
            assert_eq!(refusal(&content(&bad)), why);
        }
        // Another alphabet, and no padding.
        let text = good.each_ref().map(|m| STANDARD.encode(m));
        let other = URL_SAFE_NO_PAD.encode(&good[i]);
        if other != text[i] {
            let mut parts = text.each_ref().map(String::as_str);
            parts[i] = &other;
            assert_eq!(refusal(&spelled(parts)), why);
        }
    }

    let with = |i: usize, value: Vec<u8>| {
        let mut bad = good.clone();
        bad[i] = value;
        refusal(&content(&bad))
    };
    // The private key: zero, the order, more than the order. One below the order is a key, of another point.
    let below = {
        let mut n = ORDER;
        n[SCALAR - 1] -= 1;
        n.to_vec()
    };
    for bad in [vec![0; SCALAR], ORDER.to_vec(), vec![0xff; SCALAR]] {
        assert_eq!(with(3, bad), says(SCALAR_RANGE));
    }
    assert_eq!(with(3, below), says(OTHER_P384));
    // A public half of the other vector, and a seed of the other.
    let other = members(VECTORS[1]);
    assert_eq!(with(2, other[2].clone()), says(OTHER_P384));
    assert_eq!(with(0, other[0].clone()), says(OTHER_MLKEM));
    assert_eq!(with(1, other[1].clone()), says(OTHER_MLKEM));
    // The compressed or hybrid spelling of the point is another length or another first octet.
    let mut hybrid = good[2].clone();
    hybrid[0] = 6;
    assert_eq!(with(2, hybrid), says(OTHER_P384));
}

/// A pair that is made has its own keys and is read back; its file has the one spelling.
#[test]
fn a_pair_that_is_made_is_new_and_reads_back() {
    let ((one, pair), (two, other)) = (make().unwrap(), make().unwrap());
    assert_ne!(*one, *two);
    assert_ne!(pair.recipient.label(), other.recipient.label());
    let again = read(&one).unwrap();
    assert_eq!(again.recipient.label(), pair.recipient.label());
    let (a, b) = (members(&one), members(&two));
    for i in 0..4 {
        assert_ne!(a[i], b[i]);
    }
    assert_eq!(content(&a), *one);
}

/// A generator of numbers for the next test. It is not random: a run can be repeated.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self, below: usize) -> usize {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % below as u64).unwrap()
    }
}

/// Changes of a valid file, at one to three places: none panics, and none gives another pair. Any one changed octet gives
/// another member, another spelling or another key, and a member stands beside its public half.
///
/// One change cannot be seen: the second half of the ML-KEM seed, the value `z` of FIPS 203, is in no public key. It gives
/// the answer to a damaged ciphertext alone, so what is closed to the pair still opens.
///
/// verifies: REQ-BACKUP-092
#[test]
fn no_change_of_a_pair_file_gives_another_pair() {
    const ALPHABET: &[u8] = b"ABCxyz019+/=\"{}:,\\ \n\0\xff";
    let mut n = Numbers(7);
    let mut other_rejection = 0;
    for round in 0..4000 {
        let good = VECTORS[round % 2];
        let mut file = good.to_vec();
        for _ in 0..=n.next(3) {
            let at = n.next(file.len());
            match n.next(5) {
                0 => file[at] ^= 1 << n.next(8),
                1 => file[at] = ALPHABET[n.next(ALPHABET.len())],
                2 => {
                    file.remove(at);
                }
                3 => file.insert(at, ALPHABET[n.next(ALPHABET.len())]),
                _ => {
                    let to = (at + 1 + n.next(40)).min(file.len());
                    let part = file[at..to].to_vec();
                    file.splice(at..at, part);
                }
            }
        }
        if file == good {
            continue;
        }
        if let Ok(pair) = read(&file) {
            let but_z = |of: &[u8]| {
                let mut all = members(of);
                all[1].truncate(32);
                all
            };
            assert_eq!(but_z(&file), but_z(good), "round {round}");
            assert_eq!(
                pair.recipient.label(),
                read(good).unwrap().recipient.label()
            );
            other_rejection += 1;
        }
    }
    // The case that the comment above names is met, and it is the rare one.
    assert!((1..200).contains(&other_rejection), "{other_rejection}");
    // Every beginning of the file.
    for end in 0..VECTORS[0].len() {
        assert!(read(&VECTORS[0][..end]).is_err(), "{end}");
    }
}

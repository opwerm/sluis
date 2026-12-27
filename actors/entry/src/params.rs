//! Query strings and form bodies, parsed strictly (RFC 6749 section 3.1 and 4.1.3: the
//! `application/x-www-form-urlencoded` format of the WHATWG URL standard).
//!
//! The parser refuses what it cannot read exactly: an empty pair, a bad percent escape, bytes that
//! are not UTF-8, a control character, a parameter sent twice, a name outside the route's closed
//! list. The one exception to "twice" is a name the caller says may repeat ([`Params::parse_repeating`]). It never reports
//! a name or a value, only a reason from a closed list.

/// The most a query string may hold, in bytes.
pub(crate) const QUERY_MAX: usize = 8 * 1024;
/// The most a form body may hold, in bytes.
pub(crate) const FORM_MAX: usize = 32 * 1024;
/// The longest decoded value of one parameter, in bytes.
const VALUE_MAX: usize = 8 * 1024;
/// The longest parameter name.
const NAME_MAX: usize = 64;
/// The most names a request can hold, and so the most that [`Params::keeping`] can drop: a pair is at least one byte and
/// a separator, and the largest list is a form body of [`FORM_MAX`]. The audit table's `param_count` type has this as
/// its maximum, and a test reads both.
pub(crate) const IGNORED_MAX: usize = FORM_MAX / 2;

/// Why a parameter list was refused. The text goes to the audit record, never to the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bad {
    /// An empty pair, a bad percent escape, bytes that are not UTF-8, or a control character.
    Syntax,
    /// The same name twice.
    Duplicate,
    /// A name that is not on the route's closed list.
    Unknown,
    /// A name or a value too long.
    Size,
}

impl Bad {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Bad::Syntax => "parameter_syntax",
            Bad::Duplicate => "duplicate_parameter",
            Bad::Unknown => "unknown_parameter",
            Bad::Size => "parameter_size",
        }
    }
}

/// The parameters of one request, each name at most once, but for the one that may repeat.
#[derive(Debug, Default)]
pub(crate) struct Params(Vec<(String, String)>);

impl Params {
    /// Parses `raw`, an undecoded query string or form body. The empty string holds no parameter.
    pub(crate) fn parse(raw: &str, limit: usize) -> Result<Self, Bad> {
        Self::read(raw, limit, None, None, None)
    }

    /// Like [`Params::parse`], but the one parameter `repeated` may be sent more than once and every value is kept, in order.
    /// It is for `resource` (RFC 8707 section 2), where several values have an answer of their own, `invalid_target`, which
    /// `session` gives: entry passes what was sent and picks none.
    pub(crate) fn parse_repeating(raw: &str, limit: usize, repeated: &str) -> Result<Self, Bad> {
        Self::read(raw, limit, None, None, Some(repeated))
    }

    /// Like [`Params::parse`], but the value of the one parameter `long` may be `long_max` bytes instead of the usual bound. It is
    /// for the answer of a registration page (an attestation statement with a certificate chain), on that route alone; every
    /// other value keeps the bound of [`VALUE_MAX`].
    pub(crate) fn parse_with_long(
        raw: &str,
        limit: usize,
        long: &str,
        long_max: usize,
    ) -> Result<Self, Bad> {
        Self::read(raw, limit, None, Some((long, long_max)), None)
    }

    /// Like [`Params::parse`], but a name outside `known` is dropped and not kept: a client of the
    /// route ignores what it does not recognise (RFC 6749 section 4.1.2). It is for a response
    /// that reaches sluis as a client only. The dropped pair is still read and bounded, and it is
    /// not checked for a repeat; a known name is checked as in `parse`.
    pub(crate) fn parse_ignoring_unknown(
        raw: &str,
        limit: usize,
        known: &[&str],
    ) -> Result<Self, Bad> {
        Self::read(raw, limit, Some(known), None, None)
    }

    fn read(
        raw: &str,
        limit: usize,
        known: Option<&[&str]>,
        long: Option<(&str, usize)>,
        repeated: Option<&str>,
    ) -> Result<Self, Bad> {
        if raw.len() > limit {
            return Err(Bad::Size);
        }
        let mut out: Vec<(String, String)> = Vec::new();
        if raw.is_empty() {
            return Ok(Self(out));
        }
        for pair in raw.split('&') {
            // An empty pair ("a=1&&b=2", a trailing "&") is not a parameter.
            if pair.is_empty() {
                return Err(Bad::Syntax);
            }
            let (n, v) = pair.split_once('=').unwrap_or((pair, ""));
            let name = decode(n)?;
            let value = decode(v)?;
            if name.is_empty() {
                return Err(Bad::Syntax);
            }
            let value_max = long
                .filter(|(n, _)| *n == name)
                .map_or(VALUE_MAX, |(_, m)| m);
            if name.len() > NAME_MAX || value.len() > value_max {
                return Err(Bad::Size);
            }
            if known.is_some_and(|k| !k.contains(&name.as_str())) {
                continue;
            }
            if repeated != Some(name.as_str()) && out.iter().any(|(k, _)| *k == name) {
                return Err(Bad::Duplicate);
            }
            out.push((name, value));
        }
        Ok(Self(out))
    }

    /// Refuses a name outside `allowed`: the route's closed list.
    pub(crate) fn only(self, allowed: &[&str]) -> Result<Self, Bad> {
        if self.0.iter().all(|(k, _)| allowed.contains(&k.as_str())) {
            Ok(self)
        } else {
            Err(Bad::Unknown)
        }
    }

    /// Keeps the names on `known` and drops the rest, for a route that ignores what it does not recognise (RFC 6749
    /// section 3.1: "The authorization server MUST ignore unrecognized request parameters"). It returns the number of
    /// names dropped and never the names, because the caller chooses them. What `parse` refused stays refused: a
    /// repeat, an escape, a control character and a size are checked on every name, a dropped one too. The count is at
    /// most [`IGNORED_MAX`].
    pub(crate) fn keeping(self, known: &[&str]) -> (Self, usize) {
        let before = self.0.len();
        let kept: Vec<(String, String)> = self
            .0
            .into_iter()
            .filter(|(k, _)| known.contains(&k.as_str()))
            .collect();
        let dropped = before - kept.len();
        debug_assert!(dropped <= IGNORED_MAX);
        (Self(kept), dropped)
    }

    /// The value of a parameter; the empty string when it was not sent (a proto3 field's default).
    pub(crate) fn get(&self, name: &str) -> String {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    /// Every value of a parameter, in the order sent; empty when it was not sent.
    pub(crate) fn all(&self, name: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// Refuses a name sent more than once, for a route that reads one of the values of a list parsed with
    /// [`Params::parse_repeating`].
    pub(crate) fn once(&self, name: &str) -> Result<(), Bad> {
        if self.0.iter().filter(|(k, _)| k == name).count() > 1 {
            Err(Bad::Duplicate)
        } else {
            Ok(())
        }
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(k, _)| k == name)
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes one name or value; `+` is a space in this format.
fn decode(s: &str) -> Result<String, Bad> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hi = b.get(i + 1).copied().and_then(hex).ok_or(Bad::Syntax)?;
                let lo = b.get(i + 2).copied().and_then(hex).ok_or(Bad::Syntax)?;
                out.push(hi << 4 | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    let s = String::from_utf8(out).map_err(|_| Bad::Syntax)?;
    // NUL, line breaks and the other control characters have no place in a parameter.
    if s.chars().any(char::is_control) {
        return Err(Bad::Syntax);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Params, Bad> {
        Params::parse(s, QUERY_MAX)
    }

    #[test]
    fn a_plain_list_is_read_and_decoded() {
        let q = p("a=1&b=x%20y&c=p+q&d=&e").unwrap();
        assert_eq!(q.get("a"), "1");
        assert_eq!(q.get("b"), "x y");
        assert_eq!(q.get("c"), "p q");
        assert_eq!(q.get("d"), "");
        assert!(q.has("e") && !q.has("f"));
        assert_eq!(q.get("f"), "");
        assert!(p("").unwrap().0.is_empty());
    }

    #[test]
    fn a_duplicate_is_refused_even_when_the_values_agree_or_are_empty() {
        assert_eq!(p("a=1&a=1").unwrap_err(), Bad::Duplicate);
        assert_eq!(p("a&a").unwrap_err(), Bad::Duplicate);
        // The same name written two ways is the same name.
        assert_eq!(p("a=1&%61=2").unwrap_err(), Bad::Duplicate);
    }

    #[test]
    fn only_the_named_parameter_may_repeat_and_every_value_is_kept() {
        let q =
            Params::parse_repeating("resource=a&x=1&resource=&resource=a", QUERY_MAX, "resource")
                .unwrap();
        assert_eq!(q.all("resource"), ["a", "", "a"]);
        assert_eq!(q.all("y"), Vec::<String>::new());
        assert_eq!(q.once("resource").unwrap_err(), Bad::Duplicate);
        assert!(q.once("x").is_ok() && q.once("y").is_ok());
        assert_eq!(
            Params::parse_repeating("x=1&x=2", QUERY_MAX, "resource").unwrap_err(),
            Bad::Duplicate
        );
        // A name that only starts like it is another name.
        assert_eq!(
            Params::parse_repeating("resources=1&resources=2", QUERY_MAX, "resource").unwrap_err(),
            Bad::Duplicate
        );
    }

    #[test]
    fn what_cannot_be_read_exactly_is_refused() {
        for bad in [
            "a=1&&b=2", "a=1&", "&a=1", "=x", "a=%", "a=%4", "a=%zz", "a=%ff", "a=%00", "a=%0a",
            "a=%0d%0a", "a=\u{7}",
        ] {
            assert_eq!(p(bad).unwrap_err(), Bad::Syntax, "{bad:?}");
        }
    }

    #[test]
    fn sizes_are_bounded() {
        assert_eq!(Params::parse("a=1", 2).unwrap_err(), Bad::Size);
        assert_eq!(
            p(&format!("{}=1", "n".repeat(NAME_MAX + 1))).unwrap_err(),
            Bad::Size
        );
        assert_eq!(
            Params::parse(&format!("a={}", "v".repeat(VALUE_MAX + 1)), FORM_MAX).unwrap_err(),
            Bad::Size
        );
        assert!(Params::parse(&format!("a={}", "v".repeat(VALUE_MAX)), FORM_MAX).is_ok());
    }

    /// The long bound is for the one parameter it names; the others keep [`VALUE_MAX`], and the long one has a bound too.
    #[test]
    fn the_long_bound_is_for_the_one_named_parameter() {
        let long = 3 * VALUE_MAX;
        let ok = format!("response={}", "v".repeat(long));
        assert!(Params::parse_with_long(&ok, 4 * VALUE_MAX, "response", long).is_ok());
        let over = format!("response={}", "v".repeat(long + 1));
        assert_eq!(
            Params::parse_with_long(&over, 4 * VALUE_MAX, "response", long).unwrap_err(),
            Bad::Size
        );
        let other = format!("response=x&other={}", "v".repeat(VALUE_MAX + 1));
        assert_eq!(
            Params::parse_with_long(&other, 4 * VALUE_MAX, "response", long).unwrap_err(),
            Bad::Size
        );
        // Not a prefix match: a longer name does not get the long bound.
        let near = format!("response2={}", "v".repeat(VALUE_MAX + 1));
        assert_eq!(
            Params::parse_with_long(&near, 4 * VALUE_MAX, "response", long).unwrap_err(),
            Bad::Size
        );
    }

    #[test]
    fn a_name_off_the_closed_list_is_refused() {
        assert_eq!(
            p("a=1&z=2").unwrap().only(&["a"]).unwrap_err(),
            Bad::Unknown
        );
        assert!(p("a=1").unwrap().only(&["a", "b"]).is_ok());
        // Names are exact: no case folding, no trimming.
        assert_eq!(p("A=1").unwrap().only(&["a"]).unwrap_err(), Bad::Unknown);
        assert_eq!(p("a%20=1").unwrap().only(&["a"]).unwrap_err(), Bad::Unknown);
    }

    #[test]
    fn unknown_names_are_dropped_when_asked_and_known_names_keep_their_checks() {
        let k = ["code", "state"];
        let q = |s: &str| Params::parse_ignoring_unknown(s, QUERY_MAX, &k);
        let ok = q("code=c&session_state=s&x=1&x=2&state=st").unwrap();
        assert_eq!((ok.get("code"), ok.get("state")), ("c".into(), "st".into()));
        assert!(!ok.has("session_state") && !ok.has("x"));
        assert!(ok.only(&k).is_ok());
        assert_eq!(q("code=1&code=2").unwrap_err(), Bad::Duplicate);
        assert_eq!(q("state=1&x=2&state=3").unwrap_err(), Bad::Duplicate);
        // A dropped pair is still read and bounded.
        assert_eq!(q("code=c&x=%zz").unwrap_err(), Bad::Syntax);
        assert_eq!(q("code=c&&x=1").unwrap_err(), Bad::Syntax);
        let long = format!("code=c&x={}", "a".repeat(VALUE_MAX + 1));
        assert_eq!(q(&long).unwrap_err(), Bad::Size);
        assert_eq!(
            Params::parse_ignoring_unknown("code=c&x=1", 4, &k).unwrap_err(),
            Bad::Size
        );
    }

    /// A name off the list is dropped and counted, never named. Everything `parse` refuses stays refused for a name that
    /// is dropped: the drop happens after the read.
    ///
    /// verifies: REQ-AUTHN-012
    #[test]
    fn keeping_drops_the_names_off_the_list_and_counts_them() {
        let known = ["code", "state"];
        let (kept, n) = p("code=c&extra=foobar&state=st&claims=%7B%7D&login_hint=a")
            .unwrap()
            .keeping(&known);
        assert_eq!(
            (kept.get("code"), kept.get("state"), n),
            ("c".into(), "st".into(), 3)
        );
        assert!(!kept.has("extra") && !kept.has("claims") && !kept.has("login_hint"));
        let (_, none) = p("code=c").unwrap().keeping(&known);
        assert_eq!(none, 0);
        // The repeat of a name that will be dropped, the escape, the control character and the size are refused
        // before any name is dropped.
        assert_eq!(p("code=c&extra=1&extra=2").unwrap_err(), Bad::Duplicate);
        assert_eq!(p("extra=1&%65xtra=2").unwrap_err(), Bad::Duplicate);
        assert_eq!(p("code=c&extra=%zz").unwrap_err(), Bad::Syntax);
        assert_eq!(p("code=c&ex%00tra=1").unwrap_err(), Bad::Syntax);
        assert_eq!(p("code=c&extra=1&&x=1").unwrap_err(), Bad::Syntax);
        let long = format!("code=c&extra={}", "a".repeat(VALUE_MAX + 1));
        assert_eq!(Params::parse(&long, FORM_MAX).unwrap_err(), Bad::Size);
        let name = format!("code=c&{}=1", "n".repeat(NAME_MAX + 1));
        assert_eq!(p(&name).unwrap_err(), Bad::Size);
    }

    /// The count is bounded by the request. The largest list of distinct names that fits a form body, with the shortest
    /// names there are, drops fewer names than `IGNORED_MAX`, and the audit table's `param_count` has the same maximum.
    ///
    /// verifies: REQ-AUTHN-012
    #[test]
    fn the_count_of_dropped_names_is_bounded_by_the_request_and_by_the_audit_table() {
        let mut body = String::new();
        let mut i = 0u32;
        loop {
            // Names a, b, ..., z, aa, ab, ...: the shortest distinct names, so the most that a body can hold.
            let mut n = String::new();
            let mut k = i;
            loop {
                n.insert(0, (b'a' + (k % 26) as u8) as char);
                if k < 26 {
                    break;
                }
                k = k / 26 - 1;
            }
            let pair = if body.is_empty() { n } else { format!("&{n}") };
            if body.len() + pair.len() > FORM_MAX {
                break;
            }
            body.push_str(&pair);
            i += 1;
        }
        let (kept, dropped) = Params::parse(&body, FORM_MAX).unwrap().keeping(&[]);
        assert!(kept.0.is_empty());
        assert_eq!(dropped, i as usize);
        assert!(dropped > 8_000 && dropped <= IGNORED_MAX, "{dropped}");
        // n one-byte pairs need 2n - 1 bytes, so no body holds more than this many names.
        assert_eq!(IGNORED_MAX, FORM_MAX.div_ceil(2));
        let defs: serde_json::Value = serde_json::from_str(include_str!(
            "../../../kits/conformance/audit/schema/defs.schema.json"
        ))
        .unwrap();
        assert_eq!(defs["$defs"]["param_count"]["maximum"], IGNORED_MAX);
    }

    #[test]
    fn no_input_makes_the_parser_panic() {
        // A cheap stand-in for a fuzzer (REQ-ISO-092 asks for a real one): every two-byte prefix
        // and a spread of pseudo-random strings are either read or refused.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 24) as usize;
            let alphabet = b"%&=+0aF\x00\n z";
            let s: String = (0..len)
                .map(|i| alphabet[((x >> (i % 56)) as usize) % alphabet.len()] as char)
                .collect();
            let _ = p(&s);
        }
        for a in 0u8..=127 {
            for b in 0u8..=127 {
                let _ = p(&String::from_utf8_lossy(&[a, b]));
            }
        }
    }
}

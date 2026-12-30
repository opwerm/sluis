//! The sign-ins at the console that `session` has accepted, each with a token bucket of its own (contracts.md "Limits at the edge").
//!
//! The API of the console is counted by source address. Operators can share an address with strangers, and a stranger who empties the
//! bucket of the address would lock them out while they have to stop somebody. So a call with the cookie of a known sign-in is counted by
//! the sign-in, and the bucket of the address is not looked at.
//!
//! - **How `entry` knows.** It opens no cookie, and nobody tells it in words. When `console` answers a call that needs a sign-in, `session`
//!   has just accepted the cookie of it; and when `FinishSignIn` is answered, the cookie in the answer is a new one. A refusal that says
//!   "signed out" takes the sign-in off the list again, and so does `SignOut`.
//! - **What is kept** is in the memory of this process alone: a number that a hash with a random key makes of the cookie, a level and a time.
//!   Never the cookie. After a restart, and at another instance, the first call of a sign-in counts by the address once more.
//! - **Nobody fills the list from outside,** because only an answer adds to it. A stranger's cookie, whatever it is, counts by the address.

use std::collections::HashMap;
use std::hash::{BuildHasher as _, RandomState};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sluis_store::ratebound::Rate;

use crate::limit::{Level, take};

/// How long a sign-in is known after its last answer. One that has ended costs its refusals a place in a bucket of its own once, and is
/// then not known any more, so this bounds only the memory.
const KEEP: Duration = Duration::from_secs(12 * 3600);
/// The most sign-ins that are known. The one that was answered longest ago makes room.
const MAX: usize = 1024;

struct SignIn {
    /// `None` is a full bucket.
    level: Option<Level>,
    last: Instant,
}

/// What a count by the sign-in says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Counted {
    /// Nobody has accepted this cookie: the caller counts by the address.
    Unknown,
    Admitted,
    Over,
}

pub(crate) struct Known {
    hasher: RandomState,
    list: Mutex<HashMap<u64, SignIn>>,
}

impl Known {
    pub(crate) fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            list: Mutex::new(HashMap::new()),
        }
    }

    /// The number of a cookie. Its key is random and stays in this process, so nobody can look for two cookies with one number.
    fn number(&self, cookie: &str) -> u64 {
        self.hasher.hash_one(cookie)
    }

    /// Whether the cookie is one of a known sign-in.
    #[cfg(test)]
    fn has(&self, cookie: &str) -> bool {
        let n = self.number(cookie);
        self.list
            .lock()
            .is_ok_and(|l| l.get(&n).is_some_and(|s| s.last.elapsed() < KEEP))
    }

    /// Takes a token from the bucket of the sign-in.
    pub(crate) fn count(&self, cookie: &str, rate: Rate, now_ms: i64) -> Counted {
        let n = self.number(cookie);
        let Ok(mut list) = self.list.lock() else {
            return Counted::Unknown;
        };
        let Some(s) = list.get_mut(&n).filter(|s| s.last.elapsed() < KEEP) else {
            return Counted::Unknown;
        };
        match take(s.level, rate.clamped(), now_ms) {
            Some(next) => {
                s.level = Some(next);
                Counted::Admitted
            }
            None => Counted::Over,
        }
    }

    /// `session` has accepted the cookie.
    pub(crate) fn accepted(&self, cookie: &str) {
        let n = self.number(cookie);
        let Ok(mut list) = self.list.lock() else {
            return;
        };
        if let Some(s) = list.get_mut(&n) {
            s.last = Instant::now();
            return;
        }
        if list.len() >= MAX
            && let Some(oldest) = list.iter().min_by_key(|(_, s)| s.last).map(|(n, _)| *n)
        {
            list.remove(&oldest);
        }
        list.insert(
            n,
            SignIn {
                level: None,
                last: Instant::now(),
            },
        );
    }

    /// The sign-in of the cookie has ended.
    pub(crate) fn ended(&self, cookie: &str) {
        let n = self.number(cookie);
        if let Ok(mut list) = self.list.lock() {
            list.remove(&n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: Rate = Rate {
        limit: 2,
        window: Duration::from_secs(60),
    };

    #[test]
    fn only_an_accepted_cookie_has_a_bucket_and_each_has_its_own() {
        let k = Known::new();
        assert_eq!(k.count("a", R, 0), Counted::Unknown);
        assert!(!k.has("a"));
        k.accepted("a");
        k.accepted("b");
        assert!(k.has("a"));
        assert_eq!(k.count("a", R, 0), Counted::Admitted);
        assert_eq!(k.count("a", R, 0), Counted::Admitted);
        assert_eq!(k.count("a", R, 0), Counted::Over);
        assert_eq!(k.count("b", R, 0), Counted::Admitted);
        // An answer does not fill the bucket again: time does.
        k.accepted("a");
        assert_eq!(k.count("a", R, 0), Counted::Over);
        assert_eq!(k.count("a", R, 30_000), Counted::Admitted);
        k.ended("a");
        assert_eq!(k.count("a", R, 0), Counted::Unknown);
        assert_eq!(k.count("b", R, 0), Counted::Admitted);
    }

    #[test]
    fn the_list_has_an_end_and_the_oldest_makes_room() {
        let k = Known::new();
        for i in 0..=MAX {
            k.accepted(&i.to_string());
        }
        assert_eq!(k.list.lock().unwrap().len(), MAX);
        assert!(!k.has("0") && k.has("1") && k.has(&MAX.to_string()));
    }
}

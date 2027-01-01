//! One record for many refusals (ADR 0005 has the same rule for the sockets of key@).
//!
//! A request that `entry` refuses before a limit has admitted it costs the sender nothing, so without a bound anybody could write as many
//! audit records as they send requests. On the console front each kind of such a refusal has a bucket: the first [`BURST`] in a window have
//! a record each, and the rest are counted and make one record at the end of the window, with their number (`suppressed`). A stop
//! writes that record too. A crash or a kill loses the numbers of the running window: they are in memory only. The answer to the caller is the
//! same in all cases. The edge connector's socket shares records the same way, for what no limit admitted and for what a limit refused
//! ([`crate::handler`]).
//!
//! A kind is the socket, the route, the status, the reason and the class of the method. All five are words of `entry`, so the kinds are few,
//! whatever is sent. An address is none of them: one bucket for each would make the memory and the records grow with the addresses of a
//! stranger.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use http::Method;

use crate::routes::Socket;

/// The length of a window. All kinds have the same one, and `serve` ends it.
pub(crate) const WINDOW: Duration = Duration::from_secs(60);
/// The refusals of a kind that have a record each in a window.
pub(crate) const BURST: u64 = 10;

/// What a refusal is, as far as a record says it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Refusal {
    pub socket: Socket,
    pub route: &'static str,
    pub status: u16,
    pub reason: &'static str,
    /// A method of the class that the record has: a caller can invent the name of a method.
    pub method: Method,
}

impl Refusal {
    pub(crate) fn new(
        socket: Socket,
        route: &'static str,
        status: u16,
        reason: &'static str,
        method: &Method,
    ) -> Self {
        let method = if method == Method::GET || method == Method::HEAD {
            Method::GET
        } else if method == Method::POST {
            Method::POST
        } else {
            Method::OPTIONS
        };
        Self {
            socket,
            route,
            status,
            reason,
            method,
        }
    }
}

/// The refusals of the window that runs.
#[derive(Default)]
pub(crate) struct Refusals(Mutex<HashMap<Refusal, u64>>);

impl Refusals {
    /// Counts a refusal. Whether it has a record of its own.
    pub(crate) fn note(&self, r: Refusal) -> bool {
        // Without the count nobody would hear of the refusal later, so it has its record now.
        let Ok(mut seen) = self.0.lock() else {
            return true;
        };
        let n = seen.entry(r).or_insert(0);
        *n = n.saturating_add(1);
        *n <= BURST
    }

    /// Ends the window: the kinds with refusals that had no record, and how many each has.
    pub(crate) fn end(&self) -> Vec<(Refusal, u64)> {
        let Ok(mut seen) = self.0.lock() else {
            return Vec::new();
        };
        seen.drain()
            .filter_map(|(r, n)| n.checked_sub(BURST).filter(|n| *n > 0).map(|n| (r, n)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_have_a_record_and_the_rest_a_number() {
        let r = Refusals::default();
        let of = |socket, status, reason| {
            Refusal::new(socket, "console_api", status, reason, &Method::POST)
        };
        let a = of(Socket::Forwarder, 400, "console_version");
        let b = of(Socket::Forwarder, 403, "cross_site");
        let own = (0..25).filter(|_| r.note(a.clone())).count();
        assert_eq!(own, 10);
        assert!(r.note(b), "another kind has its own bucket");
        assert!(
            r.note(of(Socket::Outside, 400, "console_version")),
            "each socket has its own bucket"
        );
        assert_eq!(r.end(), [(a.clone(), 15)]);
        // The next window begins with nothing.
        assert!(r.end().is_empty());
        assert!(r.note(a));
        assert!(r.end().is_empty());
    }

    #[test]
    fn a_method_that_a_caller_invents_makes_no_kind() {
        let of = |m: &str| {
            Refusal::new(
                Socket::Forwarder,
                "console_api",
                405,
                "method",
                &Method::from_bytes(m.as_bytes()).unwrap(),
            )
        };
        assert_eq!(of("ANYTHING"), of("DELETE"));
        assert_eq!(of("HEAD"), of("GET"));
        assert_ne!(of("GET"), of("POST"));
        assert_ne!(of("POST"), of("PUT"));
    }
}

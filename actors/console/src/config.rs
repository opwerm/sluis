//! What the console knows of itself: its client, which `Boundary.console_client` names, and from the client's redirects its host.
//!
//! It is read from store@ and kept for a few seconds, so that a call of nobody costs no read, and a console that is taken out of the
//! configuration stops within them. `sluis config check` holds the client to its rules before it is deployed; what is read here is
//! checked again, because a wrong origin would open the API to another host.

use std::time::{Duration, Instant};

use connectrpc::ConnectError;
use sluis_kit::Client;
use sluis_proto::sluis::config::v2alpha1::{Boundary, InstallationClient};
use sluis_proto::sluis::console::v2alpha1::Reason;
use sluis_store::{Error as StoreError, Kind, Store};
use tokio::sync::Mutex;

use crate::refuse::{no_console, refuse};

/// The singleton id of a singleton config kind.
const ID: &str = "default";
/// How long a call may wait for the declaration.
const READ: Duration = Duration::from_secs(5);
/// How long the declaration is kept.
const KEEP: Duration = Duration::from_secs(5);
/// The page that the sign-in comes back to: the path of the client's one redirect.
const CALLBACK: &str = "/callback";

struct BoundaryKind;
impl Kind for BoundaryKind {
    type Id = &'static str;
    type Value = Boundary;
    const NAME: &'static str = "Boundary";
}

struct ClientKind;
impl Kind for ClientKind {
    type Id = String;
    type Value = InstallationClient;
    const NAME: &'static str = "InstallationClient";
}

/// The console of the installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Console {
    /// The issuer of sluis: where the operator signs in.
    pub issuer: String,
    /// The client id.
    pub client: String,
    /// The redirect URI: the page `/callback` of the console's host.
    pub redirect: String,
    /// The origin of the console's pages, as a browser writes it.
    pub origin: String,
}

impl Console {
    /// The console of a declaration. `None` when it is not one that can be served: the issuer or the redirect is not `https`, or there
    /// is not exactly one redirect to `/callback`.
    #[must_use]
    pub fn new(issuer: &str, client: &str, redirects: &[String]) -> Option<Self> {
        let mut back = redirects.iter().filter_map(|r| {
            let origin = r.strip_suffix(CALLBACK)?;
            is_origin(origin).then(|| (r.clone(), origin.to_owned()))
        });
        let (Some((redirect, origin)), None) = (back.next(), back.next()) else {
            return None;
        };
        issuer.starts_with("https://").then(|| Self {
            issuer: issuer.to_owned(),
            client: client.to_owned(),
            redirect,
            origin,
        })
    }

    /// The host of sluis, which the top of each page shows.
    #[must_use]
    pub fn installation(&self) -> &str {
        let rest = self.issuer.strip_prefix("https://").unwrap_or_default();
        rest.split_once('/').map_or(rest, |(host, _)| host)
    }
}

/// `https://<host>` or `https://<host>:<port>`, with the host in small letters and without the default port, as a browser writes it in
/// `Origin`. The comparison is of bytes, so another spelling would refuse every page.
fn is_origin(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let (host, port) = rest
        .split_once(':')
        .map_or((rest, None), |(h, p)| (h, Some(p)));
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'));
    let port_ok = port.is_none_or(|p| {
        p != "443" && !p.starts_with('0') && p.parse::<u16>().is_ok() && !p.starts_with('+')
    });
    host_ok && port_ok
}

/// The reader of the declaration.
pub struct Config {
    boundary: Store<BoundaryKind>,
    clients: Store<ClientKind>,
    kept: Mutex<Option<(Instant, Option<Console>)>>,
    limit: Duration,
}

impl Config {
    /// A reader over store@'s socket.
    ///
    /// # Errors
    ///
    /// When a kind is not in the registry.
    pub fn new(store: &Client) -> Result<Self, StoreError> {
        Ok(Self {
            boundary: Store::new(store.clone())?,
            clients: Store::new(store.clone())?,
            kept: Mutex::new(None),
            limit: READ,
        })
    }

    /// The same with another time limit, for a test.
    #[must_use]
    pub const fn with_limit(mut self, limit: Duration) -> Self {
        self.limit = limit;
        self
    }

    /// The console of the installation.
    ///
    /// # Errors
    ///
    /// `REASON_FAILED` with 501 when the installation declares none, and `REASON_UNAVAILABLE` when store@ does not answer.
    pub async fn console(&self) -> Result<Console, ConnectError> {
        // The limit is of the wait for the reader before and of the read together. With a limit of the read alone, callers of a store that
        // hangs would wait one after the other, each for as long as all before it.
        match tokio::time::timeout(self.limit, self.kept()).await {
            Ok(Ok(c)) => c.ok_or_else(no_console),
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "the declaration of the console could not be read");
                Err(refuse(Reason::REASON_UNAVAILABLE))
            }
            Err(_) => {
                tracing::warn!("the declaration of the console was not read in time");
                Err(refuse(Reason::REASON_UNAVAILABLE))
            }
        }
    }

    async fn kept(&self) -> Result<Option<Console>, StoreError> {
        // One reader at a time: callers that come together wait for one read, and do not each make one.
        let mut kept = self.kept.lock().await;
        if let Some((at, c)) = &*kept
            && at.elapsed() < KEEP
        {
            return Ok(c.clone());
        }
        let read = self.read().await?;
        *kept = Some((Instant::now(), read.clone()));
        Ok(read)
    }

    async fn read(&self) -> Result<Option<Console>, StoreError> {
        let b = match self.boundary.get("", ID).await {
            Ok(i) => i.value,
            Err(StoreError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        if b.console_client.is_empty() {
            return Ok(None);
        }
        let c = match self.clients.get("", &b.console_client).await {
            Ok(i) => i.value,
            Err(StoreError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let console = Console::new(&b.issuer, &b.console_client, &c.redirects);
        if console.is_none() {
            tracing::error!(
                "the client of the console has no redirect to {CALLBACK} on one https host"
            );
        }
        Ok(console)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a failed unwrap in a test is the failure
    use super::*;

    fn of(redirects: &[&str]) -> Option<Console> {
        let r: Vec<String> = redirects.iter().map(|s| (*s).to_owned()).collect();
        Console::new("https://sluis.example.org", "console", &r)
    }

    #[test]
    fn the_host_comes_from_the_redirect() {
        let c = of(&["https://console.example.org/callback"]).unwrap();
        assert_eq!(c.origin, "https://console.example.org");
        assert_eq!(c.redirect, "https://console.example.org/callback");
        assert_eq!(c.installation(), "sluis.example.org");
        assert_eq!(
            of(&["https://console.example.org:8443/callback"])
                .unwrap()
                .origin,
            "https://console.example.org:8443"
        );
    }

    #[test]
    fn a_declaration_that_names_no_host_is_no_console() {
        for bad in [
            &[][..],
            &["http://console.example.org/callback"],
            &["https://console.example.org/other"],
            &["https://console.example.org/x/callback"],
            &["https://Console.example.org/callback"],
            &["https://console.example.org:443/callback"],
            &["https://console.example.org:/callback"],
            &["https://console.example.org:99999/callback"],
            &["https://user@console.example.org/callback"],
            &["https:///callback"],
            &[
                "https://a.example.org/callback",
                "https://b.example.org/callback",
            ],
        ] {
            assert_eq!(of(bad), None, "{bad:?}");
        }
        assert_eq!(
            Console::new(
                "http://sluis.example.org",
                "console",
                &["https://c.example.org/callback".into()]
            ),
            None
        );
    }
}

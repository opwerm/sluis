#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure
//! `entry` when an accept fails. It is a test binary of its own: it takes every file descriptor of its process.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use entry::{Config, Front, Sockets};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// With no free file descriptor a connection cannot be accepted. `entry` goes on, and answers once there is one again.
///
/// verifies: REQ-SEC-058
#[tokio::test]
async fn the_socket_answers_after_there_was_no_free_file_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let socket = d.join("entry.sock");
    let cfg = Config {
        boundary: "dev".into(),
        front: Front::Identity,
        socket: socket.clone(),
        socket_mode: 0o600,
        socket_gid: None,
        outside: None,
        sockets: Sockets::under(d, "dev"),
        release: "0.0.0-test".into(),
        bundle: None,
    };
    let me = rustix::process::geteuid().as_raw();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let entry = tokio::spawn(entry::serve_with(
        cfg,
        async move {
            let _ = stopped.await;
        },
        0,
        move |u| (u == me).then_some(("harness-forwarder", 0)),
        Duration::from_secs(3600),
    ));
    for _ in 0..300 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let before = getrlimit(Resource::Nofile);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(256),
            maximum: before.maximum,
        },
    )
    .unwrap();
    // No await between the connection and the last descriptor: the runtime has one thread, so `entry` cannot accept before.
    let mut waiting = UnixStream::connect(&socket).unwrap();
    let mut taken = Vec::new();
    while let Ok(f) = File::open("/dev/null") {
        taken.push(f);
    }
    // `entry` runs now, and its accepts fail.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ended = entry.is_finished();
    drop(taken);
    setrlimit(Resource::Nofile, before).unwrap();
    assert!(!ended, "a failed accept ended entry");

    waiting
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let answer = tokio::task::spawn_blocking(move || {
        waiting
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut raw = Vec::new();
        waiting.read_to_end(&mut raw).unwrap();
        raw
    })
    .await
    .unwrap();
    assert!(
        answer.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&answer)
    );
    drop(stop);
    entry.await.unwrap().unwrap();
}

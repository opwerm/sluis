//! The blob port over a real Unix socket behind sluis's guard, as exporter@'s backup job uses it: the contract (atoom's, `blob/proto`)
//! is the only way in and the caller is known from the socket's peer uid. The driver is atoom's (`atoom-blob-fs`); the guard is sluis's.

#![allow(refining_impl_trait)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // a failed unwrap in a test is the failure

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use atoom_blob::atoom::blob::v1alpha1::{
    BlobGetRequest, BlobServiceClient, CreateRequest, PutRequest,
};
use atoom_blob_fs::Fs;
use atoom_blob_fs::service::Service;
use connectrpc::error::ErrorCode;
use sluis_kit::{Allow, Identities, ServerConfig, dial, refusal_reason};

fn serve(socket: &Path, root: &Path, me_is: &'static str) -> tokio::sync::oneshot::Sender<()> {
    let me = rustix::process::geteuid().as_raw();
    let ids = Identities::with(0, move |uid| (uid == me).then_some((me_is, 0)));
    let cfg = ServerConfig {
        actor: "driver-exporter-fs",
        boundary: "dev".into(),
        socket: socket.to_path_buf(),
        mode: 0o600,
        socket_gid: None,
        allow: Allow::OwnerOnly("exporter"),
        default_deadline: std::time::Duration::from_secs(10),
    };
    // No pointer is declared, as the host opens it (src/main.rs).
    let router = Service(Fs::open(root).unwrap()).router();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(sluis_kit::serve_reading_with(
        cfg,
        sluis_kit::BACKUP_MESSAGE_MAX,
        router,
        async move {
            let _ = rx.await;
        },
        ids,
    ));
    tx
}

async fn up(socket: &Path) {
    for _ in 0..200 {
        if socket.exists() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("no socket");
}

fn root() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    d
}

/// An archive is written once and read back; nothing rewrites it.
#[tokio::test]
async fn the_atoom_driver_smoke_an_object_is_written_once_and_never_rewritten() {
    let (r, s) = (root(), tempfile::tempdir().unwrap());
    let sock = s.path().join("blob.sock");
    let stop = serve(&sock, r.path(), "exporter");
    up(&sock).await;
    let client = dial(&sock);
    let c = BlobServiceClient::new(client.transport(), client.config());
    let create = |data: &[u8]| CreateRequest {
        path: "archive/a".into(),
        data: data.to_vec(),
        ..Default::default()
    };
    c.create(create(b"x")).await.unwrap();
    let again = c.create(create(b"y")).await.unwrap_err();
    assert_eq!(
        (again.code, refusal_reason(&again).as_deref()),
        (ErrorCode::AlreadyExists, Some("taken"))
    );
    let put = c
        .put(PutRequest {
            path: "archive/a".into(),
            data: b"z".to_vec(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(
        (put.code, refusal_reason(&put).as_deref()),
        (ErrorCode::PermissionDenied, Some("rule"))
    );
    let got = c
        .get(BlobGetRequest {
            path: "archive/a".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(got.data, b"x");
    let _ = stop.send(());
}

/// The largest archive goes through in one message and comes back; a message larger than the socket's limit is refused
/// and nothing is written.
#[tokio::test]
async fn an_archive_of_the_largest_size_is_taken_and_a_larger_message_is_not() {
    let (r, s) = (root(), tempfile::tempdir().unwrap());
    let sock = s.path().join("blob.sock");
    let stop = serve(&sock, r.path(), "exporter");
    up(&sock).await;
    let client = dial(&sock);
    let c = BlobServiceClient::new(
        client.transport(),
        client
            .config()
            .with_default_max_message_size(sluis_kit::BACKUP_MESSAGE_MAX),
    );
    let create = |path: &str, n: usize| CreateRequest {
        path: path.into(),
        data: vec![7; n],
        ..Default::default()
    };
    c.create(create("largest", sluis_kit::BACKUP_ARCHIVE_MAX))
        .await
        .unwrap();
    let got = c
        .get(BlobGetRequest {
            path: "largest".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_owned();
    assert_eq!(got.data.len(), sluis_kit::BACKUP_ARCHIVE_MAX);
    let e = c
        .create(create("larger", sluis_kit::BACKUP_MESSAGE_MAX + 1))
        .await
        .unwrap_err();
    assert!(
        matches!(
            e.code,
            ErrorCode::ResourceExhausted | ErrorCode::Unavailable | ErrorCode::Internal
        ),
        "{e:?}"
    );
    assert!(!r.path().join("larger").exists());
    let _ = stop.send(());
}

/// The driver of the next test, alone in its process so that the peak it reads is its own. Without the variables it
/// does nothing.
#[tokio::test]
async fn the_driver_in_its_own_process() {
    let (Ok(sock), Ok(root)) = (std::env::var("PORT_SOCK"), std::env::var("PORT_ROOT")) else {
        return;
    };
    let _stop = serve(Path::new(&sock), Path::new(&root), "exporter");
    std::future::pending::<()>().await;
}

/// The unit of the driver has `MemoryMax=64M`: one create and one read of the largest archive stay below it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_largest_archive_stays_within_the_memory_of_the_unit() {
    let (r, s) = (root(), tempfile::tempdir().unwrap());
    let sock = s.path().join("blob.sock");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_driver_in_its_own_process"])
        .env("PORT_SOCK", &sock)
        .env("PORT_ROOT", r.path())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    up(&sock).await;
    let pid = child.id();
    let at_rest = peak_of(pid);
    let client = dial(&sock);
    let c = BlobServiceClient::new(
        client.transport(),
        client
            .config()
            .with_default_max_message_size(sluis_kit::BACKUP_MESSAGE_MAX),
    );
    let created = c
        .create(CreateRequest {
            path: "largest".into(),
            data: vec![7; sluis_kit::BACKUP_ARCHIVE_MAX],
            ..Default::default()
        })
        .await;
    let got = c
        .get(BlobGetRequest {
            path: "largest".into(),
            ..Default::default()
        })
        .await;
    let peak = peak_of(pid);
    child.kill().unwrap();
    child.wait().unwrap();
    created.unwrap();
    got.unwrap();
    println!("the driver's peak: {peak} KiB, at rest {at_rest} KiB");
    assert!(peak < 64 * 1024, "the peak was {peak} KiB");
}

fn peak_of(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap()
        .parse()
        .unwrap()
}

#[tokio::test]
async fn a_caller_that_is_not_the_owner_is_refused() {
    let (r, s) = (root(), tempfile::tempdir().unwrap());
    let sock = s.path().join("blob.sock");
    let stop = serve(&sock, r.path(), "writer");
    up(&sock).await;
    let client = dial(&sock);
    let c = BlobServiceClient::new(client.transport(), client.config());
    let e = c
        .create(CreateRequest {
            path: "a".into(),
            data: vec![1],
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::PermissionDenied);
    assert!(!r.path().join("a").exists());
    let _ = stop.send(());
}

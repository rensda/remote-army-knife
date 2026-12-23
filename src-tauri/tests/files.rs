//! File-transfer backends (SFTP, SCP fallback) against the in-process test server.

mod support;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use remote_manager_lib::files::fs::{remove_recursive, EntryKind, FsError, FsMode, RemoteFs};
use remote_manager_lib::files::manager::FileSession;
use remote_manager_lib::files::open_remote_fs;
use remote_manager_lib::files::sftp::SftpFs;
use remote_manager_lib::ssh::client::{
    establish, ConnectParams, CredentialReply, CredentialRequest, DisconnectReason, Established, HostKeyQuestion, SshUi,
};
use remote_manager_lib::ssh::manager::Closeable;
use rm_vault::{Auth, Charset, Secret};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

struct TrustAll;

#[async_trait]
impl SshUi for TrustAll {
    async fn host_key(&self, _q: HostKeyQuestion) -> bool {
        true
    }
    async fn credentials(&self, _r: CredentialRequest) -> Option<CredentialReply> {
        None
    }
    fn output(&self, _utf8: Vec<u8>) {}
    fn closed(&self, _reason: DisconnectReason) {}
    fn host_key_trusted(&self, _h: &str, _p: u16, _a: &str, _f: &str) {}
    fn password_to_save(&self, _p: Zeroizing<String>) {}
}

fn params(port: u16) -> ConnectParams {
    ConnectParams {
        host: "127.0.0.1".into(),
        port,
        username: USER.into(),
        auth: Auth::Password { password: Secret::new(PASSWORD.into()) },
        legacy: false,
        charset: Charset::Utf8,
        cols: 80,
        rows: 24,
        can_save: false,
        connect_timeout: Duration::from_secs(15),
        confirmed_key: None,
    }
}

/// `/home/u`: a.txt (3 bytes, 0644), sub/ (0755), link -> a.txt
fn fixture() -> SharedVfs {
    let vfs = new_vfs();
    {
        let mut v = vfs.lock().unwrap();
        v.put("/home/u/a.txt", b"abc", 0o644);
        v.mkdir("/home/u/sub").unwrap();
        v.symlink("/home/u/link", "a.txt").unwrap();
    }
    vfs
}

async fn server(vfs: &SharedVfs, sftp: bool) -> (TestServer, Established) {
    let s = start(ServerOptions { vfs: Some(vfs.clone()), sftp, ..Default::default() }).await;
    let est = establish(&params(s.port), vec![], Arc::new(TrustAll)).await.unwrap();
    (s, est)
}

async fn sftp(vfs: &SharedVfs) -> (TestServer, Established, SftpFs) {
    let (s, est) = server(vfs, true).await;
    let fs = SftpFs::open(&est).await.unwrap().expect("server offers sftp");
    (s, est, fs)
}

fn random(len: usize) -> Vec<u8> {
    let mut x: u32 = 0x1234_5678;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

async fn write_file(fs: &dyn RemoteFs, path: &str, data: &[u8]) {
    let mut w = fs.open_write(path, data.len() as u64).await.unwrap();
    w.write_all(data).await.unwrap();
    w.shutdown().await.unwrap();
}

async fn read_file(fs: &dyn RemoteFs, path: &str) -> Vec<u8> {
    let mut r = fs.open_read(path).await.unwrap();
    let mut out = Vec::new();
    r.read_to_end(&mut out).await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_lists_home_with_kinds_sizes_and_modes() {
    let vfs = fixture();
    let (_s, _est, fs) = sftp(&vfs).await;
    assert_eq!(fs.mode(), FsMode::Sftp);
    assert_eq!(fs.canonicalize(".").await.unwrap(), HOME);
    let list = fs.list(HOME).await.unwrap();
    assert_eq!(list.len(), 3, "{list:?}");
    let get = |n: &str| list.iter().find(|e| e.name == n).unwrap().clone();
    let a = get("a.txt");
    assert_eq!((a.kind, a.size, a.mode.unwrap() & 0o777), (EntryKind::File, 3, 0o644));
    assert_eq!(a.modified, Some(1_700_000_000));
    assert_eq!(get("sub").kind, EntryKind::Dir);
    let link = get("link");
    assert_eq!((link.kind, link.link_target_kind), (EntryKind::Symlink, Some(EntryKind::File)));
    assert_eq!(fs.stat("/home/u/link").await.unwrap().kind, EntryKind::File);
    assert_eq!(fs.lstat("/home/u/link").await.unwrap().kind, EntryKind::Symlink);
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_write_then_read_roundtrip_large() {
    let vfs = fixture();
    let (_s, _est, fs) = sftp(&vfs).await;
    let data = random(5 * 1024 * 1024);
    write_file(&fs, "/home/u/big.bin", &data).await;
    assert_eq!(vfs.lock().unwrap().read("/home/u/big.bin").unwrap(), data);
    assert_eq!(read_file(&fs, "/home/u/big.bin").await, data);
    fs.set_modified("/home/u/big.bin", 1_600_000_000).await.unwrap();
    assert_eq!(vfs.lock().unwrap().stat("/home/u/big.bin").unwrap().mtime, 1_600_000_000);
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_mkdir_rename_remove() {
    let vfs = fixture();
    let (_s, _est, fs) = sftp(&vfs).await;
    fs.mkdir("/home/u/d").await.unwrap();
    assert_eq!(fs.mkdir("/home/u/d").await.unwrap_err(), FsError::Exists);
    vfs.lock().unwrap().put("/home/u/b.txt", b"b", 0o644);
    assert_eq!(fs.rename("/home/u/a.txt", "/home/u/b.txt").await.unwrap_err(), FsError::Exists);
    fs.rename("/home/u/a.txt", "/home/u/c.txt").await.unwrap();
    fs.remove_file("/home/u/c.txt").await.unwrap();
    fs.remove_dir("/home/u/d").await.unwrap();
    let v = vfs.lock().unwrap();
    assert!(!v.exists("/home/u/a.txt") && !v.exists("/home/u/c.txt") && !v.exists("/home/u/d"));
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_errors_map_to_codes() {
    let vfs = fixture();
    vfs.lock().unwrap().put("/home/u/secret/x", b"x", 0o600);
    vfs.lock().unwrap().deny.push("/home/u/secret".into());
    let (_s, _est, fs) = sftp(&vfs).await;
    assert_eq!(fs.list("/nope").await.unwrap_err(), FsError::NotFound);
    assert_eq!(fs.list("/home/u/secret").await.unwrap_err(), FsError::PermissionDenied);
    assert_eq!(fs.open_read("/home/u/secret/x").await.err().unwrap(), FsError::PermissionDenied);
    assert_eq!(FsError::NotFound.code(), "files.not_found");
    assert_eq!(FsError::Io("x".into()).code(), "files.remote_io");
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_removes_symlink_not_target() {
    let vfs = fixture();
    {
        let mut v = vfs.lock().unwrap();
        v.symlink("/home/u/sub/loop", "..").unwrap();
        v.put("/home/u/sub/f.txt", b"f", 0o644);
    }
    let (_s, _est, fs) = sftp(&vfs).await;
    let n = tokio::time::timeout(Duration::from_secs(10), remove_recursive(&fs, "/home/u/sub")).await.unwrap().unwrap();
    assert_eq!(n, 3);
    let v = vfs.lock().unwrap();
    assert!(!v.exists("/home/u/sub"));
    assert!(v.exists("/home/u/a.txt") && v.exists("/home/u/link"));
}

#[tokio::test(flavor = "multi_thread")]
async fn no_sftp_subsystem_returns_none() {
    let vfs = fixture();
    let (_s, est) = server(&vfs, false).await;
    assert!(SftpFs::open(&est).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_drop_fails_transfer_cleanly() {
    let vfs = fixture();
    vfs.lock().unwrap().put("/home/u/huge.bin", &random(20 * 1024 * 1024), 0o644);
    let (s, _est, fs) = sftp(&vfs).await;
    let mut r = fs.open_read("/home/u/huge.bin").await.unwrap();
    let mut first = vec![0u8; 1024 * 1024];
    r.read_exact(&mut first).await.unwrap();
    s.disconnect_all().await;
    let mut rest = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(5), r.read_to_end(&mut rest)).await.expect("read hangs");
    assert!(res.is_err(), "read after disconnect must fail, got {} more bytes", rest.len());
}

// ----- SCP fallback -----------------------------------------------------------------------

async fn scp(vfs: &SharedVfs) -> (TestServer, Established, Arc<dyn RemoteFs>) {
    let (s, est) = server(vfs, false).await;
    let fs = open_remote_fs(&est).await.unwrap();
    (s, est, fs)
}

/// A server whose listings never end gets an error, not all the memory, on both backends;
/// the connection stays usable.
#[tokio::test(flavor = "multi_thread")]
async fn endless_listing_is_cut_off() {
    for sftp in [true, false] {
        let vfs = fixture();
        let (_s, est) = server(&vfs, sftp).await;
        let fs = open_remote_fs(&est).await.unwrap();
        assert_eq!(fs.list(HOME).await.unwrap().len(), 3);
        vfs.lock().unwrap().endless_listing = true;
        let r = tokio::time::timeout(Duration::from_secs(120), fs.list(HOME)).await.expect("listing ends");
        assert_eq!(r.unwrap_err(), FsError::TooMany, "sftp={sftp}");
        assert_eq!(FsError::TooMany.code(), "files.too_many");
        vfs.lock().unwrap().endless_listing = false;
        assert_eq!(fs.list(HOME).await.unwrap().len(), 3, "sftp={sftp}");
        assert_eq!(fs.stat("/home/u/a.txt").await.unwrap().size, 3);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_is_preferred_when_available() {
    let vfs = fixture();
    let (_s, est) = server(&vfs, true).await;
    assert_eq!(open_remote_fs(&est).await.unwrap().mode(), FsMode::Sftp);
}

#[tokio::test(flavor = "multi_thread")]
async fn falls_back_to_scp_and_lists() {
    let vfs = fixture();
    let (_s, _est, fs) = scp(&vfs).await;
    assert_eq!(fs.mode(), FsMode::Scp);
    assert_eq!(fs.canonicalize(".").await.unwrap(), HOME);
    let list = fs.list(HOME).await.unwrap();
    assert_eq!(list.len(), 3, "{list:?}");
    let get = |n: &str| list.iter().find(|e| e.name == n).unwrap().clone();
    let a = get("a.txt");
    assert_eq!((a.kind, a.size, a.mode), (EntryKind::File, 3, Some(0o100644)));
    assert_eq!(a.modified, None);
    assert_eq!(get("sub").kind, EntryKind::Dir);
    let link = get("link");
    assert_eq!((link.kind, link.link_target_kind), (EntryKind::Symlink, Some(EntryKind::File)));
    assert_eq!(fs.stat("/home/u/link").await.unwrap().kind, EntryKind::File);
    assert_eq!(fs.lstat("/home/u/link").await.unwrap().kind, EntryKind::Symlink);
    assert_eq!(fs.lstat("/home/u/link").await.unwrap().name, "link");
}

#[tokio::test(flavor = "multi_thread")]
async fn scp_roundtrip_with_odd_names() {
    let vfs = fixture();
    let (_s, _est, fs) = scp(&vfs).await;
    let data = random(2 * 1024 * 1024);
    let path = "/home/u/it's a ü.txt";
    write_file(fs.as_ref(), path, &data).await;
    assert_eq!(vfs.lock().unwrap().read(path).unwrap(), data);
    assert_eq!(read_file(fs.as_ref(), path).await, data);
    assert_eq!(fs.set_modified(path, 1).await.unwrap_err(), FsError::Unsupported);
}

#[tokio::test(flavor = "multi_thread")]
async fn scp_write_with_wrong_size_fails() {
    let vfs = fixture();
    let (_s, _est, fs) = scp(&vfs).await;
    let mut w = fs.open_write("/home/u/short.bin", 10).await.unwrap();
    w.write_all(b"12345").await.unwrap();
    assert!(w.shutdown().await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn scp_source_rejects_path_in_record() {
    let vfs = fixture();
    // The test shell answers `scp -f` for this file with the header "C0644 3 ../evil".
    vfs.lock().unwrap().put("/home/u/evil-record", b"abc", 0o644);
    let (_s, _est, fs) = scp(&vfs).await;
    let res = match fs.open_read("/home/u/evil-record").await {
        Err(e) => Err(e.code().to_string()),
        Ok(mut r) => {
            let mut out = Vec::new();
            r.read_to_end(&mut out).await.map_err(|e| e.to_string())
        }
    };
    assert!(res.is_err(), "malicious header accepted");
}

#[tokio::test(flavor = "multi_thread")]
async fn scp_errors_map_to_codes() {
    let vfs = fixture();
    vfs.lock().unwrap().put("/home/u/secret/x", b"x", 0o600);
    vfs.lock().unwrap().deny.push("/home/u/secret".into());
    let (_s, _est, fs) = scp(&vfs).await;
    assert_eq!(fs.list("/nope").await.unwrap_err(), FsError::NotFound);
    assert_eq!(fs.list("/home/u/secret").await.unwrap_err(), FsError::PermissionDenied);
    assert_eq!(fs.mkdir("/home/u/sub").await.unwrap_err(), FsError::Exists);
    vfs.lock().unwrap().put("/home/u/b.txt", b"b", 0o644);
    assert_eq!(fs.rename("/home/u/a.txt", "/home/u/b.txt").await.unwrap_err(), FsError::Exists);
    let res = match fs.open_read("/home/u/nope.txt").await {
        Err(e) => Err(e),
        Ok(mut r) => {
            let mut out = Vec::new();
            r.read_to_end(&mut out).await.map(|_| ()).map_err(|_| FsError::Io("read".into()))
        }
    };
    assert!(res.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn scp_mkdir_rename_remove_recursive() {
    let vfs = fixture();
    {
        let mut v = vfs.lock().unwrap();
        v.symlink("/home/u/sub/loop", "..").unwrap();
        v.put("/home/u/sub/f.txt", b"f", 0o644);
    }
    let (_s, _est, fs) = scp(&vfs).await;
    fs.mkdir("/home/u/new").await.unwrap();
    fs.rename("/home/u/a.txt", "/home/u/new/a2.txt").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(10), remove_recursive(fs.as_ref(), "/home/u/sub")).await.unwrap().unwrap();
    assert_eq!(n, 1, "one command for the whole folder");
    fs.remove_file("/home/u/new/a2.txt").await.unwrap();
    fs.remove_dir("/home/u/new").await.unwrap();
    let v = vfs.lock().unwrap();
    assert!(!v.exists("/home/u/sub") && !v.exists("/home/u/new") && v.exists("/home/u/link"));
}

/// A listed name with a path in it never leads out of the folder, on both backends: over SCP
/// the target of a symlink with a line break forges a line of `ls`, over SFTP a hostile
/// server just sends it.
#[tokio::test(flavor = "multi_thread")]
async fn a_forged_name_does_not_lead_out_of_a_deleted_folder() {
    for sftp in [true, false] {
        let vfs = fixture();
        {
            let mut v = vfs.lock().unwrap();
            v.put("/home/u/victim/keep.txt", b"keep", 0o644);
            v.put("/home/u/sub/f.txt", b"f", 0o644);
            v.symlink("/home/u/sub/up", "a\ndrwxr-xr-x 2 0 0 4096 Nov 28 12:00 ../victim").unwrap();
            v.forged_name = sftp.then(|| ("/home/u/sub".into(), "../victim".into()));
        }
        let (_s, est) = server(&vfs, sftp).await;
        let fs = open_remote_fs(&est).await.unwrap();
        let mut names: Vec<String> = fs.list("/home/u/sub").await.unwrap().into_iter().map(|e| e.name).collect();
        names.sort();
        assert_eq!(names, ["f.txt", "up"], "sftp={sftp}");
        assert_eq!(remove_recursive(fs.as_ref(), "/home/u/sub").await.unwrap(), if sftp { 3 } else { 1 }, "sftp={sftp}");
        let v = vfs.lock().unwrap();
        assert!(!v.exists("/home/u/sub") && v.exists("/home/u/victim/keep.txt"), "sftp={sftp}");
    }
}

/// Somebody who may write there replaces the folder by a symlink while it is being deleted:
/// nothing is deleted behind the link, also when the delete is already in a folder below.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_swapped_for_a_link_during_the_delete_is_not_followed() {
    for sftp in [true, false] {
        // Another file to delete in the target, or only an empty folder of the same name.
        for (dir, second) in [("", true), ("/inner", true), ("/inner", false)] {
            let vfs = fixture();
            {
                let mut v = vfs.lock().unwrap();
                v.put(&format!("/home/u/sub{dir}/a"), b"a", 0o644);
                v.mkdir_all(&format!("/home/u/victim{dir}"));
                if second {
                    v.put(&format!("/home/u/sub{dir}/passwd"), b"mine", 0o644);
                    v.put(&format!("/home/u/victim{dir}/passwd"), b"keep", 0o644);
                }
                v.swap = Some(("/home/u/sub".into(), "/home/u/victim".into()));
            }
            let (_s, est) = server(&vfs, sftp).await;
            let fs = open_remote_fs(&est).await.unwrap();
            let r = remove_recursive(fs.as_ref(), "/home/u/sub").await;
            let v = vfs.lock().unwrap();
            let case = format!("sftp={sftp} dir={dir:?} second={second}: {r:?}");
            assert!(v.exists(&format!("/home/u/victim{dir}")), "{case}");
            assert!(!second || v.exists(&format!("/home/u/victim{dir}/passwd")), "{case}");
            // Over SCP the server deletes in one go, before the swap.
            assert_eq!(r.is_ok(), !sftp, "{case}");
        }
    }
}

/// The folder's own path may lead through a link (`/home/u/way` -> `real`).
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_reached_through_a_link_is_deleted() {
    for sftp in [true, false] {
        let vfs = fixture();
        {
            let mut v = vfs.lock().unwrap();
            v.put("/home/u/real/sub/inner/f.txt", b"f", 0o644);
            v.put("/home/u/real/keep.txt", b"k", 0o644);
            v.symlink("/home/u/way", "real").unwrap();
        }
        let (_s, est) = server(&vfs, sftp).await;
        let fs = open_remote_fs(&est).await.unwrap();
        remove_recursive(fs.as_ref(), "/home/u/way/sub").await.unwrap();
        // A link itself goes, its target stays.
        remove_recursive(fs.as_ref(), "/home/u/way").await.unwrap();
        let v = vfs.lock().unwrap();
        assert!(!v.exists("/home/u/real/sub") && !v.exists("/home/u/way") && v.exists("/home/u/real/keep.txt"), "sftp={sftp}");
    }
}

// ----- transfer queue over real SFTP -------------------------------------------------------

mod queue {
    use super::*;
    use remote_manager_lib::files::transfer::{ConflictAnswer, ConflictChoice, Job, TransferEvent, TransferQueue, TransferUi};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Ui(Mutex<Vec<TransferEvent>>);

    #[async_trait]
    impl TransferUi for Ui {
        fn event(&self, e: TransferEvent) {
            self.0.lock().unwrap().push(e);
        }
        async fn conflict(&self, _t: u64, _n: &str, _d: bool) -> ConflictAnswer {
            ConflictAnswer { choice: ConflictChoice::Cancel, all: false }
        }
    }

    async fn wait_finished(ui: &Ui, id: u64) -> (u32, u32) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let found = ui.0.lock().unwrap().iter().find_map(|e| match e {
                TransferEvent::Finished { id: i, files, skipped } if *i == id => Some(Ok((*files, *skipped))),
                TransferEvent::Failed { id: i, code, .. } if *i == id => Some(Err(code.clone())),
                TransferEvent::Cancelled { id: i } if *i == id => Some(Err("cancelled".into())),
                _ => None,
            });
            if let Some(r) = found {
                return r.unwrap();
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sftp_download_and_upload_via_queue() {
        let vfs = fixture();
        {
            let mut v = vfs.lock().unwrap();
            v.put("/home/u/d/one.txt", b"1", 0o644);
            v.put("/home/u/d/two.bin", &random(1_000_000), 0o644);
            v.put("/home/u/d/sub/three.txt", b"3", 0o644);
        }
        let (_s, est) = server(&vfs, true).await;
        let fs = open_remote_fs(&est).await.unwrap();
        let ui = Arc::new(Ui::default());
        let q = TransferQueue::new(fs, ui.clone());
        let local = tempfile::tempdir().unwrap();
        let id = q.enqueue(Job::Download { sources: vec!["/home/u/d".into()], local_dir: local.path().to_path_buf() });
        assert_eq!(wait_finished(&ui, id).await, (3, 0));
        assert_eq!(std::fs::read(local.path().join("d/two.bin")).unwrap(), random(1_000_000));
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("d")], remote_dir: "/home/u/sub".into() });
        assert_eq!(wait_finished(&ui, id).await, (3, 0));
        assert_eq!(vfs.lock().unwrap().read("/home/u/sub/d/sub/three.txt").unwrap(), b"3");
        q.shutdown();
    }

    /// Wait until some of an upload is done.
    async fn begun(ui: &Ui) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while !ui.0.lock().unwrap().iter().any(|e| matches!(e, TransferEvent::Progress { done_bytes: 1.., .. })) {
            assert!(tokio::time::Instant::now() < deadline, "no progress: {:?}", ui.0.lock().unwrap());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// A file tab whose server takes nothing more in the middle of an upload.
    #[tokio::test(flavor = "multi_thread")]
    async fn closing_a_file_tab_ends_the_connection_of_a_server_that_does_not_read() {
        for sftp_on in [true, false] {
            let vfs = fixture();
            let s = start(ServerOptions { vfs: Some(vfs.clone()), sftp: sftp_on, window: 64 << 20, ..Default::default() }).await;
            let relay = relay::Relay::start(s.port).await;
            // Not once the test sees the progress: a fast upload could be over by then.
            relay.stop_reading_after(1 << 20);
            let conn = establish(&params(relay.port), vec![], Arc::new(TrustAll)).await.unwrap();
            let fs = open_remote_fs(&conn).await.unwrap();
            let ui = Arc::new(Ui::default());
            let queue = TransferQueue::new(fs.clone(), ui.clone());
            let local = tempfile::tempdir().unwrap();
            std::fs::write(local.path().join("big.bin"), random(48 << 20)).unwrap();
            queue.enqueue(Job::Upload { sources: vec![local.path().join("big.bin")], remote_dir: HOME.into() });
            begun(&ui).await;
            relay.stopped().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(relay.is_open());
            let watcher = tauri::async_runtime::spawn(async {});
            FileSession { fs, queue, conn, watcher }.close();
            relay.assert_gone().await;
            assert!(!vfs.lock().unwrap().exists("/home/u/big.bin"), "sftp={sftp_on}");
        }
    }

    /// In the middle of an upload the server lets RAK send nothing more and fills the channel,
    /// which RAK does not read meanwhile. Neither the connection nor a task stays behind.
    #[tokio::test(flavor = "multi_thread")]
    async fn closing_a_file_tab_ends_the_connection_of_a_server_that_fills_the_channel() {
        for (sftp_on, messages) in [(true, 300), (false, 300), (true, 0), (false, 0)] {
            println!("sftp={sftp_on} messages={messages}");
            let vfs = fixture();
            let s = start(ServerOptions { vfs: Some(vfs.clone()), sftp: sftp_on, window: 64 << 10, ..Default::default() }).await;
            let relay = relay::Relay::start(s.port).await;
            relay.stop_reading_after(1 << 20);
            let local = tempfile::tempdir().unwrap();
            std::fs::write(local.path().join("big.bin"), random(8 << 20)).unwrap();
            let job = Job::Upload { sources: vec![local.path().join("big.bin")], remote_dir: HOME.into() };
            // On a runtime of its own, to count the tasks RAK leaves behind.
            let rak = tokio::runtime::Runtime::new().unwrap();
            let port = relay.port;
            let session = rak.spawn(async move {
                let conn = establish(&params(port), vec![], Arc::new(TrustAll)).await.unwrap();
                let fs = open_remote_fs(&conn).await.unwrap();
                let ui = Arc::new(Ui::default());
                let queue = TransferQueue::new(fs.clone(), ui.clone());
                queue.enqueue(job);
                begun(&ui).await;
                FileSession { fs, queue, conn, watcher: tauri::async_runtime::spawn(async {}) }
            });
            let session = session.await.unwrap();
            relay.stopped().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            let server = s.shared.sessions.lock().unwrap().last().unwrap().clone();
            let channel = s.shared.last_channel.lock().unwrap().unwrap();
            for _ in 0..messages {
                server.data(channel, vec![0xff; 64]).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(relay.is_open());
            session.close();
            drop(session);
            relay.assert_gone().await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            while rak.metrics().num_alive_tasks() > 0 {
                assert!(tokio::time::Instant::now() < deadline, "{} tasks left", rak.metrics().num_alive_tasks());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            rak.shutdown_background();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replace_overwrites_files_on_both_backends() {
    for sftp_on in [true, false] {
        let vfs = fixture();
        vfs.lock().unwrap().put("/home/u/b.txt", b"old", 0o644);
        let (_s, est) = server(&vfs, sftp_on).await;
        let fs = open_remote_fs(&est).await.unwrap();
        fs.replace("/home/u/a.txt", "/home/u/b.txt").await.unwrap();
        {
            let v = vfs.lock().unwrap();
            assert_eq!(v.read("/home/u/b.txt").unwrap(), b"abc", "sftp={sftp_on}");
            assert!(!v.exists("/home/u/a.txt"));
        }
        assert!(fs.replace("/home/u/b.txt", "/home/u/sub").await.is_err(), "never onto a folder, sftp={sftp_on}");
    }
}

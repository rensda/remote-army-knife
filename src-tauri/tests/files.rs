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
use support::vfs::Modes;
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
    let mut w = fs.open_write(path, data.len() as u64, None).await.unwrap();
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
    let mut w = fs.open_write("/home/u/old.txt", 3, None).await.unwrap();
    w.write_all(b"old").await.unwrap();
    w.set_modified(1_600_000_000).await.unwrap();
    w.shutdown().await.unwrap();
    let v = vfs.lock().unwrap();
    assert_eq!(v.stat("/home/u/old.txt").unwrap().mtime, 1_600_000_000);
    assert!(v.setstat_paths.is_empty(), "through the open file, never by its path");
}

/// A new file never writes to one that is there, nor to what a link there points to.
#[tokio::test(flavor = "multi_thread")]
async fn sftp_creates_a_file_only_under_a_free_name() {
    let vfs = fixture();
    vfs.lock().unwrap().symlink("/home/u/dangling", "not yet").unwrap();
    let (_s, _est, fs) = sftp(&vfs).await;
    for name in ["a.txt", "link", "dangling", "sub"] {
        let r = fs.open_write(&format!("/home/u/{name}"), 1, None).await;
        assert_eq!(r.err(), Some(FsError::Exists), "{name}");
    }
    let v = vfs.lock().unwrap();
    assert_eq!(v.read("/home/u/a.txt").unwrap(), b"abc");
    assert!(!v.exists("/home/u/not yet"));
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
    let mut w = fs.open_write("/home/u/b.txt", 1, None).await.unwrap();
    assert_eq!(w.set_modified(1).await.unwrap_err(), FsError::Unsupported);
}

#[tokio::test(flavor = "multi_thread")]
async fn scp_write_with_wrong_size_fails() {
    let vfs = fixture();
    let (_s, _est, fs) = scp(&vfs).await;
    let mut w = fs.open_write("/home/u/short.bin", 10, None).await.unwrap();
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
            ConflictAnswer { choice: ConflictChoice::Overwrite, all: false }
        }
    }

    async fn wait_finished(ui: &Ui, id: u64) -> (u32, u32) {
        wait_end(ui, id).await.unwrap()
    }

    async fn wait_end(ui: &Ui, id: u64) -> Result<(u32, u32), String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let found = ui.0.lock().unwrap().iter().find_map(|e| match e {
                TransferEvent::Finished { id: i, files, skipped } if *i == id => Some(Ok((*files, *skipped))),
                TransferEvent::Failed { id: i, code, .. } if *i == id => Some(Err(code.clone())),
                TransferEvent::Cancelled { id: i } if *i == id => Some(Err("cancelled".into())),
                _ => None,
            });
            if let Some(r) = found {
                return r;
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

    /// Upload a file over the link `/home/u/sub/f`. That has to fail, and before any of it is sent.
    async fn refused(vfs: &SharedVfs, sftp_on: bool) -> String {
        let (_s, est) = server(vfs, sftp_on).await;
        let ui = Arc::new(Ui::default());
        let q = TransferQueue::new(open_remote_fs(&est).await.unwrap(), ui.clone());
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("f"), b"new").unwrap();
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("f")], remote_dir: "/home/u/sub".into() });
        let code = wait_end(&ui, id).await.unwrap_err();
        let sent = ui.0.lock().unwrap().iter().any(|e| matches!(e, TransferEvent::Progress { done_bytes: 1.., .. }));
        assert!(!sent, "sftp={sftp_on}: {code}");
        let v = vfs.lock().unwrap();
        assert_eq!(v.lstat("/home/u/sub/f").unwrap().kind, vfs::VKind::Link, "sftp={sftp_on}");
        assert_eq!(v.list("/home/u/sub").unwrap().len(), 1, "sftp={sftp_on}: no temp file left");
        code
    }

    /// SFTP replaces the link; over SCP that cannot work, and nobody waits for a large file first.
    #[tokio::test(flavor = "multi_thread")]
    async fn scp_refuses_a_link_to_a_folder_before_it_sends_the_file() {
        let vfs = fixture();
        {
            let mut v = vfs.lock().unwrap();
            v.mkdir("/home/u/d").unwrap();
            v.symlink("/home/u/sub/f", "/home/u/d").unwrap();
        }
        assert_eq!(refused(&vfs, false).await, "files.exists");
        assert!(vfs.lock().unwrap().list("/home/u/d").unwrap().is_empty());
    }

    /// Somebody who may write in the folder puts a link where RAK creates its temp file. It must
    /// lead the upload nowhere: not to the file behind it, and not under the real name.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_in_place_of_the_temp_file_is_not_followed() {
        for sftp_on in [true, false] {
            let vfs = fixture();
            {
                let mut v = vfs.lock().unwrap();
                v.put("/home/u/victim", b"keep", 0o644);
                v.plant = Some(("/home/u/sub/.new.txt.rmpart".into(), "/home/u/victim".into()));
            }
            let (_s, est) = server(&vfs, sftp_on).await;
            let ui = Arc::new(Ui::default());
            let q = TransferQueue::new(open_remote_fs(&est).await.unwrap(), ui.clone());
            let local = tempfile::tempdir().unwrap();
            std::fs::write(local.path().join("new.txt"), b"uploaded").unwrap();
            let id = q.enqueue(Job::Upload { sources: vec![local.path().join("new.txt")], remote_dir: "/home/u/sub".into() });
            assert_eq!(wait_finished(&ui, id).await, (1, 0));
            let v = vfs.lock().unwrap();
            assert_eq!(v.read("/home/u/victim").unwrap(), b"keep", "sftp={sftp_on}");
            assert_eq!(v.stat("/home/u/victim").unwrap().mtime, v.now, "sftp={sftp_on}");
            assert_eq!(v.lstat("/home/u/sub/new.txt").unwrap().kind, vfs::VKind::File, "sftp={sftp_on}");
            assert_eq!(v.read("/home/u/sub/new.txt").unwrap(), b"uploaded", "sftp={sftp_on}");
            assert!(v.setstat_paths.is_empty(), "sftp={sftp_on}");
        }
    }

    /// Upload `new` over `/home/u/sub/f`, which `setup` prepares. Nobody may be allowed more
    /// than before, at no time.
    async fn overwrite(sftp_on: bool, setup: impl Fn(&mut Vfs)) -> SharedVfs {
        let vfs = fixture();
        let old = {
            let mut v = vfs.lock().unwrap();
            v.put("/home/u/sub/f", b"old", 0o644);
            setup(&mut v);
            v.mode_log.clear();
            v.stat("/home/u/sub/f").ok()
        };
        let (_s, est) = server(&vfs, sftp_on).await;
        let ui = Arc::new(Ui::default());
        let q = TransferQueue::new(open_remote_fs(&est).await.unwrap(), ui.clone());
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("f"), b"new").unwrap();
        let id = q.enqueue(Job::Upload { sources: vec![local.path().join("f")], remote_dir: "/home/u/sub".into() });
        assert_eq!(wait_finished(&ui, id).await, (1, 0));
        {
            let v = vfs.lock().unwrap();
            assert_eq!(v.lstat("/home/u/sub/f").unwrap().kind, vfs::VKind::File);
            assert_eq!(v.read("/home/u/sub/f").unwrap(), b"new");
            assert_eq!(v.list("/home/u/sub").unwrap().len(), 1, "no temp file left");
            assert!(v.setstat_paths.is_empty());
            let old = old.filter(|_| matches!(v.modes, Modes::Posix | Modes::KeepsOwner));
            for (old, (mode, gid)) in old.iter().flat_map(|old| v.mode_log.iter().map(move |new| (old, new))) {
                let (group, others) = ((old.mode >> 3) & 7, old.mode & 7);
                let (group, others) = if *gid == old.gid { (group, others) } else { (group & others, group & others) };
                let wider = ((mode >> 3) & 7 & !group) | (mode & 7 & !others) | (mode & 0o7000);
                assert_eq!(wider, 0, "sftp={sftp_on}: {mode:o} of group {gid} for {:o} of {}", old.mode, old.gid);
            }
        }
        vfs
    }

    /// Mode, owner and group of the uploaded file.
    fn access(vfs: &SharedVfs) -> (u32, u32, u32) {
        let m = vfs.lock().unwrap().stat("/home/u/sub/f").unwrap();
        (m.mode & 0o7777, m.uid, m.gid)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_overwritten_file_keeps_its_mode() {
        type Whose = (u32, u32);
        const ME: Whose = (1000, 1000);
        const WEB: u32 = 33;
        // login, its other groups, the file there, then what it is after SFTP and after SCP
        type Case<'a> = (Whose, &'a [u32], u32, Whose, (u32, u32, u32), (u32, u32, u32));
        let cases: [Case; 13] = [
            (ME, &[], 0o600, ME, (0o600, 1000, 1000), (0o600, 1000, 1000)),
            (ME, &[], 0o640, ME, (0o640, 1000, 1000), (0o640, 1000, 1000)),
            (ME, &[], 0o644, ME, (0o644, 1000, 1000), (0o644, 1000, 1000)),
            (ME, &[], 0o755, ME, (0o755, 1000, 1000), (0o755, 1000, 1000)),
            (ME, &[], 0o400, ME, (0o400, 1000, 1000), (0o400, 1000, 1000)),
            (ME, &[], 0o6755, ME, (0o755, 1000, 1000), (0o755, 1000, 1000)),
            // Over SCP the server's umask (022) applies.
            (ME, &[], 0o664, ME, (0o664, 1000, 1000), (0o644, 1000, 1000)),
            // The group is given back through the open file, which SCP does not have.
            (ME, &[WEB], 0o640, (1000, WEB), (0o640, 1000, WEB), (0o600, 1000, 1000)),
            (ME, &[], 0o640, (1000, WEB), (0o600, 1000, 1000), (0o600, 1000, 1000)),
            (ME, &[], 0o664, (1000, WEB), (0o644, 1000, 1000), (0o644, 1000, 1000)),
            (ME, &[], 0o604, (1000, WEB), (0o600, 1000, 1000), (0o600, 1000, 1000)),
            // Somebody else's file: only root can give it back.
            (ME, &[WEB], 0o660, (1001, WEB), (0o660, 1000, WEB), (0o600, 1000, 1000)),
            ((0, 0), &[], 0o640, (WEB, WEB), (0o640, WEB, WEB), (0o600, 0, 0)),
        ];
        for (login, groups, mode, whose, sftp, scp) in cases {
            for (sftp_on, want) in [(true, sftp), (false, scp)] {
                let vfs = overwrite(sftp_on, |v| {
                    v.set_access("/home/u/sub/f", mode, whose).unwrap();
                    (v.login, v.groups) = (login, groups.to_vec());
                })
                .await;
                assert_eq!(access(&vfs), want, "sftp={sftp_on} {mode:o} of {whose:?} by {login:?}");
            }
        }
    }

    /// SCP cannot give the group back, and which one a new file gets depends on the server: that
    /// of the login or (BSD) that of the folder. So both have to be the old one.
    #[tokio::test(flavor = "multi_thread")]
    async fn scp_keeps_the_rights_of_a_group_only_if_it_is_surely_the_same() {
        for (login, folder, whose) in [(1000, 33, 33), (33, 1000, 33), (1000, 33, 1000), (33, 1000, 1000)] {
            let vfs = overwrite(false, |v| {
                v.set_access("/home/u/sub", 0o755, (1000, folder)).unwrap();
                v.set_access("/home/u/sub/f", 0o640, (1000, whose)).unwrap();
                v.login = (1000, login);
            })
            .await;
            assert_eq!(access(&vfs), (0o600, 1000, login), "login {login}, folder {folder}, file {whose}");
        }
    }

    /// With an ACL on the file, the mode shows the most that it allows anybody and not what the
    /// group may do; with one on the folder, a new file may get it. `ls` shows that there is one.
    #[tokio::test(flavor = "multi_thread")]
    async fn scp_gives_the_group_nothing_an_acl_may_have_denied() {
        for (path, mode, want) in [("/home/u/sub/f", 0o640, 0o600), ("/home/u/sub/f", 0o644, 0o644), ("/home/u/sub", 0o640, 0o600)] {
            let vfs = overwrite(false, |v| {
                v.set_access("/home/u/sub/f", mode, (1000, 1000)).unwrap();
                v.acl.push(path.into());
            })
            .await;
            assert_eq!(access(&vfs), (want, 1000, 1000), "{path} {mode:o}");
        }
    }

    /// In a folder with the setgid bit a new file has the folder's group from the start.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_overwritten_file_keeps_its_mode_in_a_folder_for_a_group() {
        for sftp_on in [true, false] {
            let vfs = overwrite(sftp_on, |v| {
                v.set_access("/home/u/sub", 0o2770, (0, 33)).unwrap();
                v.set_access("/home/u/sub/f", 0o640, (1000, 33)).unwrap();
            })
            .await;
            assert_eq!(access(&vfs), (0o640, 1000, 33), "sftp={sftp_on}");
        }
    }

    /// A link is replaced by the file, which gets the mode of the file the link led to.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_in_place_of_a_link_gets_the_mode_behind_it() {
        for sftp_on in [true, false] {
            let link = |v: &mut Vfs| {
                v.remove("/home/u/sub/f").unwrap();
                v.symlink("/home/u/sub/f", "/home/u/secret").unwrap();
            };
            let vfs = overwrite(sftp_on, |v| {
                v.put("/home/u/secret", b"key", 0o600);
                link(v);
            })
            .await;
            assert_eq!(access(&vfs), (0o600, 1000, 1000), "sftp={sftp_on}");
            assert_eq!(vfs.lock().unwrap().read("/home/u/secret").unwrap(), b"key", "sftp={sftp_on}");
            let dangling = overwrite(sftp_on, link).await;
            assert_eq!(access(&dangling), (0o644, 1000, 1000), "sftp={sftp_on}");
        }
        // Over SFTP also a link to a folder, which has no mode for a file.
        let vfs = overwrite(true, |v| {
            v.remove("/home/u/sub/f").unwrap();
            v.symlink("/home/u/sub/f", "/home/u").unwrap();
        })
        .await;
        assert_eq!(access(&vfs), (0o644, 1000, 1000));
    }

    /// If RAK may not look at the file behind a link, it does not know who may read the new one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_is_not_overwritten_if_the_mode_behind_it_is_unknown() {
        for sftp_on in [true, false] {
            let vfs = fixture();
            {
                let mut v = vfs.lock().unwrap();
                v.put("/home/u/secret", b"key", 0o600);
                v.symlink("/home/u/sub/f", "/home/u/secret").unwrap();
                v.deny.push("/home/u/secret".into());
            }
            assert_eq!(refused(&vfs, sftp_on).await, "files.permission_denied", "sftp={sftp_on}");
        }
    }

    /// Servers without POSIX modes: an upload works as before, nobody promised anything there.
    #[tokio::test(flavor = "multi_thread")]
    async fn overwriting_works_on_servers_that_do_not_know_modes() {
        for (modes, mode, want) in [
            (Modes::Silent, 0o600, 0o644),
            (Modes::Fixed, 0o600, 0o644),
            // Says yes to the group and does not change it: checked, so the group gets nothing.
            (Modes::KeepsOwner, 0o640, 0o600),
        ] {
            let vfs = overwrite(true, |v| {
                v.set_access("/home/u/sub/f", mode, (1000, 33)).unwrap();
                v.modes = modes;
            })
            .await;
            assert_eq!(access(&vfs), (want, 1000, 1000), "{modes:?}");
        }
    }

    /// Decided: a new file gets the server's default mode, whatever the local file has.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_file_gets_the_default_mode_of_the_server() {
        for sftp_on in [true, false] {
            let vfs = overwrite(sftp_on, |v| v.remove("/home/u/sub/f").map(|_| v.put("/home/u/other", b"", 0o600)).unwrap()).await;
            assert_eq!(access(&vfs), (0o644, 1000, 1000), "sftp={sftp_on}");
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_private_file_stays_private_when_downloaded() {
        use std::os::unix::fs::MetadataExt;
        for sftp_on in [true, false] {
            let vfs = fixture();
            {
                let mut v = vfs.lock().unwrap();
                v.put("/home/u/d/key", b"key", 0o600);
                v.put("/home/u/d/web", b"key", 0o640);
                v.set_access("/home/u/d", 0o750, (1000, 1000)).unwrap();
                v.symlink("/home/u/d/link", "key").unwrap();
            }
            let (_s, est) = server(&vfs, sftp_on).await;
            let ui = Arc::new(Ui::default());
            let q = TransferQueue::new(open_remote_fs(&est).await.unwrap(), ui.clone());
            let local = tempfile::tempdir().unwrap();
            let id = q.enqueue(Job::Download { sources: vec!["/home/u/d".into()], local_dir: local.path().to_path_buf() });
            assert_eq!(wait_finished(&ui, id).await, (3, 0));
            for (name, want) in [("d", 0o700), ("d/key", 0o600), ("d/web", 0o600), ("d/link", 0o600)] {
                assert_eq!(local.path().join(name).metadata().unwrap().mode() & 0o7777, want, "sftp={sftp_on} {name}");
            }
        }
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

/// `mv` moves a file into the folder a link points to. SFTP replaces the link itself.
#[tokio::test(flavor = "multi_thread")]
async fn replace_never_moves_a_file_into_a_linked_folder() {
    for sftp_on in [true, false] {
        let vfs = fixture();
        vfs.lock().unwrap().symlink("/home/u/way", "sub").unwrap();
        let (_s, est) = server(&vfs, sftp_on).await;
        let fs = open_remote_fs(&est).await.unwrap();
        let r = fs.replace("/home/u/a.txt", "/home/u/way").await;
        assert_eq!(r, if sftp_on { Ok(()) } else { Err(FsError::Exists) });
        let v = vfs.lock().unwrap();
        assert!(v.list("/home/u/sub").unwrap().is_empty(), "sftp={sftp_on}");
        assert_eq!(v.exists("/home/u/a.txt"), !sftp_on);
    }
}

/// If the server does not say where a link leads, it may be a folder.
#[tokio::test(flavor = "multi_thread")]
async fn scp_replaces_no_link_that_leads_to_nobody_knows_what() {
    let vfs = fixture();
    {
        let mut v = vfs.lock().unwrap();
        v.symlink("/home/u/way", "sub").unwrap();
        v.symlink("/home/u/dangling", "nothing").unwrap();
        v.deny.push("/home/u/sub".into());
    }
    let (_s, _est, fs) = scp(&vfs).await;
    assert_eq!(fs.replace("/home/u/a.txt", "/home/u/way").await, Err(FsError::PermissionDenied));
    fs.replace("/home/u/a.txt", "/home/u/dangling").await.unwrap();
    let v = vfs.lock().unwrap();
    assert_eq!(v.lstat("/home/u/way").unwrap().kind, vfs::VKind::Link);
    assert_eq!(v.read("/home/u/dangling").unwrap(), b"abc");
}

/// Between the look at the target and `mv`, somebody else puts a folder there, or a link to one.
#[tokio::test(flavor = "multi_thread")]
async fn scp_never_moves_a_file_into_a_folder_that_appears_at_the_last_moment() {
    for (rename, planted, moved) in [(false, "sub", true), (false, "", false), (true, "sub", true), (true, "", false)] {
        let vfs = fixture();
        vfs.lock().unwrap().plant = Some(("/home/u/new.txt".into(), planted.into()));
        let (_s, _est, fs) = scp(&vfs).await;
        let (from, to) = ("/home/u/a.txt", "/home/u/new.txt");
        let r = if rename { fs.rename(from, to).await } else { fs.replace(from, to).await };
        let case = format!("rename={rename} {planted:?}: {r:?}");
        assert_eq!(r.is_ok(), moved, "{case}");
        let v = vfs.lock().unwrap();
        assert!(v.plant.is_none(), "{case}");
        assert!(v.list("/home/u/sub").unwrap().is_empty(), "{case}");
        assert_eq!(v.exists(from), !moved, "{case}");
        assert_eq!(v.lstat(to).unwrap().kind, if moved { vfs::VKind::File } else { vfs::VKind::Dir }, "{case}");
        assert!(moved || v.list(to).unwrap().is_empty(), "{case}");
    }
}

/// Where `mv` does not know `-T`, the last look at the target is part of the command that moves.
#[tokio::test(flavor = "multi_thread")]
async fn scp_looks_once_more_where_mv_does_not_know_t() {
    for (rename, planted) in [(false, "sub"), (false, ""), (true, "sub"), (true, "")] {
        let vfs = fixture();
        {
            let mut v = vfs.lock().unwrap();
            v.plain_mv = true;
            v.plant = Some(("/home/u/new.txt".into(), planted.into()));
        }
        let (_s, _est, fs) = scp(&vfs).await;
        let (from, to) = ("/home/u/a.txt", "/home/u/new.txt");
        let r = if rename { fs.rename(from, to).await } else { fs.replace(from, to).await };
        assert_eq!(r, Err(FsError::Exists), "rename={rename} {planted:?}");
        let v = vfs.lock().unwrap();
        assert!(v.plant.is_none() && v.exists(from), "rename={rename} {planted:?}");
        assert!(v.list(to).unwrap().is_empty(), "rename={rename} {planted:?}");
    }
}

/// What the login shell prints is not taken for an answer of `mv`.
#[tokio::test(flavor = "multi_thread")]
async fn scp_is_not_fooled_by_a_login_shell_that_prints_something() {
    for rename in [false, true] {
        let (from, to) = ("/home/u/a.txt", "/home/u/new.txt");
        // The same line each time does not mean that `mv` knows `-T` ...
        let vfs = fixture();
        {
            let mut v = vfs.lock().unwrap();
            v.plain_mv = true;
            v.shell_noise = vec!["sh: /opt/env.sh: No such file or directory".into()];
        }
        let (_s, _est, fs) = scp(&vfs).await;
        let r = if rename { fs.rename(from, to).await } else { fs.replace(from, to).await };
        assert_eq!(r, Ok(()), "rename={rename}");
        assert_eq!(vfs.lock().unwrap().read(to).unwrap(), b"abc", "rename={rename}");

        // ... and another one each time does not mean that it does not.
        let vfs = fixture();
        {
            let mut v = vfs.lock().unwrap();
            v.shell_noise = vec!["session 1".into(), "session 2".into()];
            v.plant = Some((to.into(), "".into()));
        }
        let (_s, _est, fs) = scp(&vfs).await;
        let r = if rename { fs.rename(from, to).await } else { fs.replace(from, to).await };
        // The error is the one of `mv -fT`: nothing else was tried.
        assert!(matches!(&r, Err(FsError::Io(e)) if e.contains("Is a directory")), "rename={rename} {r:?}");
        let v = vfs.lock().unwrap();
        assert!(v.exists(from) && v.list(to).unwrap().is_empty(), "rename={rename}");
    }
}

/// If the server does not say whether the new name is free, it may be taken.
#[tokio::test(flavor = "multi_thread")]
async fn scp_renames_nothing_to_a_name_that_may_be_taken() {
    let vfs = fixture();
    vfs.lock().unwrap().deny.push("/home/u/new.txt".into());
    let (_s, _est, fs) = scp(&vfs).await;
    assert_eq!(fs.rename("/home/u/a.txt", "/home/u/new.txt").await, Err(FsError::PermissionDenied));
    assert!(vfs.lock().unwrap().exists("/home/u/a.txt"));
}

/// `mv -T` is not in POSIX: without it uploads and renames work as before.
#[tokio::test(flavor = "multi_thread")]
async fn scp_replaces_files_where_mv_does_not_know_t() {
    let vfs = fixture();
    {
        let mut v = vfs.lock().unwrap();
        v.plain_mv = true;
        v.put("/home/u/b.txt", b"old", 0o644);
    }
    let (_s, _est, fs) = scp(&vfs).await;
    fs.replace("/home/u/a.txt", "/home/u/b.txt").await.unwrap();
    fs.replace("/home/u/b.txt", "/home/u/new.txt").await.unwrap();
    assert_eq!(fs.replace("/home/u/new.txt", "/home/u/sub").await, Err(FsError::Exists));
    assert_eq!(fs.replace("/home/u/nope", "/home/u/new.txt").await, Err(FsError::NotFound));
    fs.rename("/home/u/new.txt", "/home/u/c.txt").await.unwrap();
    fs.rename("/home/u/sub", "/home/u/dir").await.unwrap();
    assert_eq!(fs.rename("/home/u/c.txt", "/home/u/dir").await, Err(FsError::Exists));
    let v = vfs.lock().unwrap();
    assert_eq!(v.read("/home/u/c.txt").unwrap(), b"abc");
    assert!(v.list("/home/u/dir").unwrap().is_empty() && !v.exists("/home/u/sub"));
    assert!(!v.exists("/home/u/a.txt") && !v.exists("/home/u/b.txt"));
}

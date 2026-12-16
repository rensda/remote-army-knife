//! Windows Hello through `KeyCredentialManager` (WinRT `Windows.Security.Credentials`).
//!
//! Each enrolment has its own key credential (`RAK-vault-unlock-<id>`): an RSA-2048 key in
//! the TPM (or software, where Windows has no TPM), usable only after Windows Hello
//! verified the user (face, fingerprint or PIN). The platform secret is its signature over a
//! random 32-byte challenge kept in the blob. Windows signs with PKCS#1 v1.5, which is
//! deterministic, so the same challenge always gives the same secret; enrolment checks that
//! (see `rsa_check`). Without the credential, i.e. without Windows Hello on this PC and this
//! account, the wrapped key cannot be opened. Same approach as KeePassXC's quick unlock.
//!
//! Pitfalls handled as Chromium does (`crypto/user_verifying_key_win.cc`):
//! - The calls block until the user answered: they run on a worker thread (the command's
//!   blocking task), in the multithreaded COM apartment, never on the UI thread.
//! - From a Win32 app the Windows Hello dialog opens behind the other windows (a Windows
//!   bug). While a prompt is open, a helper thread looks for the dialog's window
//!   ("Credential Dialog Xaml Host") and brings it to the front. The `…ForWindowAsync`
//!   variants that take an owner window are not in the metadata of the `windows` crate line
//!   this app is pinned to (0.62).
//! - A cancelled prompt (or "use password instead") is not an error of the enrolment.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use windows::core::{Array, HSTRING};
use windows::Security::Credentials::{KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
use windows::Security::Cryptography::Core::CryptographicPublicKeyBlobType;
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Storage::Streams::IBuffer;
use zeroize::{Zeroize, Zeroizing};

use super::rsa_check::is_pkcs1v15_sha256;
use super::{Availability, BioError, BiometricProvider, Enrolled, Method, PlatformSecret};

pub struct WindowsHello;

/// COM for this thread (multithreaded apartment), undone when dropped. A thread that is
/// already in an apartment keeps it.
struct Com(bool);

impl Com {
    fn init() -> Com {
        use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
        // SAFETY: plain call with a null reserved pointer; balanced by CoUninitialize in drop.
        let hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as _) };
        Com(hr >= 0)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: only after a successful CoInitializeEx on this very thread.
            unsafe { windows_sys::Win32::System::Com::CoUninitialize() };
        }
    }
}

/// Brings the Windows Hello dialog to the front while a prompt is open (see the module
/// docs). Stops when dropped.
struct Foregrounder {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Foregrounder {
    fn start() -> Foregrounder {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::Builder::new()
            .name("rak-hello-front".into())
            .spawn(move || {
                use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow};
                let class: Vec<u16> = "Credential Dialog Xaml Host".encode_utf16().chain(Some(0)).collect();
                let mut found = false;
                let mut tries = 0u32;
                while !flag.load(Ordering::Relaxed) {
                    // SAFETY: a NUL-terminated class name, no window name.
                    let hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
                    if !hwnd.is_null() {
                        // Again later too: a failed attempt shows the dialog anew.
                        // SAFETY: a window handle FindWindowW just returned.
                        unsafe { SetForegroundWindow(hwnd) };
                        found = true;
                    }
                    tries += 1;
                    // Like Chromium: every 100 ms for 4 s until it appears, then every 500 ms.
                    if !found && tries > 40 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(if found { 500 } else { 100 }));
                }
            })
            .ok();
        Foregrounder { stop, thread }
    }
}

impl Drop for Foregrounder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn failed(e: windows::core::Error) -> BioError {
    BioError::Failed(format!("WinRT {:#010x}", e.code().0))
}

fn status(s: KeyCredentialStatus) -> Result<(), BioError> {
    match s {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => Err(BioError::Canceled),
        KeyCredentialStatus::SecurityDeviceLocked => Err(BioError::Locked),
        KeyCredentialStatus::NotFound => Err(BioError::Gone),
        other => Err(BioError::Failed(format!("KeyCredentialStatus {}", other.0))),
    }
}

/// The bytes of a WinRT buffer; the copy WinRT made is wiped.
fn bytes(buf: &IBuffer) -> Result<Zeroizing<Vec<u8>>, BioError> {
    let mut arr = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(buf, &mut arr).map_err(failed)?;
    let out = Zeroizing::new(arr.to_vec());
    (*arr).zeroize();
    Ok(out)
}

/// Sign `data` with `cred`: the Windows Hello prompt.
fn sign(cred: &KeyCredential, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError> {
    let buf = CryptographicBuffer::CreateFromByteArray(data).map_err(failed)?;
    let _front = Foregrounder::start();
    let r = cred.RequestSignAsync(&buf).and_then(|op| op.join()).map_err(failed)?;
    status(r.Status().map_err(failed)?)?;
    bytes(&r.Result().map_err(failed)?)
}

impl BiometricProvider for WindowsHello {
    fn method(&self) -> Option<Method> {
        Some(Method::WindowsHello)
    }

    fn availability(&self) -> Availability {
        let _com = Com::init();
        match KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()) {
            Ok(true) => Availability::Available,
            // No Windows Hello PIN set up for this account (or turned off by policy).
            Ok(false) => Availability::NotSetUp,
            Err(_) => Availability::Unsupported,
        }
    }

    fn enroll(&self, name: &str, _reason: &str) -> Result<Enrolled, BioError> {
        let _com = Com::init();
        let name = HSTRING::from(name);
        let created = {
            let _front = Foregrounder::start();
            KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::ReplaceExisting)
                .and_then(|op| op.join())
                .map_err(failed)?
        };
        status(created.Status().map_err(failed)?)?;
        let cred = created.Credential().map_err(failed)?;
        let mut challenge = [0u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| BioError::Failed("no random numbers".into()))?;
        let undo = |e: BioError| {
            let _ = KeyCredentialManager::DeleteAsync(&name).and_then(|op| op.join());
            e
        };
        let signature = sign(&cred, &challenge).map_err(undo)?;
        let public = cred
            .RetrievePublicKeyWithBlobType(CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo)
            .map_err(failed)
            .and_then(|b| bytes(&b))
            .map_err(undo)?;
        // The secret must come out the same at every unlock.
        if !is_pkcs1v15_sha256(&public, &challenge, &signature) {
            return Err(undo(BioError::Unsupported));
        }
        Ok(Enrolled { secret: signature, data: challenge.to_vec() })
    }

    fn unlock(&self, name: &str, data: &[u8], _reason: &str) -> Result<PlatformSecret, BioError> {
        let _com = Com::init();
        let opened = KeyCredentialManager::OpenAsync(&HSTRING::from(name)).and_then(|op| op.join()).map_err(failed)?;
        status(opened.Status().map_err(failed)?)?;
        let cred = opened.Credential().map_err(failed)?;
        sign(&cred, data)
    }

    fn remove(&self, name: &str) -> Result<(), BioError> {
        let _com = Com::init();
        // Also fails for a name that is not there; either way it is gone afterwards.
        if let Err(e) = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|op| op.join()) {
            tracing::debug!(code = e.code().0, "Windows Hello credential not deleted (maybe gone already)");
        }
        Ok(())
    }
}

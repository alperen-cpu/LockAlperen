//! Windows transport for the browser extension.
//!
//! Browser -> native host (this same binary; Chrome starts it with the
//! extension's origin as the first argument) -> named pipe -> the running
//! app. Nothing listens on the network (KeePassHttp, KeePassRPC and Trend
//! Micro's local servers were the classic failures).
//!
//! The pipe, `\\.\pipe\<app id>.bridge.<user SID>`:
//! - DACL: only the current user (protected, no inherited entries);
//! - `PIPE_REJECT_REMOTE_CLIENTS`: no SMB access from other machines;
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE`: if another program already holds the
//!   name (squatting), the app refuses to listen instead of sharing it.
//!
//! The host checks that the pipe's owner is the current user and opens it
//! at `SECURITY_ANONYMOUS`, so a fake server cannot impersonate it. Those
//! checks are defence in depth: what authenticates both ends is the Noise
//! pairing with the app's pinned key (conn.rs).
//!
//! The host uses overlapped I/O: Windows serialises synchronous reads and
//! writes on one handle, and the relay reads and writes at the same time.
//!
//! Native messaging: a manifest next to the app data allows exactly our
//! extension id; `HKCU\Software\<browser>\NativeMessagingHosts\<app id>`
//! points to it for Chrome, Chromium, Brave and Edge (per user, no admin).
#![allow(unsafe_code)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetLengthSid, GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegGetValueW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

use super::conn;

const MAX_CONNECTIONS: usize = 8;
static LIVE: AtomicUsize = AtomicUsize::new(0);
const PIPE_BUFFER: u32 = 64 * 1024;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The current user's SID, copied out of the process token.
fn user_sid() -> Option<Vec<u8>> {
    // SAFETY: token handle closed on every path; the buffer is sized by the
    // API's own answer and u64-aligned; the SID is copied before it drops.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut len = 0u32;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut len,
        );
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        ) == 0
        {
            return None;
        }
        let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
        let n = GetLengthSid(sid) as usize;
        Some(std::slice::from_raw_parts(sid as *const u8, n).to_vec())
    }
}

/// `S-1-5-21-...` for a SID.
fn sid_string(sid: &[u8]) -> Option<String> {
    // SAFETY: `sid` is a valid SID copied from the token; the returned
    // string is read up to its NUL and freed with LocalFree.
    unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid.as_ptr() as *mut _, &mut p) == 0 || p.is_null() {
            return None;
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16(std::slice::from_raw_parts(p, n)).ok();
        LocalFree(p.cast());
        s
    }
}

/// `\\.\pipe\<identifier>.bridge.<SID>`; None if the SID is unavailable.
pub fn pipe_name(identifier: &str) -> Option<String> {
    let sid = sid_string(&user_sid()?)?;
    Some(format!(r"\\.\pipe\{identifier}.bridge.{sid}"))
}

/// A security descriptor that lets only the current user connect.
struct UserOnly(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is immutable after creation and only read by
// CreateNamedPipeW; it is freed once, on drop.
unsafe impl Send for UserOnly {}

impl UserOnly {
    fn new() -> io::Result<UserOnly> {
        let sid = user_sid()
            .and_then(|s| sid_string(&s))
            .ok_or_else(|| io::Error::other("no user SID"))?;
        // Owner: this user, set explicitly (an elevated process would
        // otherwise give new objects the Administrators group as owner, and
        // the host's owner check would refuse the pipe). Protected DACL with
        // a single entry: generic all for this user.
        let sddl = wide(&format!("O:{sid}D:P(A;;GA;;;{sid})"));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: NUL-terminated SDDL; out-pointer freed in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(UserOnly(sd))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for UserOnly {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptor..., freed once.
        unsafe { LocalFree(self.0) };
    }
}

fn create_instance(name: &[u16], sd: &UserOnly, first: bool) -> io::Result<OwnedHandle> {
    let sa = sd.attributes();
    let open_mode = PIPE_ACCESS_DUPLEX
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    // SAFETY: NUL-terminated name; attributes valid for the call.
    let h = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            &sa,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh, valid handle we now own.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// Creates the pipe and serves connections on their own threads. Fails if
/// the name is already taken (another instance, or a squatter).
pub fn listen(name: &str, serve: impl Fn(&mut File) + Send + Sync + 'static) -> io::Result<()> {
    let sd = UserOnly::new()?;
    let wname = wide(name);
    let first = create_instance(&wname, &sd, true)?;
    let serve = Arc::new(serve);
    std::thread::Builder::new()
        .name("lav-bridge".into())
        .spawn(move || {
            let mut next = Some(first);
            loop {
                let h = match next.take() {
                    Some(h) => h,
                    None => match create_instance(&wname, &sd, false) {
                        Ok(h) => h,
                        Err(_) => {
                            std::thread::sleep(std::time::Duration::from_secs(1));
                            continue;
                        }
                    },
                };
                // SAFETY: a valid pipe handle; synchronous wait for a client.
                let connected = unsafe {
                    ConnectNamedPipe(h.as_raw_handle(), std::ptr::null_mut()) != 0
                        || GetLastError() == ERROR_PIPE_CONNECTED
                };
                if !connected {
                    continue;
                }
                if LIVE.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    LIVE.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let serve = serve.clone();
                let spawned = std::thread::Builder::new()
                    .name("lav-bridge-conn".into())
                    .spawn(move || {
                        let mut f = File::from(h);
                        serve(&mut f);
                        let _ = f.flush();
                        // SAFETY: still our valid pipe handle.
                        unsafe { DisconnectNamedPipe(f.as_raw_handle()) };
                        LIVE.fetch_sub(1, Ordering::SeqCst);
                    });
                if spawned.is_err() {
                    LIVE.fetch_sub(1, Ordering::SeqCst);
                }
            }
        })?;
    Ok(())
}

/// A client pipe handle opened for overlapped I/O. `&Pipe` is Read + Write
/// and may be used from two threads at once (one reading, one writing).
pub struct Pipe(OwnedHandle);

impl Pipe {
    fn io(&self, ptr: *mut u8, len: usize, write: bool) -> io::Result<usize> {
        let len = len.min(u32::MAX as usize) as u32;
        // SAFETY: a manual-reset event per call; `ov` and the buffer outlive
        // the operation because we wait for it to complete before returning.
        unsafe {
            let ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
            if ev.is_null() {
                return Err(io::Error::last_os_error());
            }
            let ev = OwnedHandle::from_raw_handle(ev);
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = ev.as_raw_handle();
            let h = self.0.as_raw_handle();
            let ok = if write {
                WriteFile(h, ptr, len, std::ptr::null_mut(), &mut ov)
            } else {
                ReadFile(h, ptr, len, std::ptr::null_mut(), &mut ov)
            };
            if ok == 0 {
                let e = GetLastError();
                if e != ERROR_IO_PENDING {
                    return if !write && e == ERROR_BROKEN_PIPE {
                        Ok(0)
                    } else {
                        Err(io::Error::from_raw_os_error(e as i32))
                    };
                }
            }
            let mut n = 0u32;
            if GetOverlappedResult(h, &ov, &mut n, 1) == 0 {
                let e = GetLastError();
                return if !write && e == ERROR_BROKEN_PIPE {
                    Ok(0)
                } else {
                    Err(io::Error::from_raw_os_error(e as i32))
                };
            }
            Ok(n as usize)
        }
    }
}

impl Read for &Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io(buf.as_mut_ptr(), buf.len(), false)
    }
}

impl Write for &Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io(buf.as_ptr() as *mut u8, buf.len(), true)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Whether the object behind `h` is owned by the current user.
fn owned_by_current_user(h: HANDLE) -> bool {
    let Some(me) = user_sid() else { return false };
    // SAFETY: `owner` points into `sd`, which is freed after the compare.
    unsafe {
        let mut owner = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let same = !owner.is_null() && EqualSid(owner, me.as_ptr() as *mut _) != 0;
        LocalFree(sd);
        same
    }
}

/// Opens the app's pipe as a client and checks its owner. None if the app
/// is not running (or the pipe is not ours).
pub fn connect(name: &str) -> Option<Pipe> {
    let wname = wide(name);
    for _ in 0..2 {
        // SAFETY: NUL-terminated name; the handle is owned on success.
        let h = unsafe {
            CreateFileW(
                wname.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            // SAFETY: a fresh, valid handle we now own.
            let pipe = Pipe(unsafe { OwnedHandle::from_raw_handle(h) });
            return owned_by_current_user(pipe.0.as_raw_handle()).then_some(pipe);
        }
        // SAFETY: no preconditions.
        if unsafe { GetLastError() } != ERROR_PIPE_BUSY {
            return None;
        }
        // SAFETY: NUL-terminated name.
        unsafe { WaitNamedPipeW(wname.as_ptr(), 2000) };
    }
    None
}

/// Native-host mode: relays frames between the browser (stdin/stdout) and
/// the app's pipe. It sees only ciphertext after the handshake and holds no
/// keys.
pub fn run_host(name: &str) -> i32 {
    let mut out = std::io::stdout().lock();
    let Some(pipe) = connect(name) else {
        // The app is not running (or the integration is off).
        let _ = conn::write_frame(&mut out, br#"{"t":"err","e":"not_running"}"#);
        let _ = out.flush();
        return 0;
    };
    let pipe = Arc::new(pipe);
    let to_app = pipe.clone();
    let up = std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        while let Ok(Some(frame)) = conn::read_frame(&mut stdin) {
            if conn::write_frame(&mut &*to_app, &frame).is_err() {
                break;
            }
        }
    });
    while let Ok(Some(frame)) = conn::read_frame(&mut &*pipe) {
        if conn::write_frame(&mut out, &frame).is_err() || out.flush().is_err() {
            break;
        }
    }
    // The app closed the connection: exit without waiting for the stdin
    // thread (the browser closes stdin when the extension disconnects).
    drop(up);
    0
}

/// Chrome starts a native host on Windows as `<path> chrome-extension://<id>/
/// --parent-window=<n>`: no room for our own flags, so the origin argument
/// itself selects host mode.
pub fn is_host_invocation(first_arg: &std::ffi::OsStr) -> bool {
    first_arg
        .to_str()
        .is_some_and(|a| a.starts_with("chrome-extension://"))
}

/// (name, profile folder under %LOCALAPPDATA%, registry key under HKCU).
const BROWSERS: [(&str, &str, &str); 4] = [
    (
        "Google Chrome",
        r"Google\Chrome\User Data",
        r"Software\Google\Chrome\NativeMessagingHosts",
    ),
    (
        "Chromium",
        r"Chromium\User Data",
        r"Software\Chromium\NativeMessagingHosts",
    ),
    (
        "Brave",
        r"BraveSoftware\Brave-Browser\User Data",
        r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
    ),
    (
        "Microsoft Edge",
        r"Microsoft\Edge\User Data",
        r"Software\Microsoft\Edge\NativeMessagingHosts",
    ),
];

/// Browsers whose profile folder exists: (name, registry key).
fn browsers() -> Vec<(&'static str, &'static str)> {
    let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
        return vec![];
    };
    BROWSERS
        .iter()
        .filter(|(_, profile, _)| local.join(profile).is_dir())
        .map(|&(name, _, key)| (name, key))
        .collect()
}

pub fn manifest(name: &str, exe: &Path, extension_id: &str) -> String {
    serde_json::json!({
        "name": name,
        "description": "LockAlperen",
        "path": exe,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    })
    .to_string()
}

/// Sets `HKCU\<key>\<name>` (default value) to `value`.
fn reg_set(key: &str, name: &str, value: &str) -> bool {
    let sub = wide(&format!(r"{key}\{name}"));
    let data = wide(value);
    // SAFETY: NUL-terminated strings; the key handle is closed.
    unsafe {
        let mut hk: HKEY = std::ptr::null_mut();
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hk,
            std::ptr::null_mut(),
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let ok = RegSetValueExW(
            hk,
            std::ptr::null(),
            0,
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        ) == ERROR_SUCCESS;
        RegCloseKey(hk);
        ok
    }
}

/// The default value of `HKCU\<key>\<name>`, if it is a string.
fn reg_get(key: &str, name: &str) -> Option<String> {
    let sub = wide(&format!(r"{key}\{name}"));
    let mut buf = vec![0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: buffer and its byte length passed together.
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            std::ptr::null(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if r != ERROR_SUCCESS {
        return None;
    }
    let n = (len as usize / 2).saturating_sub(1);
    String::from_utf16(&buf[..n.min(buf.len())]).ok()
}

fn reg_delete(key: &str, name: &str) {
    let sub = wide(&format!(r"{key}\{name}"));
    // SAFETY: NUL-terminated name; a leaf key without subkeys.
    unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, sub.as_ptr()) };
}

/// Writes the manifest and a registry entry for each browser found.
/// Returns the browsers' names.
pub fn install(
    data_dir: &Path,
    identifier: &str,
    extension_id: &str,
) -> Result<Vec<String>, &'static str> {
    const FAILED: &str = "Tarayıcı bağlantısı kurulamadı.";
    pipe_name(identifier).ok_or(FAILED)?;
    let exe = std::env::current_exe().map_err(|_| FAILED)?;
    let file = data_dir.join("nm-host.json");
    let text = manifest(identifier, &exe, extension_id);
    crate::private::write_atomic(&file, "json.tmp", text.as_bytes()).map_err(|_| FAILED)?;
    let file_s = file.to_str().ok_or(FAILED)?;
    let done: Vec<String> = browsers()
        .into_iter()
        .filter(|(_, key)| reg_set(key, identifier, file_s))
        .map(|(name, _)| name.to_owned())
        .collect();
    if done.is_empty() {
        return Err("Desteklenen bir tarayıcı bulunamadı (Chrome, Chromium, Brave, Edge).");
    }
    Ok(done)
}

/// Removes our registry entries and the manifest.
pub fn uninstall(data_dir: &Path, identifier: &str) {
    for (_, _, key) in BROWSERS {
        reg_delete(key, identifier);
    }
    let _ = std::fs::remove_file(data_dir.join("nm-host.json"));
}

/// Browsers whose registry entry points to an existing manifest.
pub fn installed(identifier: &str) -> Vec<String> {
    browsers()
        .into_iter()
        .filter(|(_, key)| reg_get(key, identifier).is_some_and(|p| Path::new(&p).is_file()))
        .map(|(name, _)| name.to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_name_has_the_user_sid() {
        let n = pipe_name("com.alperen.lockalperen").unwrap();
        assert!(
            n.starts_with(r"\\.\pipe\com.alperen.lockalperen.bridge.S-1-5-"),
            "{n}"
        );
    }

    #[test]
    fn origin_argument_selects_host_mode() {
        use std::ffi::OsStr;
        assert!(is_host_invocation(OsStr::new(
            "chrome-extension://lfhdblnhdfbfnkknmllnbndblidnlbed/"
        )));
        assert!(!is_host_invocation(OsStr::new("--minimized")));
        assert!(!is_host_invocation(OsStr::new("C:\\kasa.lav")));
    }

    #[test]
    fn manifest_allows_only_our_extension() {
        let m: serde_json::Value = serde_json::from_str(&manifest(
            "com.alperen.lockalperen",
            Path::new(r"C:\Users\u\AppData\Local\LockAlperen\lockalperen-desktop.exe"),
            "lfhdblnhdfbfnkknmllnbndblidnlbed",
        ))
        .unwrap();
        assert_eq!(m["type"], "stdio");
        assert_eq!(
            m["path"],
            r"C:\Users\u\AppData\Local\LockAlperen\lockalperen-desktop.exe"
        );
        assert_eq!(
            m["allowed_origins"],
            serde_json::json!(["chrome-extension://lfhdblnhdfbfnkknmllnbndblidnlbed/"])
        );
    }

    #[test]
    fn registry_value_roundtrip() {
        let key = format!(r"Software\LockAlperen-test-{}", std::process::id());
        assert!(reg_set(&key, "host", r"C:\x\nm-host.json"));
        assert_eq!(reg_get(&key, "host").as_deref(), Some(r"C:\x\nm-host.json"));
        reg_delete(&key, "host");
        assert_eq!(reg_get(&key, "host"), None);
        let parent = wide(&key);
        // SAFETY: NUL-terminated name of our own empty test key.
        unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, parent.as_ptr()) };
    }

    #[test]
    fn pipe_is_ours_exclusive_and_relays_full_duplex() {
        let name = format!(r"\\.\pipe\lav-bridge-test-{}", std::process::id());
        listen(&name, |s| {
            // Echo every frame until the client closes.
            while let Ok(Some(f)) = conn::read_frame(s) {
                if conn::write_frame(s, &f).is_err() {
                    break;
                }
            }
        })
        .unwrap();
        // A second listener on the same name is refused (anti-squatting).
        assert!(listen(&name, |_| {}).is_err());

        let pipe = Arc::new(connect(&name).expect("connect"));
        // Read and write from two threads at the same time on one handle.
        let reader = pipe.clone();
        let got = std::thread::spawn(move || {
            let mut v = Vec::new();
            for _ in 0..50 {
                v.push(conn::read_frame(&mut &*reader).unwrap().unwrap());
            }
            v
        });
        for i in 0..50u32 {
            conn::write_frame(&mut &*pipe, format!("{{\"n\":{i}}}").as_bytes()).unwrap();
        }
        let got = got.join().unwrap();
        assert_eq!(got.len(), 50);
        assert_eq!(got[49], b"{\"n\":49}");

        // A name nobody listens on: not running.
        assert!(connect(r"\\.\pipe\lav-bridge-test-nobody").is_none());
    }
}

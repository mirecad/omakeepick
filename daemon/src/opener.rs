//! Opening a database in a child process that can be killed.
//!
//! Two things in an unlock cannot be interrupted from inside the process that does them. A key
//! derivation runs until it is done: seconds, or as long as the file's header says. A file read
//! returns when the file system answers: a network mount that went away answers never. A thread
//! of the daemon stuck in either one while it holds the master password would keep it in RAM,
//! and so in a hibernation image, past the point where logind stops waiting for the lock.
//!
//! So the daemon does neither. It runs `omakeepickd open-db`, a fresh exec of its own binary,
//! and the two of them keep to an order in which nobody waits on a file with a credential in
//! hand:
//!
//! 1. The daemon sends the paths of the database and the key file, plus any hardware key selector
//!    (slot and optional serial). Nothing secret.
//! 2. The child reads both files, checks the database header, extracts any challenge seed, and
//!    answers with the database file's stamp. This is the only step that touches the file system.
//! 3. If a hardware key was requested, the child runs the HMAC-SHA1 challenge-response (reporting
//!    `touchRequired` if the key waits for a physical touch) and replies with the resolved serial.
//!    Still nothing secret has been sent by the daemon.
//! 4. Only then does the daemon send the credentials. Until that moment they are in an async
//!    task of the daemon, which a lock drops and wipes at once, whatever the child is stuck in.
//! 5. The child derives the key, decrypts, and hands the database back together with the
//!    credentials it ended up using (the password plus the key file it read). From step 4 on
//!    it works in memory and on its two pipes only, so `SIGKILL` always ends it promptly.
//!
//! A lock, suspend, `quit` or a timeout stops the child at any step and the daemon waits for
//! it to be reaped, which returns every page it held to the kernel before the sleep inhibitor
//! is released. While the child is in step 3 waiting on a hardware key, it gets `SIGTERM` first
//! for [`SIGTERM_ABORT_GRACE`] so it can send the `0x8f` abort frame and reattach the kernel HID
//! driver before falling back to `SIGKILL`. A child that the kernel will not kill is one stuck
//! in step 2. It has been given nothing, and holds at most what it has read of the two files,
//! which the kernel's page cache holds as well. The daemon stops waiting for such a child after
//! a moment. After step 2 the child has no file open, so neither its work nor its exit can hang
//! on the file system. The child dies with the daemon as well (`PR_SET_PDEATHSIG`), and a parser
//! panic on a hostile file takes down the child, not the daemon.
//!
//! The `keepass` crate can only load a database from KDBX bytes, so the child hands the
//! decrypted database back as one: re-encrypted under a random one-time key with a one-round
//! KDF. That key and the credentials travel on the same pipe, ahead of the data; a pipe is
//! kernel memory shared by nothing but these two processes.
//!
//! The file does not decide how much memory the child takes either. A database unpacks to
//! whatever its contents unpack to (a megabyte of zeros is a kilobyte of file), and the
//! parser unpacks it whole before anything here can look at it. So the first thing the child
//! does, before it reads a byte of anything, is to put a limit on its own memory that it
//! cannot lift (see `memory`): [`HELPER_MEMORY_BYTES`], the same for every file. The kernel
//! refuses what goes past that, wherever in the parser it is asked for, and the child ends
//! with an error that says so.
//!
//! Taking that hand-over apart is the one piece of work on the database that the daemon does
//! itself, on a thread that a lock cannot stop. So its size is not left to the file either.
//! The child first takes out what the daemon never uses (attachments, the earlier versions of
//! entries, icons), writes the rest uncompressed, and refuses to hand over more than
//! [`MAX_HANDOVER_DATABASE_BYTES`]. An ordinary database is a few hundred kilobytes by then
//! and is taken apart in milliseconds; one at the limit takes about two thirds of a second.

use std::ffi::OsString;
use std::fs::File;
use std::future::Future;
use std::io::{Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use keepass::config::{CompressionConfig, DatabaseVersion, InnerCipherConfig, KdfConfig, OuterCipherConfig};
use keepass::{Database, DatabaseKey};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::hwkey::{self, HwKeySpec};
use crate::vault::{self, ChallengeKind, KeyMaterial, Stamp, VaultError};
use crate::{harden, memory};

const SECRET_LEN: usize = 32;

const TAG_FILES_READ: u8 = 1;
const TAG_TOUCH_REQUIRED: u8 = 2;
const TAG_CHALLENGE_READY: u8 = 3;
const TAG_HANDOVER: u8 = 4;

/// Grace period given to a helper waiting on a hardware key after `SIGTERM`, so it can send the
/// abort frame (`0x8f`) and reattach the kernel HID driver before we fall back to `SIGKILL`.
const SIGTERM_ABORT_GRACE: Duration = Duration::from_millis(250);

static CANCELLED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigterm(_sig: libc::c_int) {
    CANCELLED.store(true, Ordering::Relaxed);
}

/// What the child reports on stderr when it fails: the error's code and message, so the
/// daemon can rebuild the `VaultError` the in-process open would have returned.
#[derive(Serialize, Deserialize)]
struct WireError {
    code: String,
    message: String,
}

impl From<&VaultError> for WireError {
    fn from(err: &VaultError) -> Self {
        let message = match err {
            // The path, not the fixed display text: the daemon rebuilds the variant from it.
            VaultError::NotFound(path) => path.to_string_lossy().into_owned(),
            VaultError::BadRequest(m)
            | VaultError::Keyfile(m)
            | VaultError::HwKeyNotFound(m)
            | VaultError::HwKeyTimeout(m)
            | VaultError::HwKey(m)
            | VaultError::Format(m)
            | VaultError::Io(m) => m.clone(),
            VaultError::BadCredentials | VaultError::HwKeyWouldBlock => String::new(),
        };
        WireError { code: err.code().to_string(), message }
    }
}

impl WireError {
    fn into_error(self) -> Option<VaultError> {
        Some(match self.code.as_str() {
            "bad_request" => VaultError::BadRequest(self.message),
            "not_found" => VaultError::NotFound(PathBuf::from(self.message)),
            "bad_credentials" => VaultError::BadCredentials,
            "keyfile_error" => VaultError::Keyfile(self.message),
            "hwkey_not_found" => VaultError::HwKeyNotFound(self.message),
            "hwkey_timeout" => VaultError::HwKeyTimeout(self.message),
            "hwkey_error" => VaultError::HwKey(self.message),
            "hwkey_would_block" => VaultError::HwKeyWouldBlock,
            "format_error" => VaultError::Format(self.message),
            "failed" => VaultError::Io(self.message),
            _ => return None,
        })
    }
}

/// Longest path the child accepts in a request. Linux stops at 4096.
const MAX_PATH_BYTES: usize = 64 << 10;
/// Most the child accepts as credentials: a password and a key file, which `vault` caps at
/// 16 MiB.
const MAX_CREDENTIAL_BYTES: usize = 32 << 20;

/// Most the child hands over as the database, and so the most the daemon ever has to take
/// apart on a thread of its own. What that costs goes by the entries more than by the bytes:
/// about fifteen milliseconds for a thousand of them. Without attachments and histories an
/// ordinary entry is under a kilobyte here, so this is some forty thousand entries and about
/// two thirds of a second.
pub const MAX_HANDOVER_DATABASE_BYTES: usize = 32 << 20;

/// The whole hand-over: `[len32][key material][one-time key][database]`.
const MAX_HANDOVER_BYTES: usize = 4 + MAX_CREDENTIAL_BYTES + SECRET_LEN + MAX_HANDOVER_DATABASE_BYTES;

/// These two go after "Not a readable KeePass database: ", like every `VaultError::Format`.
const TOO_LARGE: &str = "it has more than 32 MiB of entries, not counting attachments and entry histories";

/// The writable memory the child may have: one number, whatever the file says. An ordinary
/// database takes a few megabytes of it beside its key derivation. Two things take more, and
/// both fit with room to spare when they are as large as `vault` lets them be (measured by
/// lowering the limit until the child fails):
///
/// - The key derivation: Argon2 at its 1 GiB, with the file (128 MiB), a key file (16 MiB)
///   and the stacks of 256 threads, comes to about 1.2 GiB. The derivation's memory is given
///   back before the database is unpacked.
/// - Attachments, which have to be unpacked before they can be left out. A file takes five
///   to seven times its size when they do not compress: 0.9 GiB for the largest one. When
///   they do compress, it is up to three times what they unpack to.
pub const HELPER_MEMORY_BYTES: u64 = 3 << 29;

/// What a thread of the key derivation gets as its stack, as `RUST_MIN_STACK` takes it. There
/// is one thread for each lane the header asks for, up to 256, and their stacks count against
/// the limit. They use a few kilobytes. Left alone they would get 2 MiB each, or whatever
/// the session this was started from has set.
const THREAD_STACK_BYTES: &str = "262144";

/// The error a child ends with when it runs into its limit. As a macro, so that the line
/// the allocator writes for it can be put together at compile time: nothing can be put
/// together once memory has run out.
macro_rules! out_of_room {
    () => {
        "it takes more memory to open than the 1.5 GiB this app gives it"
    };
}

/// [`out_of_room`] as the child reports it: one line, a [`WireError`].
const OUT_OF_ROOM_REPORT: &str = concat!(r#"{"code":"format_error","message":""#, out_of_room!(), "\"}\n");

/// `[len32][database path][len32][key file path][hwkey_flags: u8]` optionally followed (if
/// `hwkey_flags & 1 != 0`) by `[slot: u8][has_serial: u8][serial: u32 LE][may_block: u8]`.
/// No secrets.
fn encode_request(path: &Path, keyfile: Option<&Path>, hwkey: Option<HwKeySpec>, may_block: bool) -> Vec<u8> {
    let path = path.as_os_str().as_bytes();
    let keyfile = keyfile.map_or(&[][..], |k| k.as_os_str().as_bytes());
    let extra = if hwkey.is_some() { 7 } else { 0 };
    let mut out = Vec::with_capacity(9 + path.len() + keyfile.len() + extra);
    for part in [path, keyfile] {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    if let Some(hw) = hwkey {
        out.push(1);
        out.push(hw.slot);
        out.push(u8::from(hw.serial.is_some()));
        out.extend_from_slice(&hw.serial.unwrap_or(0).to_le_bytes());
        out.push(u8::from(may_block));
    } else {
        out.push(0);
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
struct Request {
    path: PathBuf,
    keyfile: Option<PathBuf>,
    hwkey: Option<HwKeySpec>,
    may_block: bool,
}

/// Reads exactly one request and nothing after it: the credentials follow on the same pipe,
/// later.
fn read_request(input: &mut impl Read) -> std::io::Result<Request> {
    let mut part = || -> std::io::Result<PathBuf> {
        let mut len = [0u8; 4];
        input.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_PATH_BYTES {
            return Err(std::io::Error::other("the path is too long"));
        }
        let mut bytes = vec![0u8; len];
        input.read_exact(&mut bytes)?;
        Ok(PathBuf::from(OsString::from_vec(bytes)))
    };
    let path = part()?;
    let keyfile = part()?;
    let mut flags = [0u8; 1];
    input.read_exact(&mut flags)?;
    let (hwkey, may_block) = if flags[0] & 1 != 0 {
        let mut meta = [0u8; 7];
        input.read_exact(&mut meta)?;
        let slot = meta[0];
        if slot != 1 && slot != 2 {
            return Err(std::io::Error::other("invalid hardware key slot"));
        }
        let serial = (meta[1] != 0).then(|| u32::from_le_bytes([meta[2], meta[3], meta[4], meta[5]]));
        let may_block = meta[6] != 0;
        (Some(HwKeySpec { serial, slot }), may_block)
    } else {
        (None, false)
    };
    Ok(Request { path, keyfile: (!keyfile.as_os_str().is_empty()).then_some(keyfile), hwkey, may_block })
}

fn hex(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Re-encrypts `db` as KDBX 4 under a fresh random key with a one-round KDF, without what the
/// daemon does not use and without compression, so that its size is the work it will be to
/// read. Returns `[len32][key material][one-time key][file bytes]`: what [`Handover::unseal`]
/// takes apart.
fn seal(mut db: Database, key: &KeyMaterial) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    vault::strip(&mut db);
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    getrandom::fill(secret.as_mut()).map_err(|e| VaultError::Io(format!("No randomness: {e}")))?;
    db.config.version = DatabaseVersion::KDB4(1);
    db.config.kdf_config = KdfConfig::Aes { rounds: 1 };
    db.config.outer_cipher_config = OuterCipherConfig::ChaCha20;
    db.config.inner_cipher_config = InnerCipherConfig::ChaCha20;
    db.config.compression_config = CompressionConfig::None;
    let key = key.to_bytes();
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(&key);
    out.extend_from_slice(secret.as_ref());
    let database_at = out.len();
    db.save(&mut *out, DatabaseKey::new().with_password(&hex(secret.as_ref())))
        .map_err(|e| VaultError::Io(format!("Cannot hand over the database: {e}")))?;
    if out.len() - database_at > MAX_HANDOVER_DATABASE_BYTES {
        return Err(VaultError::Format(TOO_LARGE.into()));
    }
    Ok(out)
}

const INCOMPLETE: &str = "The database helper stopped before handing over the database";

/// What the child handed over: the decrypted database, sealed for the trip, and the
/// credentials that open the real file.
pub struct Handover(Zeroizing<Vec<u8>>);

impl Handover {
    /// Opens what [`seal`] produced. Parsing of a bounded size: milliseconds as a rule, about
    /// two thirds of a second at the limit. Run it on a blocking thread.
    pub fn unseal(self) -> Result<(Database, KeyMaterial), VaultError> {
        let incomplete = || VaultError::Io(INCOMPLETE.into());
        let (len, rest) = self.0.split_at_checked(4).ok_or_else(incomplete)?;
        let len = u32::from_le_bytes(len.try_into().expect("4 bytes")) as usize;
        let (key, rest) = rest.split_at_checked(len).ok_or_else(incomplete)?;
        let key = KeyMaterial::from_bytes(key).ok_or_else(incomplete)?;
        let (secret, data) = rest.split_at_checked(SECRET_LEN).ok_or_else(incomplete)?;
        let db = Database::parse(data, DatabaseKey::new().with_password(&hex(secret)))
            .map_err(|e| VaultError::Io(format!("Cannot take over the database: {e}")))?;
        Ok((db, key))
    }
}

/// Test hook: with the environment variable `name` set to a FIFO, the child blocks there until
/// something writes to it. `OMAKEEPICK_TEST_HOLD_READ` stands in for a file read that hangs,
/// `OMAKEEPICK_TEST_HOLD_KDF` for a long derivation. Debug builds only.
fn test_hold(name: &str) {
    #[cfg(debug_assertions)]
    if let Some(fifo) = std::env::var_os(name) {
        let _ = std::fs::read(fifo);
    }
    #[cfg(not(debug_assertions))]
    let _ = name;
}

/// `omakeepickd open-db`: the child. Speaks the protocol in the module documentation on stdin
/// and stdout; a failure is a JSON [`WireError`] on stderr with exit status 1.
pub fn open_db_main() -> ExitCode {
    // SAFETY: this process has one thread so far.
    unsafe { std::env::set_var("RUST_MIN_STACK", THREAD_STACK_BYTES) };
    // No core dumps, no ptrace by our other processes.
    harden::harden_process();
    unsafe {
        // Die with the daemon, so a derivation never outlives the process that asked for it.
        // Set before stdin is read: if the daemon is already gone, the pipe is closed and
        // nothing ever arrives.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        // Started as /proc/self/exe, which ps and top would list as "exe".
        libc::prctl(libc::PR_SET_NAME, c"omakeepickd".as_ptr(), 0, 0, 0);
        // SIGTERM cancels an in-progress hardware key challenge cleanly (sending 0x8f abort).
        libc::signal(libc::SIGTERM, handle_sigterm as *const () as libc::sighandler_t);
    }
    // Before anything is read. Without the limit this process does nothing at all.
    let limited = memory::limit(HELPER_MEMORY_BYTES, OUT_OF_ROOM_REPORT.as_bytes())
        .map_err(|e| VaultError::Io(format!("Cannot limit the memory of the database helper: {e}")));
    match limited.and_then(|()| serve_request()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let wire = serde_json::to_string(&WireError::from(&err)).unwrap_or_default();
            let _ = writeln!(std::io::stderr(), "{wire}");
            ExitCode::FAILURE
        }
    }
}

fn serve_request() -> Result<(), VaultError> {
    let io = |what: &'static str| move |e: std::io::Error| VaultError::Io(format!("{what}: {e}"));
    // The two pipes themselves, unbuffered: std's stdin and stdout keep what passes through
    // them in buffers of their own, which nothing wipes, and a buffered stdin would read ahead.
    let mut stdin = ManuallyDrop::new(unsafe { File::from_raw_fd(0) });
    let mut stdout = ManuallyDrop::new(unsafe { File::from_raw_fd(1) });
    let Request { path, keyfile, hwkey, may_block } =
        read_request(&mut *stdin).map_err(io("Cannot read the request"))?;

    // Everything that touches the file system happens here, and it can take as long as the
    // file system likes. This process has not been given a credential yet. Both files are
    // opened, read and closed in this step, so that nothing is left for later, exit included,
    // that could hang. The key file comes last: it is the one whose contents are a secret.
    test_hold("OMAKEEPICK_TEST_HOLD_READ");
    let (data, stamp) = vault::read_database(&path)?;
    let challenge_kind = vault::check_and_extract_challenge(&data)?;
    let keyfile = keyfile.as_deref().map(vault::read_keyfile).transpose()?;
    let mut files_read = [0u8; 1 + Stamp::BYTES];
    files_read[0] = TAG_FILES_READ;
    files_read[1..].copy_from_slice(&stamp.to_bytes());
    stdout.write_all(&files_read).map_err(io("Cannot answer"))?;

    // Run any hardware key challenge BEFORE asking the daemon for the master password, so
    // nothing holds the password while waiting for a USB transfer or physical touch.
    let (cr_response, resolved_hwkey) = if let Some(spec) = hwkey {
        let seed = match &challenge_kind {
            ChallengeKind::Kdbx4(seed) => {
                if seed.is_empty() {
                    return Err(VaultError::Format("the header is missing its key derivation seed".into()));
                }
                seed.as_slice()
            }
            ChallengeKind::Kdbx3 { master_seed, .. } => {
                if master_seed.is_empty() {
                    return Err(VaultError::Format("the header is missing its master seed".into()));
                }
                master_seed.as_slice()
            }
        };
        let mut notify_touch = || {
            let _ = stdout.write_all(&[TAG_TOUCH_REQUIRED]);
        };
        let (serial, resp) = hwkey::challenge(spec, seed, may_block, &CANCELLED, &mut notify_touch)?;
        let mut ready = [0u8; 6];
        ready[0] = TAG_CHALLENGE_READY;
        ready[1] = 1;
        ready[2..6].copy_from_slice(&serial.to_le_bytes());
        stdout.write_all(&ready).map_err(io("Cannot answer"))?;
        (Some(resp), Some(HwKeySpec { serial: Some(serial), slot: spec.slot }))
    } else {
        stdout.write_all(&[TAG_CHALLENGE_READY, 0, 0, 0, 0, 0]).map_err(io("Cannot answer"))?;
        (None, None)
    };

    // The daemon sends the credentials once the files are read and any hardware key challenge
    // is done: `[len32][key material]`. From here on this process only computes and uses its
    // pipes, so a SIGKILL ends it at once.
    let mut len = [0u8; 4];
    stdin.read_exact(&mut len).map_err(io("Cannot read the credentials"))?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_CREDENTIAL_BYTES {
        return Err(VaultError::Io("Malformed credentials".into()));
    }
    // Sized up front, so the buffer never grows and leaves copies behind.
    let mut credentials = Zeroizing::new(vec![0u8; len]);
    stdin.read_exact(&mut credentials).map_err(io("Cannot read the credentials"))?;
    let key = KeyMaterial::from_bytes(&credentials)
        .ok_or_else(|| VaultError::Io("Malformed credentials".into()))?;
    drop(credentials);
    let key = match keyfile {
        Some(keyfile) => key.with_keyfile(keyfile),
        None => key,
    };
    let key = match resolved_hwkey {
        Some(hw) => key.with_hwkey(Some(hw)),
        None => key,
    };
    if key.is_empty() {
        return Err(VaultError::no_credentials());
    }
    test_hold("OMAKEEPICK_TEST_HOLD_KDF");
    let db = vault::parse_database_with_response(&data, &key, cr_response.as_ref())?;
    drop(cr_response);
    drop(data);
    let sealed = seal(db, &key)?;
    drop(key);
    stdout
        .write_all(&[TAG_HANDOVER])
        .and_then(|()| stdout.write_all(&(sealed.len() as u64).to_le_bytes()))
        .and_then(|()| stdout.write_all(&sealed))
        .map_err(io("Cannot hand over the database"))
}

/// A running `open-db` child, as the daemon sees it.
pub struct Opener {
    child: Child,
    /// Open until the credentials are sent.
    stdin: Option<ChildStdin>,
    /// Whether this request includes a hardware key challenge.
    has_hwkey: bool,
    /// Whether the files have been read (after which the helper may talk to a hardware key).
    files_read: bool,
    /// Whether the credentials were sent, or were being sent.
    given: bool,
    /// Resolves when the child has read the files.
    ready: Option<oneshot::Receiver<Stamp>>,
    /// Fires if the child reports that a hardware key is waiting for touch.
    touch: Option<oneshot::Receiver<()>>,
    /// Resolves when any hardware key challenge finishes (carrying the resolved serial, if any).
    challenge_ready: Option<oneshot::Receiver<Option<u32>>>,
    stamp: Option<Stamp>,
    serial: Option<u32>,
    challenge_done: bool,
    stdout: Option<JoinHandle<std::io::Result<Zeroizing<Vec<u8>>>>>,
    stderr: Option<JoinHandle<Vec<u8>>>,
}

impl Opener {
    /// Starts `exe open-db` and tells it which files (and optional hardware key) to use. It is
    /// given no credential here: that is [`decrypt`](Self::decrypt), after the files are read
    /// and any hardware key challenge finishes.
    pub async fn spawn(
        exe: &Path,
        path: &Path,
        keyfile: Option<&Path>,
        hwkey: Option<HwKeySpec>,
        may_block: bool,
    ) -> Result<Opener, VaultError> {
        let failed = |e: std::io::Error| VaultError::Io(format!("Cannot start the database helper: {e}"));
        let mut child = Command::new(exe)
            .arg0("omakeepickd")
            .arg("open-db")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Backstop: a dropped Opener (a task that ended some other way) still kills it.
            .kill_on_drop(true)
            .spawn()
            .map_err(failed)?;
        let mut stdin = child.stdin.take().expect("piped");
        let mut out = child.stdout.take().expect("piped");
        let err = child.stderr.take().expect("piped");
        let (files_tx, ready) = oneshot::channel();
        let (touch_tx, touch) = oneshot::channel();
        let (challenge_tx, challenge_ready) = oneshot::channel();
        // Both pipes are drained while waiting, so a large database cannot fill one and stall.
        let stdout = tokio::spawn(async move {
            let mut files_tx = Some(files_tx);
            let mut touch_tx = Some(touch_tx);
            let mut challenge_tx = Some(challenge_tx);
            loop {
                let tag = out.read_u8().await?;
                match tag {
                    TAG_FILES_READ => {
                        let mut stamp = [0u8; Stamp::BYTES];
                        out.read_exact(&mut stamp).await?;
                        if let Some(tx) = files_tx.take() {
                            let _ = tx.send(Stamp::from_bytes(&stamp));
                        }
                    }
                    TAG_TOUCH_REQUIRED => {
                        if let Some(tx) = touch_tx.take() {
                            let _ = tx.send(());
                        }
                    }
                    TAG_CHALLENGE_READY => {
                        let mut meta = [0u8; 5];
                        out.read_exact(&mut meta).await?;
                        let serial =
                            (meta[0] != 0).then(|| u32::from_le_bytes([meta[1], meta[2], meta[3], meta[4]]));
                        if let Some(tx) = challenge_tx.take() {
                            let _ = tx.send(serial);
                        }
                    }
                    TAG_HANDOVER => {
                        // The hand-over says how long it is, so its buffer never has to grow:
                        // growing would leave copies of the credentials behind in freed memory.
                        let len = usize::try_from(out.read_u64_le().await?).map_err(std::io::Error::other)?;
                        if len > MAX_HANDOVER_BYTES {
                            // Not from our helper, which stops at the limit itself.
                            return Err(std::io::Error::other(
                                "the hand-over is longer than a helper makes it",
                            ));
                        }
                        let mut sealed = Zeroizing::new(Vec::new());
                        sealed.try_reserve_exact(len).map_err(std::io::Error::other)?;
                        sealed.resize(len, 0);
                        out.read_exact(&mut sealed).await?;
                        return Ok(sealed);
                    }
                    other => {
                        return Err(std::io::Error::other(format!("unexpected helper frame {other}")));
                    }
                }
            }
        });
        let stderr = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = err.take(64 << 10).read_to_end(&mut buf).await;
            buf
        });
        let mut opener = Opener {
            child,
            stdin: None,
            has_hwkey: hwkey.is_some(),
            files_read: false,
            given: false,
            ready: Some(ready),
            touch: Some(touch),
            challenge_ready: Some(challenge_ready),
            stamp: None,
            serial: None,
            challenge_done: false,
            stdout: Some(stdout),
            stderr: Some(stderr),
        };
        if let Err(e) = stdin.write_all(&encode_request(path, keyfile, hwkey, may_block)).await {
            opener.kill().await;
            return Err(failed(e));
        }
        opener.stdin = Some(stdin);
        Ok(opener)
    }

    /// Waits until the child has read the database and the key file, and returns the database
    /// file's stamp. This is the wait that can take forever. Whoever waits here must be able
    /// to drop the credentials meanwhile; the child has none.
    pub async fn read(&mut self) -> Result<Stamp, VaultError> {
        if let Some(ready) = self.ready.as_mut() {
            let stamp = ready.await;
            self.ready = None;
            match stamp {
                Ok(stamp) => {
                    self.stamp = Some(stamp);
                    self.files_read = true;
                }
                // It ended without the stamp: it could not read a file, or refused the header.
                Err(_) => return Err(self.failure().await),
            }
        }
        self.stamp.ok_or_else(|| VaultError::Io(INCOMPLETE.into()))
    }

    /// Waits until the hardware key challenge completes (immediately if no hardware key was
    /// requested), calling `on_touch` if the key starts waiting for physical touch.
    pub async fn wait_challenge(&mut self, mut on_touch: impl FnMut()) -> Result<Option<u32>, VaultError> {
        self.read().await?;
        if self.challenge_done {
            return Ok(self.serial);
        }
        let Some(challenge_ready) = self.challenge_ready.as_mut() else {
            return Err(VaultError::Io(INCOMPLETE.into()));
        };
        let mut touch_rx = self.touch.take();
        let outcome = loop {
            if let Some(rx) = touch_rx.as_mut() {
                tokio::select! {
                    biased;
                    res = &mut *challenge_ready => break res,
                    touched = rx => {
                        if touched.is_ok() {
                            on_touch();
                        }
                        touch_rx = None;
                    }
                }
            } else {
                break challenge_ready.await;
            }
        };
        self.challenge_ready = None;
        match outcome {
            Ok(serial) => {
                self.serial = serial;
                self.challenge_done = true;
                Ok(serial)
            }
            Err(_) => Err(self.failure().await),
        }
    }

    /// Gives the child the credentials and waits for the database. Never before the files are
    /// read and any hardware key challenge is finished.
    pub async fn decrypt(&mut self, key: KeyMaterial) -> Result<Handover, VaultError> {
        self.read().await?;
        self.wait_challenge(|| {}).await?;
        let Some(mut stdin) = self.stdin.take() else {
            return Err(VaultError::Io(INCOMPLETE.into()));
        };
        let credentials = key.to_bytes();
        drop(key);
        self.given = true;
        // If the child is gone already these fail, and `failure` below says why it went.
        let _ = stdin.write_all(&(credentials.len() as u32).to_le_bytes()).await;
        let _ = stdin.write_all(&credentials).await;
        let _ = stdin.shutdown().await;
        drop((credentials, stdin));
        let sealed = match self.stdout.as_mut() {
            Some(reader) => {
                let sealed = reader.await;
                self.stdout = None;
                match sealed {
                    Ok(Ok(sealed)) => Some(sealed),
                    // The child is still there, but nobody reads what it writes any more (the
                    // hand-over did not fit in memory, say). The caller kills it.
                    Ok(Err(e)) if e.kind() != std::io::ErrorKind::UnexpectedEof => {
                        return Err(VaultError::Io(format!("Cannot take over the database: {e}")));
                    }
                    // It closed its end early: it ended, and `failure` says how.
                    _ => None,
                }
            }
            None => None,
        };
        if let (Ok(status), Some(sealed)) = (self.child.wait().await, sealed)
            && status.success()
        {
            return Ok(Handover(sealed));
        }
        Err(self.failure().await)
    }

    /// Why the child ended without doing its job: what it reported, or else how it ended.
    async fn failure(&mut self) -> VaultError {
        self.stdin = None; // should it still be waiting for something, it now sees EOF
        let status = self.child.wait().await;
        let stderr = match self.stderr.as_mut() {
            Some(reader) => {
                let stderr = reader.await;
                self.stderr = None;
                stderr.unwrap_or_default()
            }
            None => Vec::new(),
        };
        // Its report is the last line; anything a library printed before it is not.
        let reported = stderr
            .split(|b| *b == b'\n')
            .rev()
            .find_map(|line| serde_json::from_slice::<WireError>(line).ok())
            .and_then(WireError::into_error);
        reported.unwrap_or_else(|| match status {
            // Killed, or a parser panic (which aborts) on a file the header check let through.
            Ok(status) if !status.success() => {
                VaultError::Io(format!("The database helper stopped unexpectedly ({status})"))
            }
            Ok(_) => VaultError::Io(INCOMPLETE.into()),
            Err(e) => VaultError::Io(format!("Database helper: {e}")),
        })
    }

    /// Kills the child right now. If it is waiting on a hardware key (past file reads, challenge
    /// not finished, credentials not sent yet), sends `SIGTERM` first with a short grace period so
    /// it can send the `0x8f` abort frame and reattach the kernel HID driver.
    pub fn kill(mut self) -> impl Future<Output = ()> + Send {
        let try_abort = self.has_hwkey && !self.given && self.files_read && !self.challenge_done;
        self.stdin = None;
        if !try_abort {
            let _ = self.child.start_kill();
            if let Some(reader) = &self.stdout {
                reader.abort();
            }
            if let Some(reader) = &self.stderr {
                reader.abort();
            }
        }
        async move {
            if try_abort {
                if let Some(pid) = self.child.id() {
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
                }
                if tokio::time::timeout(SIGTERM_ABORT_GRACE, self.child.wait()).await.is_err() {
                    let _ = self.child.start_kill();
                    let _ = self.child.wait().await;
                }
                if let Some(reader) = &self.stdout {
                    reader.abort();
                }
                if let Some(reader) = &self.stderr {
                    reader.abort();
                }
            }
            if let Some(reader) = self.stdout.take() {
                let _ = reader.await;
            }
            if let Some(reader) = self.stderr.take() {
                let _ = reader.await;
            }
            if !try_abort {
                let _ = self.child.wait().await;
            }
        }
    }

    /// Whether the child was given the credentials. If not, all it can hold is what it read
    /// from the two files.
    pub fn was_given_credentials(&self) -> bool {
        self.given
    }

    /// The child's process id, for tests.
    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        let path = PathBuf::from(OsString::from_vec(b"/v\xff/Secrets.kdbx".to_vec()));
        let keyfile = Path::new("/media/usb/key.keyx");
        // The credentials come later on the same pipe: reading the request must leave them be.
        let mut stream = encode_request(&path, Some(keyfile), None, false);
        stream.extend_from_slice(b"later");
        let mut input = &stream[..];
        assert_eq!(
            read_request(&mut input).unwrap(),
            Request {
                path: path.clone(),
                keyfile: Some(keyfile.to_path_buf()),
                hwkey: None,
                may_block: false,
            }
        );
        assert_eq!(input, b"later");

        let hw = HwKeySpec { serial: Some(12_345_678), slot: 2 };
        let mut stream = encode_request(&path, None, Some(hw), true);
        stream.extend_from_slice(b"pw");
        let mut input = &stream[..];
        assert_eq!(
            read_request(&mut input).unwrap(),
            Request { path: path.clone(), keyfile: None, hwkey: Some(hw), may_block: true }
        );
        assert_eq!(input, b"pw");

        let mut input = &encode_request(&path, None, None, false)[..];
        assert_eq!(
            read_request(&mut input).unwrap(),
            Request { path, keyfile: None, hwkey: None, may_block: false }
        );
        assert!(read_request(&mut &[9, 0, 0, 0, 1][..]).is_err());
        assert!(read_request(&mut &u32::MAX.to_le_bytes()[..]).is_err());
    }

    #[test]
    fn errors_survive_the_wire() {
        for err in [
            VaultError::BadRequest("x".into()),
            VaultError::NotFound(PathBuf::from("/a/b.kdbx")),
            VaultError::BadCredentials,
            VaultError::Keyfile("k".into()),
            VaultError::HwKeyNotFound("missing".into()),
            VaultError::HwKeyTimeout("timed out".into()),
            VaultError::HwKey("dev".into()),
            VaultError::HwKeyWouldBlock,
            VaultError::Format("f".into()),
            VaultError::Io("i".into()),
        ] {
            let wire: WireError =
                serde_json::from_str(&serde_json::to_string(&WireError::from(&err)).unwrap()).unwrap();
            assert_eq!(wire.into_error(), Some(err));
        }
        assert!(WireError { code: "nope".into(), message: String::new() }.into_error().is_none());
    }

    /// The report of a child that ran out of memory is written by hand, since nothing can be
    /// serialized at that point. The daemon has to read it as the error it stands for.
    #[test]
    fn the_out_of_room_report_is_a_wire_error() {
        let (line, rest) = OUT_OF_ROOM_REPORT.split_once('\n').unwrap();
        assert_eq!(rest, "");
        let wire: WireError = serde_json::from_str(line).unwrap();
        assert_eq!(wire.into_error(), Some(VaultError::Format(out_of_room!().into())));
        // The number in the message is the limit.
        assert!(out_of_room!().contains("1.5 GiB"));
        assert_eq!(HELPER_MEMORY_BYTES, 1536 << 20);
    }

    #[test]
    fn unseal_rejects_incomplete_input() {
        let unseal = |bytes: &[u8]| Handover(Zeroizing::new(bytes.to_vec())).unseal().map(|_| ());
        assert!(matches!(unseal(&[1, 2, 3]), Err(VaultError::Io(_))));
        // A key length that points past the end.
        assert!(matches!(unseal(&[200, 0, 0, 0, 1, 2]), Err(VaultError::Io(_))));
        // Key material, but no one-time key or database after it.
        let key = KeyMaterial::from_password(Zeroizing::new("pw".into())).to_bytes();
        let mut bytes = (key.len() as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(&key);
        assert!(matches!(unseal(&bytes), Err(VaultError::Io(_))));
    }
}

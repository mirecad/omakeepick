# OmaKeePick

A Listary-style KeePass picker for [Omarchy](https://omarchy.org). Press a key anywhere, type a
few letters of an entry, and press Enter to copy its password, or Ctrl+Enter to have OmaKeePick
type the username, Tab and password into the window you were in. A padlock in the bar shows
whether the database is unlocked.

https://github.com/user-attachments/assets/ad275e2c-312c-4ed2-b3a7-d86c1eb85e74

- **One search box** in the middle of the screen. Fuzzy full-text search over title, username,
  URL, group path, tags and notes. It ignores case and diacritics (`zilina` finds `Žilina`) and
  ranks the entries you use often and recently first. Before you type, it lists the entries you
  used since the last unlock, the latest on top. Copy the username, reopen the picker, and the
  same entry is already selected for its password.
- **Auto-type** with KeePass sequences: `{USERNAME}{TAB}{PASSWORD}{ENTER}` by default, or the
  sequence set on the entry or its group.
- **Copy** the username, password, URL or current TOTP code. Copied values are hidden from
  clipboard history and cleared after 15 seconds.
- **Quick unlock** with a short PIN after the screen locks or after an idle timeout. The PIN
  only works in the current session: after a reboot or suspend you need the full master
  password again.
- **Read-only.** OmaKeePick never writes to your database. Keep using KeePassXC (or anything
  else) to edit it, and the picker reloads the file when it changes.

## Requirements

- Omarchy 4.
- `wtype` for auto-type and `wl-clipboard` 2.3 or newer for copying. Both ship with Omarchy.
- `curl`, to download the prebuilt helper (x86_64 and aarch64). Elsewhere, or with
  `bin/install --source`, the helper is built from source, which needs Rust
  (`omarchy pkg add rust`).
- A KeePass database in KDBX 3.1 or 4.x format. KeePassXC itself is not needed.

## Install

```bash
omarchy plugin add https://github.com/mirecad/omakeepick.git --enable
```

On first start the plugin installs its helper, `omakeepickd`. It downloads the prebuilt binary
from this repository's releases and checks it against the SHA-256 pinned in
`bin/omakeepickd.sha256`. If it can't, it builds the helper from source. To run the installer
yourself:

```bash
~/.config/omarchy/plugins/mirecad.omakeepick/bin/install            # download, or build
~/.config/omarchy/plugins/mirecad.omakeepick/bin/install --source   # always build
```

Then bind a key in `~/.config/hypr/bindings.lua`:

```lua
o.bind("SUPER + SHIFT + K", "KeePass picker", "omarchy-shell shell toggle mirecad.omakeepick")
```

Optionally, to make the picker pop up without a fade, like the stock pickers, add this to
`~/.config/hypr/hyprland.lua`:

```lua
hl.layer_rule({ match = { namespace = "^omakeepick$" }, no_anim = true, animation = "none" })
```

## Remove

```bash
omarchy plugin remove mirecad.omakeepick
pkill -x omakeepickd   # stop the helper; it locks and wipes the database first
```

Then delete the `SUPER + SHIFT + K` binding and the `omakeepick` layer rule, if you added them.
OmaKeePick never writes to your database, so there is nothing else to undo. To also forget the
last database path, the usage counts and the helper's log (which names the database file),
delete `~/.local/state/omakeepick`. The installer's working directory, and the build cache of a
helper built from source, is `~/.cache/omakeepick`.

## Use

The first time, the picker shows an unlock card:

- **Database:** click it or press **Ctrl+O** to choose the `.kdbx` file.
- **Key file:** optional. Click it or press **Ctrl+K**.
- **Hardware key:** optional (YubiKey, OnlyKey or Nitrokey HMAC-SHA1 challenge-response).
  Click it or press **Ctrl+Y** to select a slot, and **Ctrl+R** to rescan.
- **Master password.**
- **PIN:** optional, at least 4 characters. It enables quick unlock for this session (always
  requiring the hardware key as well if one is used).

Enter unlocks, and Tab moves between the fields. The database, key file and hardware key
selector are remembered for next time.

Once the database is open, the picker searches it. The main keys are listed at the bottom of
the picker:

| Key | Action |
|---|---|
| typing | search |
| ↑ ↓ PgUp PgDn Home End | move the selection |
| **Enter** | copy the password (so does a double click) |
| **Ctrl+Enter** | auto-type the entry into the previously focused window |
| **Ctrl+Shift+Enter** | type only the password |
| **Ctrl+B** | copy the username |
| **Ctrl+C** | copy the password |
| **Ctrl+T** | copy the current TOTP code |
| **Ctrl+L** | copy the URL |
| Ctrl+U, Ctrl+Backspace | clear the query or the last word |
| Esc | clear the query; press it again to close |

Search also understands fzf syntax: `'exact`, `^prefix`, `suffix$`, `!exclude`.

**The bar padlock:**

- A dim padlock means no database is open, a closed one means it is locked, and an open one
  means it is unlocked.
- Hovering shows the time left until the auto-lock.
- Left click opens a small panel with the status, a countdown and buttons to *Open picker*,
  *Lock*, *Close database* and *Open database…*.
- Right click locks right away. Middle click opens the picker.

**Locking:**

- The database locks after 30 minutes without use, when the screen locks, and before
  suspend or hibernate.
- After an idle or screen lock, the PIN opens it again.
- After 3 wrong PINs, after suspend or hibernate, or after *Close database*, the PIN no longer
  works and you need the master password.
- A lock always wins. If the screen locks or the machine suspends while an unlock is still
  running, that unlock is stopped and the database stays locked. Auto-type in progress stops
  within half a second (after one more key, if you set keys slower than that), and a copied
  value is taken off the clipboard at once. Before suspend,
  the daemon holds the system back for a few seconds at most until this is done, and once a
  suspend has started nothing can be unlocked until the machine is awake again.

### Settings

The settings live on the plugin's entry in `~/.config/omarchy/shell.json`:

```json
{ "id": "mirecad.omakeepick", "idleLockMinutes": 15, "autotypeSequence": "{USERNAME}{TAB}{PASSWORD}{ENTER}" }
```

| Setting | Default | Meaning |
|---|---|---|
| `idleLockMinutes` | 30 | lock after this many minutes without a search or action (0: never) |
| `clipboardClearSeconds` | 15 | clear a copied value after this long, if it is still there (0: never) |
| `autotypeSequence` | `{USERNAME}{TAB}{PASSWORD}{ENTER}` | default auto-type sequence |
| `typeDelayMs` | 8 | delay between typed characters; raise it if apps drop keys |
| `autotypeStartDelayMs` | 250 | wait before typing, so focus can return to the target window |
| `recentCount` | 8 | recent entries shown before you type (the ones used since the unlock first) |
| `notifyOnCopy` | true | show a notification with the countdown when something is copied |

### Auto-type syntax

The syntax is the KeePass/KeePassXC subset that matters for logins:

- **Fields:** `{USERNAME}` `{PASSWORD}` `{TITLE}` `{URL}` `{NOTES}` `{TOTP}`, and custom fields
  with `{S:Field name}`.
- **Keys:** `{TAB}` `{ENTER}` `~` `{SPACE}` `{BS}` `{DEL}` `{UP}`… `{F1}`–`{F16}`. Add a count
  to repeat a key: `{TAB 2}`.
- **Modifiers:** `+` (Shift), `^` (Ctrl) and `%` (Alt) apply to the next key or character, as
  in `^a`. They can't apply to a field: `+{PASSWORD}` is refused, because the first character
  would have to go on `wtype`'s command line.
- **Timing:** `{DELAY 500}` pauses, and `{DELAY=20}` sets the delay between keystrokes.
- **Other:** `{CLEARFIELD}`, plus the literal escapes `{+}` `{^}` `{%}` `{~}` `{{}` `{}}`.
- **Refused on purpose:** Alt (`%`) and the `{WIN}` keys, because a sequence stored in a shared
  database could use them to move focus to another window before typing the password. A
  sequence is limited to 4096 characters and types at most 8192 characters.

In XWayland windows (old Electron and Java apps), text is pasted via the clipboard instead of
typed. Each piece is on the clipboard only for its paste.

TOTP works with KeePassXC's `otp` field (`otpauth://` URIs, including Steam), KeePass 2's
`TimeOtp-*` fields and the legacy `TOTP Seed`/`TOTP Settings` fields.

## Security

- **All key handling is in `omakeepickd`.** It is a small Rust daemon, and it is the only
  process that opens the database. The shell plugin (QML inside your desktop shell) only ever
  sees entry titles, usernames and group names. Passwords, notes and TOTP secrets never reach
  it: the daemon types and copies them itself.
- **Passwords and field values never appear on a command line.** The master password and PIN
  go from the unlock field straight to the daemon, and the field is cleared. Passwords,
  usernames and other field values go to `wtype` and `wl-copy` on stdin, never as arguments, so
  other users can't read them from `/proc/<pid>/cmdline`. For the same reason, notifications
  never name an entry or quote anything from the database: their text is passed to
  `omarchy-notification-send` as arguments, and Omarchy keeps it in its notification history.
  The one exception is auto-type's own arguments: key names and the character of a shortcut
  like `^a`. Both come from the auto-type sequence, which can be saved in the database, so keep
  secrets in fields, not in a sequence.
- **The daemon is locked down.**
  - It listens on `$XDG_RUNTIME_DIR/omakeepick/sock`. The socket's directory is mode `0700`,
    and connections from other users are refused (checked with `SO_PEERCRED`).
  - Core dumps are off, and the process is marked non-dumpable, so other processes of yours
    can't `ptrace` it or read its memory.
  - Its memory is not pinned, so while unlocked the kernel may swap it. Locking, including the
    automatic lock before suspend or hibernate, wipes the decrypted database first.
  - Reading the files and deriving the key both run in a helper process
    (`omakeepickd open-db`, a second copy of the same binary, hardened the same way), because
    neither can be interrupted from inside. A derivation takes as long as the file's header
    says, and a file on a network share that stopped answering can hang forever. The helper
    reads the database and the key file first. Only when that is done does the daemon send it
    the master password on a pipe, and the decrypted database comes back on one. So nothing
    ever waits on a file with a credential in hand, and the daemon itself never opens either
    file. A lock, suspend or exit makes the daemon forget the password at once and kill the
    helper with `SIGKILL`, and the daemon waits until the helper is gone before it lets the
    system sleep. An unlock that was in flight when the machine hibernates leaves nothing in
    the image. (A helper that the kernel cannot kill at once is one stuck in a file read,
    which is before it was given the password.) The helper dies with the daemon too, and a
    parser crash on a malformed file takes down the helper, not the daemon.
  - The helper does not hand the daemon what it has no use for. Attachments and the earlier
    versions of entries, old passwords among them, never leave the helper. Reading that
    hand-over is the one piece of work on the database the daemon does itself, on a thread a
    lock cannot stop, so its size is not left to the file: more than 32 MiB (some forty
    thousand entries) is refused, which keeps it to about two thirds of a second at worst
    and a few milliseconds for an ordinary database. The search index is built in the same
    go. It takes a fixed length of every text at most and a group's path once, however many
    entries the group has, so it stays in proportion to the hand-over. The helper also cuts
    each entry's tags to what the index takes: a tag is one byte of file and far more than
    that in memory.
  - A lock does not wait for a search to end. How long one takes goes by how much text the
    database has, so the daemon searches for two milliseconds at a time (and to the end of
    the entry it is on) and attends to everything else in between. A lock that arrives in
    the middle ends the search, and so does a newer search, so there is never more than one
    to wait a step for.
  - The file does not decide how much memory the helper takes. A KeePass database is saved
    compressed, and nothing in the file says what it unpacks to: a megabyte of file can hold
    a gigabyte of attachment, and the parser unpacks all of it before anything can be left
    out. So the first thing the helper does, before it reads anything, is have the kernel
    limit its memory to 1.5 GiB (`RLIMIT_DATA`, which it cannot raise again). The number is
    the same for every file. A key derivation that asks for more than 1 GiB is refused from
    the header, so the derivation fits in it. A database that needs more than the limit is
    not opened, and the unlock says so. The same goes for one that a sync peer saves over
    the database you have open: it is not loaded, and the one you had stays.
  - Copying and typing hold as little as they can, and a lock ends them wherever they are.
    - Auto-type takes a field's value from the database when that field's turn comes, and
      drops it once it is typed. The wait before typing, a `{DELAY}` and the key presses in
      between pass with no secret in hand. A lock drops what the action has at that moment,
      in the middle of a pause as much as in the middle of a password.
    - `wtype` is handed text in short bursts: no more than it types in half a second (41
      characters at the default speed, one at a time if you set keys slower than that). It
      reads all of its input before it types any, and it is deliberately not killed on a
      lock, because between a key press and its release that would leave the key held down
      in your window. So after a lock it types the burst it has, and that is all.
    - A copied value is held by a `wl-copy` that stays the daemon's own child (`wl-copy
      --foreground`), with its buffer file in the daemon's runtime directory, not in `/tmp`.
      That process is the clipboard entry: clearing it is killing it, which the daemon does
      itself, at once, on a lock, when the clear timer runs out and when it exits. Nothing
      else has to answer for the value to be gone, and as long as that process runs the
      clipboard is not read back to check. This is why wl-clipboard 2.3 is needed: an older
      `wl-copy` kept its buffer in `/tmp` and would leave it there when killed.
    - What that cannot reach is a copy somebody else made. `wl-copy` ends on its own as soon
      as you copy something else, and a clipboard manager that keeps copies in spite of the
      "sensitive" hint has its own. Omarchy's clipboard history honours the hint. For a
      manager that takes the selection over, the daemon reads the clipboard once, and clears
      it if it is still its value, as far as that manager and the compositor answer.
    - Before a suspend the daemon waits until all of these are gone, and a `wtype` that is
      still at it when logind's time is nearly up is killed.
  - That covers the database and the key file, which can be on network or removable storage.
    The daemon's own files are another matter: its binary, its log and its state file live in
    your home directory, and if that is a network mount that hangs, the daemon hangs with it,
    like the rest of your session.
- **The prebuilt helper is pinned.** Each commit of the plugin names the SHA-256 of the one
  release binary per architecture it installs (`bin/omakeepickd.sha256`), so a release file
  swapped later is refused. From 0.1.1 on, release binaries also carry a GitHub build attestation, and
  `gh attestation verify ~/.config/omarchy/plugins/mirecad.omakeepick/bin/omakeepickd -R mirecad/omakeepick`
  confirms that yours was built by this repository's release workflow. To skip the download
  entirely, build the helper yourself with `bin/install --source`.
- **How the PIN works.** With a PIN, the daemon keeps the database credentials in memory,
  encrypted with `ChaCha20-Poly1305` under a key derived from the PIN with `Argon2id`
  (64 MiB). Three wrong PINs, suspend, hibernate, *Close database* or the daemon exiting
  destroy that copy. The three-try limit holds only inside the running daemon: anyone who can
  read its memory can try PINs offline, and a 4-digit PIN falls in minutes. So the PIN is only
  as strong as this process's memory isolation. If that worries you, don't set one.
- **What "locked" means.** Locking drops the decrypted database, the key material and the
  clipboard value, and ends a copy or auto-type that was running. Live secrets are wiped where the code holds them; memory that the parser
  library freed on its own while the database was open is not scrubbed, which on Omarchy
  matters little because swap, and so a hibernation image, is inside the encrypted disk.
- **Not stored anywhere:** passwords, PINs or hardware key responses.
  `~/.local/state/omakeepick/state.json` holds only the last database, key-file paths,
  hardware key selector (serial and slot), plus per-entry use counts (by UUID) for ranking.

Found a vulnerability? Please report it privately, as described in [SECURITY.md](SECURITY.md).

## Limitations

- KDBX 3.1 and 4.x with a password, a key file (XML v1/v2, 32/64-byte and arbitrary key files)
  and/or a KeePassXC HMAC-SHA1 challenge-response hardware key (YubiKey, OnlyKey, Nitrokey over
  USB HID OTP, plus optional PC/SC for NFC readers and CCID-only YubiKeys when `libpcsclite.so.1`
  and `pcscd` are installed) are supported. On Linux, OTP-only keys without FIDO/CCID interfaces
  may need a udev `uaccess` rule so your user can open the USB device node. Files in the format
  of KeePass 1 (`.kdb`) are refused.
- Screen-lock detection asks Omarchy's lock screen every 10 seconds, so a very short lock may
  not lock the database. Suspend and `loginctl lock-session` are detected instantly.
- One database at a time, with at most 32 MiB of entries (some forty thousand), not counting
  attachments and entry histories.
- The database file can be up to 128 MiB, and opening it can take up to 1.5 GiB of memory.
  That is enough for any file of that size whose attachments do not compress. Attachments
  that compress well fit up to a few hundred megabytes unpacked.
- Argon2 is accepted with up to 1 GiB of memory (KeePassXC's default is 64 MiB), and the AES
  key derivation with up to 2^31 rounds, about half a minute of one core.
- Search looks at the first 16 KiB of an entry's notes and the first 1 KiB of its title, user
  name, URL and tags. A group path longer than 256 bytes is shown, and searched, from its end.

## Development

```bash
bin/dev-install     # build the daemon and sync this tree into ~/.config/omarchy/plugins
tests/run           # manifest, JS model tests, qmllint against the shell, cargo tests
```

Changes to `Service.qml` need `omarchy restart shell`, because the service stays loaded. Other
QML hot-reloads. The daemon protocol is documented in [docs/PROTOCOL.md](docs/PROTOCOL.md), and
`omakeepickd ctl status`, `ctl lock` and `ctl search '{"query":"git"}'` talk to it directly.
The test databases in `daemon/tests/fixtures` come from `fixture.xml` via `make.sh`. Their
password is `test-password`.

One test is run by hand, because it hangs a file system on purpose:
`daemon/tests/manual/hung-mount.py path/to/omakeepickd` mounts a small FUSE file system that
stops answering (it needs `fusermount3`, not root) and shows what a suspend lock does to an
unlock whose key file or database is stuck on it.

Another test boots an isolated KVM/QEMU VM with a USB/IP virtual YubiKey (`virtual-yubikey.py`)
to verify real Linux `usbfs`/`nusb` transfers and `keepassxc-cli` interoperability without
touching any physical hardware key:
`daemon/tests/manual/hwkey-vm.py path/to/omakeepickd` (needs `qemu-system-x86_64`, or rootless `podman`, and `/dev/kvm`).

**Releasing:**

1. Bump `version` in both `manifest.json` and `daemon/Cargo.toml`, then run `cargo check` in
   `daemon/` so `Cargo.lock` follows. The workflows build with `--locked`.
2. Run `cargo test --locked --release` in `daemon/`: the release workflow tests in release
   mode, where debug-only test hooks don't exist. Commit, and tag the commit `vX.Y.Z`.
3. Push only the tag: `git push origin vX.Y.Z`. The release workflow builds and tests the
   daemon natively on an x86_64 and an aarch64 runner, and attaches `omakeepickd-x86_64-linux`
   and `omakeepickd-aarch64-linux`, each with its `.sha256` and a build attestation.
4. Verify the binaries and pin them, then commit:

   ```bash
   : > bin/omakeepickd.sha256
   for arch in x86_64 aarch64; do
     gh release download vX.Y.Z -p "omakeepickd-$arch-linux" -D /tmp/rel
     gh attestation verify "/tmp/rel/omakeepickd-$arch-linux" -R mirecad/omakeepick
     printf '%s %s %s\n' X.Y.Z "$arch" "$(sha256sum "/tmp/rel/omakeepickd-$arch-linux" | cut -d' ' -f1)" \
       >> bin/omakeepickd.sha256
   done
   ```

   CI repeats both checks on `main`: each pinned hash must be that of the release binary, and
   each binary's attestation must name this repository's release workflow.

5. Push `main`. `omarchy plugin update` follows `main`, and a plugin whose version has no pinned
   binary builds the daemon from source instead. CI checks the pin against the release.

## License

MIT

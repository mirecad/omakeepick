# omakeepickd protocol

`omakeepickd` is the helper daemon behind the OmaKeePick shell plugin. It is the only
process that ever opens the KDBX file or holds decrypted secrets. The QML plugin talks to it
with newline-delimited JSON (one JSON object per line, UTF-8).

## Transport

* The daemon (`omakeepickd serve`) listens on `$XDG_RUNTIME_DIR/omakeepick/sock`
  (directory `0700`, socket `0600`). Connections from other uids are rejected (`SO_PEERCRED`).
* `omakeepickd attach` is the bridge used by QML: it connects to the socket (spawning
  `omakeepickd serve` in its own session if nothing is listening yet), copies stdin lines to
  the socket and socket lines to stdout. It exits when either side closes. The daemon keeps
  running (and stays unlocked) when the shell restarts.
* `omakeepickd ctl <cmd> [json-args]` sends one request and prints the reply line, e.g.
  `omakeepickd ctl lock`, `omakeepickd ctl status`, `omakeepickd ctl search '{"query":"git"}'`.
  Useful from hooks and for testing. It never auto-spawns the daemon (exit code 3 if the daemon
  is not running).

## Messages

Request (client → daemon):

```json
{"id": 7, "cmd": "search", "query": "git", "limit": 50}
```

`id` is any integer chosen by the client; it is echoed in the reply. Requests are answered
in order per connection, except `unlock`, `quickUnlock`, `act`, `pickFile`, `search` and
`listHardwareKeys`, which can take a while and may be answered after later requests.

Reply (daemon → client):

```json
{"id": 7, "ok": true, ...result fields}
{"id": 7, "ok": false, "error": "locked", "message": "Database is locked"}
```

A `message` never quotes database contents (entry titles, field values, auto-type sequences),
so a client may show it in a desktop notification.

Event (daemon → client, unsolicited, no `id`):

```json
{"event": "state", ...state fields}
{"event": "notice", "level": "info" | "warning" | "error", "message": "Database reloaded"}
```

A `state` event is sent right after a client connects and after every state change.

## State

```json
{
  "event": "state",
  "phase": "closed" | "locked" | "unlocked",
  "busy": false,
  "touchRequired": false,
  "quickUnlock": false,
  "pinAttemptsLeft": 0,
  "db": "/home/me/Secrets.kdbx",
  "keyfile": "/home/me/Secrets.keyx",
  "hardwareKey": {"serial": 12345678, "slot": 2},
  "dbName": "Secrets",
  "entryCount": 0,
  "lockAt": 1761400000000,
  "idleLockMinutes": 30,
  "lockReason": "manual" | "idle" | "screen" | "sleep" | "pin" | "closed" | null
}
```

* `phase`
  * `closed`: no database is open and no quick-unlock key exists. `db`/`keyfile`/`hardwareKey` hold
    the *last used* values (for pre-filling the unlock card) or `null`.
  * `locked`: a database was open and is now locked. `db`/`keyfile`/`hardwareKey` are its
    values. If `quickUnlock` is true the PIN (`quickUnlock` command) re-opens it; otherwise a
    full `unlock` is required.
  * `unlocked`: entries can be searched and used.
* `busy`: an unlock (key derivation or hardware key challenge) or reload is in progress. Show a
  spinner, ignore input.
* `touchRequired`: true while a connected hardware key is waiting for a physical touch.
* `pinAttemptsLeft`: remaining PIN tries while `quickUnlock` is true (starts at 3).
* `lockAt`: Unix epoch milliseconds when the idle timer will lock the database, or `null`.
  Every `search`, `act` and `touch` pushes it forward.
* `lockReason`: why the database last left the unlocked phase.
  `sleep` and `pin` (too many wrong PINs) and `closed` always wipe the quick-unlock key.

## Commands

| cmd | arguments | success result | errors |
|---|---|---|---|
| `status` | — | `{"state": {…}}` | — |
| `configure` | `settings: {…}` (see below, all optional) | `{}` | `bad_request` |
| `unlock` | `db` (path), `keyfile` (path or null), `hardwareKey` (`{"serial": u32 \| null, "slot": 1 \| 2}` or null), `password` (string, may be empty if a key file or hardware key is given), `pin` (string or null) | `{}` | `busy`, `not_found`, `bad_credentials`, `keyfile_error`, `hwkey_not_found`, `hwkey_timeout`, `hwkey_error`, `format_error`, `bad_request`, `cancelled` |
| `quickUnlock` | `pin` | `{}` | `no_quick_unlock`, `bad_pin` (+ `attemptsLeft`), `hwkey_not_found`, `hwkey_timeout`, `hwkey_error`, `busy`, `cancelled` |
| `listHardwareKeys` | — | `{"keys": [{"serial": u32, "slot": 1 \| 2, "name": "…", "transport": "usb" \| "pcsc", "touch": bool}], "connectedDevices": n, "permissionDenied": bool}` | `hwkey_timeout`, `hwkey_error` |
| `lock` | `reason` (optional, `manual` default; `screen` from the lock-screen watcher) | `{}` | — |
| `close` | — | `{}` | — |
| `search` | `query` (string, at most 256 bytes; only the first 16 words count), `limit` (int, default 50, at most 500) | `{"entries": [Entry…], "total": n}` | `locked`, `bad_request`, `cancelled` |
| `act` | `entry` (entry id), `action` (see below) | `{}`; copy actions: `{"clearsIn": seconds, "copied": "password"}` | `locked`, `not_found`, `no_field`, `autotype_disabled`, `tool_missing`, `failed`, `cancelled` |
| `pickFile` | `kind`: `db` or `keyfile` | `{"path": "/abs/path", "keyfile": "/abs/path" \| null, "hardwareKey": {…} \| null}` (for `db`: the key file and hardware key last used with that database) | `cancelled`, `failed` |
| `touch` | — | `{}` | — |
| `quit` | — | `{}` (the daemon locks, wipes and exits) | — |

`search` with an empty query returns recently used entries, at most `recentCount` of them
and possibly none. First come the entries used since the database was unlocked, the latest
first. The daemon keeps that list in memory only, and every lock drops it. Then come the
entries used most often and most recently over time, from the use counts in the state file.
An `act` that is accepted counts as a use. A search over a large database is done a
little at a time, and other requests are answered in between: the replies to two searches
can arrive in either order, so go by `id`. A lock that arrives while a search is under way
ends it, and it fails with `locked`. A newer search, from any client, ends it too, and it
fails with `cancelled`.

A lock always wins over an unlock that is still running. If `lock`, `close` or an automatic
lock (idle, screen lock, suspend) arrives while an `unlock` or `quickUnlock` is in progress, the
daemon drops the credentials, stops the helper process (sending `SIGTERM` briefly first if it is
waiting on a hardware key, so it aborts the key's touch prompt and reattaches the HID driver,
then `SIGKILL`), and the request fails with `cancelled` at once; the state stays as the lock
left it. A quick unlock always re-challenges the hardware key (HMAC responses are never cached
in memory). A quick unlock cancelled by a lock that keeps the PIN (manual,
idle, screen) keeps it; one cancelled by suspend or `close` loses it, whether the PIN was right
(`cancelled`) or wrong (`no_quick_unlock`). If a hardware key is unplugged or times out during a
quick unlock, the PIN key is kept. A reload that was reading the file is stopped too. On a
database that uses a hardware key, background reload never waits for touch: passive slots reload
automatically, while touch-required or unplugged keys keep the open database and emit a warning
notice.

The same holds for `act`, which fails with `cancelled` at once wherever a lock finds it: in
the wait before typing, in a `{DELAY}`, while a value is typed or pasted, or while `wl-copy`
is taking one. An auto-type holds a field's value only while that field is being typed, so in
a pause it has none. The value in hand is dropped with the request; a `wtype` that is typing
is not killed (it could leave a key held down) and types the burst it was given, at most half
a second's worth, or a single key if keys are set slower than that. A copied value is taken off
the clipboard by the lock itself, by killing the `wl-copy` that holds it.

An unlock whose database or key file cannot be read within 30 s fails with `failed`, and so
does one whose database file is over 128 MiB. A database fails with `format_error` if it is
not KDBX 3.1 or 4, if its key derivation settings are beyond what is accepted (Argon2 over
1 GiB of memory, AES over 2^31 rounds), if it takes more than 1.5 GiB of memory to open, or if
it has more than 32 MiB of entries. A reload that fails keeps the database that was open and sends a `warning`
notice.
From the moment logind announces a sleep until it reports the wake-up, `unlock` and
`quickUnlock` are refused with `cancelled`: such a request starts after the sleep's lock, which
therefore could not stop it.
Before suspend the daemon waits until all of that is over (the requests have ended, the helper
and the tools they started are gone) before it lets the system sleep, for as long as logind's
`InhibitDelayMaxSec` allows; a `wtype` still typing at the end of that time is killed. On exit
it waits the same way for up to 2 s.

### Entry (search result)

Never contains secrets: no password, notes, custom field values or TOTP secret. `title` and
`username` are at most 1 KiB and `group` at most 256 bytes long: what is longer in the
database is cut and marked with `…` (a group path at its beginning, the others at their end;
within a path, a single group's name is cut at 96 bytes).

```json
{
  "id": "6f1c…-uuid",
  "title": "GitHub",
  "username": "madev",
  "group": "Personal/Dev",
  "hasUsername": true,
  "hasPassword": true,
  "hasUrl": true,
  "hasTotp": false,
  "autotype": true
}
```

`group` is the path below the root group (root name omitted), `/`-separated, `""` for the root.

### Actions

| action | what the daemon does |
|---|---|
| `autotype` | waits `autotypeStartDelayMs` (so the overlay can hide and focus return), then types the entry's auto-type sequence into the focused window |
| `typePassword` | same, but types only `{PASSWORD}` |
| `copyUsername`, `copyPassword`, `copyUrl`, `copyTotp` | copies the value with a `wl-copy --foreground --sensitive` that the daemon keeps as its child, and kills it after `clipboardClearSeconds`, or on a lock, unless something else was copied by then (which ends it anyway). Fails with `tool_missing` if wl-clipboard is older than 2.3 |

The client must hide the overlay **before** sending `autotype` / `typePassword`.

### Settings (`configure`)

| key | default | meaning |
|---|---|---|
| `idleLockMinutes` | 30 | lock after this many minutes without `search`/`act`/`touch`; 0 disables |
| `clipboardClearSeconds` | 15 | 0 disables clearing |
| `autotypeSequence` | `{USERNAME}{TAB}{PASSWORD}{ENTER}` | default sequence (KeePass syntax); entry / group sequences override it |
| `typeDelayMs` | 8 | delay between typed characters |
| `autotypeStartDelayMs` | 250 | delay before typing starts |
| `recentCount` | 8 | number of entries returned for an empty query |

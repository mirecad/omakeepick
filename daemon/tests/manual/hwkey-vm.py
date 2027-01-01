#!/usr/bin/env python3
"""End-to-end KVM/QEMU + USB/IP virtual YubiKey test suite for omakeepickd.

usage: hwkey-vm.py [path/to/omakeepickd] [--kernel PATH]

Boots a lightweight headless KVM/QEMU VM using the host kernel and a tiny throwaway initramfs
built on the fly (containing only 9p/usbip/vhci-hcd modules), mounts the host root read-only
via virtio-9p, attaches `virtual-yubikey.py` to `vhci-hcd`, and runs real `nusb` USB HID OTP
transfers plus `keepassxc-cli` interoperability checks as an unprivileged user inside the VM.

Never touches your physical YubiKey or personal KeePass databases on the host.
Requires `qemu-system-x86_64` (or `qemu-system-aarch64` on arm64, or rootless `podman` on
x86_64) and `/dev/kvm`.

Not part of `cargo test`: booting a VM and attaching a virtual USB device runs by hand.
"""
import argparse
import hashlib
import hmac
import io
import os
import platform
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "..", "..", ".."))
VIRTUAL_YK = os.path.join(SCRIPT_DIR, "virtual-yubikey.py")
SECRET_HEX = "00112233445566778899aabbccddeeff00112233"
PASSWORD = "test-password"

REQUIRED_MODULES = [
    "netfs",
    "9pnet",
    "9pnet_virtio",
    "9p",
    "usbip-core",
    "vhci-hcd",
]

# Runs inside the VM as root right after mounting host root read-only at /mnt.
GUEST_SCRIPT = r'''#!/usr/bin/env python3
import fcntl, functools, glob, json, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time
print = functools.partial(print, flush=True)

BINARY = sys.argv[1]
VIRTUAL_YK = sys.argv[2]
SECRET_HEX = "00112233445566778899aabbccddeeff00112233"
PASSWORD = "test-password"
SERIAL = 12345678

def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()

def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

def write_text(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)

def bring_up_loopback():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            ifreq = struct.pack("16sH14s", b"lo", 0x41, b"")  # IFF_UP | IFF_RUNNING
            fcntl.ioctl(sock.fileno(), 0x8914, ifreq)  # SIOCSIFFLAGS
        finally:
            sock.close()
    except OSError:
        subprocess.run(["ip", "link", "set", "lo", "up"], check=False)

def find_yk_usb_dev():
    for d in sorted(glob.glob("/sys/bus/usb/devices/*")):
        vid_p = os.path.join(d, "idVendor")
        pid_p = os.path.join(d, "idProduct")
        if not (os.path.isfile(vid_p) and os.path.isfile(pid_p)):
            continue
        if read_text(vid_p).strip() == "1050" and read_text(pid_p).strip() == "0407":
            bus = int(read_text(os.path.join(d, "busnum")).strip())
            dev = int(read_text(os.path.join(d, "devnum")).strip())
            return d, f"/dev/bus/usb/{bus:03d}/{dev:03d}"
    return None, None

def wait_for(pred, timeout=10.0, msg="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = pred()
        if val:
            return val
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for {msg}")

def start_virtual_yk(ctl_dir):
    shutil.rmtree(ctl_dir, ignore_errors=True)
    os.makedirs(ctl_dir, mode=0o755)
    proc = subprocess.Popen(
        [sys.executable, VIRTUAL_YK, "--attach", "--secret-hex", SECRET_HEX, "--ctl-dir", ctl_dir],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    wait_for(lambda: os.path.exists(os.path.join(ctl_dir, "ready")) or proc.poll() is not None,
             msg="virtual YubiKey attach")
    if proc.poll() is not None:
        raise RuntimeError(f"virtual-yubikey exited early: {proc.stdout.read()}")
    sysdev, usbnode = wait_for(lambda: find_yk_usb_dev()[0] and find_yk_usb_dev(), msg="USB node")
    os.chmod(usbnode, 0o666)
    return proc, sysdev, usbnode

def stop_virtual_yk(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

class DaemonClient:
    def __init__(self, runtime_dir, state_dir, uid=65534, gid=65534):
        self.runtime_dir = runtime_dir
        self.state_dir = state_dir
        os.makedirs(runtime_dir, mode=0o700, exist_ok=True)
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        os.chown(runtime_dir, uid, gid)
        os.chown(state_dir, uid, gid)
        env = dict(os.environ, OMAKEEPICK_RUNTIME_DIR=runtime_dir, OMAKEEPICK_STATE_DIR=state_dir,
                   OMAKEEPICK_NO_LOGIND="1", HOME=state_dir)
        self.proc = subprocess.Popen(
            [BINARY, "serve"], env=env, user=uid, group=gid,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.sock_path = os.path.join(runtime_dir, "sock")
        wait_for(lambda: os.path.exists(self.sock_path) or self.proc.poll() is not None,
                 msg="daemon socket")
        if self.proc.poll() is not None:
            raise RuntimeError(f"daemon exited: {self.proc.stderr.read().decode()}")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(20)
        os.setegid(gid)
        os.seteuid(uid)
        try:
            self.sock.connect(self.sock_path)
        finally:
            os.seteuid(0)
            os.setegid(0)
        self.fh = self.sock.makefile("rwb", buffering=0)
        self.next_id = 1
        self.events = []
        hello = self.read()
        assert hello["event"] == "state", hello

    def read(self):
        line = self.fh.readline()
        if not line:
            raise RuntimeError("daemon socket closed")
        return json.loads(line.decode())

    def send(self, cmd, **kwargs):
        rid = self.next_id
        self.next_id += 1
        msg = dict(kwargs, id=rid, cmd=cmd)
        self.fh.write((json.dumps(msg) + "\n").encode())
        return rid

    def reply(self, rid):
        for i, m in enumerate(self.events):
            if m.get("id") == rid:
                return self.events.pop(i)
        while True:
            m = self.read()
            if m.get("id") == rid:
                return m
            self.events.append(m)

    def req(self, cmd, **kwargs):
        return self.reply(self.send(cmd, **kwargs))

    def wait_event(self, pred, what):
        for i, m in enumerate(self.events):
            if pred(m):
                return self.events.pop(i)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            m = self.read()
            if pred(m):
                return m
            self.events.append(m)
        raise RuntimeError(f"timed out waiting for {what}")

    def close(self):
        try:
            self.req("quit")
        except Exception:
            pass
        try:
            self.fh.close()
            self.sock.close()
        except Exception:
            pass
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)

def run_all():
    work = tempfile.mkdtemp(prefix="hwkey-vm-", dir="/run")
    os.chmod(work, 0o755)
    ctl = os.path.join(work, "yk-ctl")
    fixtures_dir = sys.argv[3]
    db_slot1 = os.path.join(work, "slot1.kdbx")
    db_slot2 = os.path.join(work, "slot2.kdbx")
    shutil.copy2(os.path.join(fixtures_dir, "slot1.kdbx"), db_slot1)
    shutil.copy2(os.path.join(fixtures_dir, "slot2.kdbx"), db_slot2)
    os.chmod(db_slot1, 0o666)
    os.chmod(db_slot2, 0o666)

    # Check if keepassxc-cli is available inside the VM.
    has_kpxc = shutil.which("keepassxc-cli") is not None

    bring_up_loopback()
    yk_proc, sysdev, usbnode = start_virtual_yk(ctl)
    daemon = None
    try:
        # 1. list-hwkeys detects both slots over real Linux usbfs + nusb.
        run_env = dict(os.environ, HOME=work)
        out = subprocess.check_output([BINARY, "list-hwkeys"], user=65534, group=65534, env=run_env, text=True)
        disc = json.loads(out)
        print(f"[1] list-hwkeys: {disc}")
        assert disc["permissionDenied"] is False
        assert disc["connectedDevices"] >= 1
        slots = {(k["serial"], k["slot"]): k["touch"] for k in disc["keys"]}
        assert slots == {(SERIAL, 1): False, (SERIAL, 2): True}, slots

        # Verify non-OTP interfaces (FIDO/CCID) were never touched.
        tel = read_json(os.path.join(ctl, "telemetry.json"))
        assert tel["other_interface_requests"] == [], tel

        daemon = DaemonClient(os.path.join(work, "run"), os.path.join(work, "state"))

        # 2. Unlock passive Slot 1 (seed[31] == 0x20 database created on host!).
        r = daemon.req("unlock", db=db_slot1, keyfile=None,
                       hardwareKey={"serial": SERIAL, "slot": 1}, password=PASSWORD, pin="2468")
        assert r["ok"], r
        found = daemon.req("search", query="SlotOne")
        assert found["entries"][0]["title"] == "SlotOne", found
        print("[2] Passive Slot 1 KDBX4 (seed[31]==0x20) unlocked OK")

        # 2b. Interop with real keepassxc-cli if present.
        if has_kpxc:
            ls_proc = subprocess.run(
                ["keepassxc-cli", "ls", "-q", "-y", f"1:{SERIAL}", db_slot1],
                input=PASSWORD + "\n", text=True, capture_output=True, timeout=15,
            )
            if ls_proc.returncode != 0:
                print(f"[2b] keepassxc-cli ls failed rc={ls_proc.returncode} out={ls_proc.stdout!r} err={ls_proc.stderr!r}")
                print(f"[2b] telemetry={read_json(os.path.join(ctl, 'telemetry.json'))}")
                assert False, ls_proc.stderr
            ls_out = ls_proc.stdout
            assert "SlotOne" in ls_out, ls_out
            # Have keepassxc-cli itself add an entry and re-save with a brand new KDF seed!
            add_proc = subprocess.run(
                ["keepassxc-cli", "add", "-q", "-y", f"1:{SERIAL}", "-u", "vmuser", db_slot1, "FromKeePassXC"],
                input=PASSWORD + "\n", text=True, capture_output=True, timeout=15,
            )
            if add_proc.returncode != 0:
                print(f"[2b] keepassxc-cli add failed rc={add_proc.returncode} out={add_proc.stdout!r} err={add_proc.stderr!r}")
                assert False, add_proc.stderr
            # 6a. Passive Slot 1 background reload should pick up the new entry automatically!
            wait_for(
                lambda: any(e["title"] == "FromKeePassXC"
                            for e in daemon.req("search", query="FromKeePassXC")["entries"]),
                timeout=10, msg="passive reload after keepassxc-cli add",
            )
            print("[2b+6a] keepassxc-cli ls/add interop + passive background reload OK")
        else:
            print("[2b] keepassxc-cli not available in VM; skipping interop sub-check")

        # 3. Quick unlock ALWAYS requires the hardware key.
        assert daemon.req("lock", reason="manual")["ok"]
        stop_virtual_yk(yk_proc)
        yk_proc = None
        time.sleep(0.3)
        missing = daemon.req("quickUnlock", pin="2468")
        assert missing["error"] == "hwkey_not_found", missing
        st = daemon.req("status")["state"]
        assert st["quickUnlock"] is True and st["pinAttemptsLeft"] == 3, st

        yk_proc, sysdev, usbnode = start_virtual_yk(ctl)
        assert daemon.req("quickUnlock", pin="2468")["ok"]
        print("[3] Quick unlock requires hardware key (detached fails, reattached succeeds) OK")

        # 4. Touch-required Slot 2 unlock (hwkey-only).
        assert daemon.req("close")["ok"]
        rid = daemon.send("unlock", db=db_slot2, keyfile=None,
                          hardwareKey={"serial": SERIAL, "slot": 2}, password="", pin="1357")
        daemon.wait_event(lambda e: e.get("event") == "state" and e.get("touchRequired") is True,
                          "touchRequired=true")
        write_text(os.path.join(ctl, "touch"), "1\n")
        assert daemon.reply(rid)["ok"]
        assert daemon.req("search", query="SlotTwo")["entries"][0]["title"] == "SlotTwo"
        print("[4] Touch-required Slot 2 unlock OK")

        # 4b. keepassxc-cli Slot 2 (hwkey-only, touch-required) interop.
        if has_kpxc:
            before_s2 = read_json(os.path.join(ctl, "telemetry.json"))["challenges_slot2"]
            stop_touch = threading.Event()
            def _auto_touch():
                deadline = time.monotonic() + 10
                while not stop_touch.is_set() and time.monotonic() < deadline:
                    try:
                        cur = read_json(os.path.join(ctl, "telemetry.json"))["challenges_slot2"]
                        if cur > before_s2:
                            write_text(os.path.join(ctl, "touch"), "1\n")
                            return
                    except Exception:
                        pass
                    time.sleep(0.05)
                if not stop_touch.is_set():
                    write_text(os.path.join(ctl, "touch"), "1\n")
            t = threading.Thread(target=_auto_touch, daemon=True)
            t.start()
            try:
                ls2 = subprocess.check_output(
                    ["keepassxc-cli", "ls", "-q", "--no-password", "-y", f"2:{SERIAL}", db_slot2],
                    text=True,
                    timeout=15,
                )
            finally:
                stop_touch.set()
                t.join(timeout=2)
            assert "SlotTwo" in ls2, ls2
            print("[4b] keepassxc-cli Slot 2 (hwkey-only, touch-required) interop OK")

        # 4c. Touch-required Slot 2 background reload warns without blocking or locking.
        tmp_slot2 = db_slot2 + ".tmp"
        shutil.copy2(db_slot2, tmp_slot2)
        st2 = os.stat(db_slot2)
        os.utime(tmp_slot2, (st2.st_atime + 2, st2.st_mtime + 2))
        os.chmod(tmp_slot2, 0o666)
        os.replace(tmp_slot2, db_slot2)
        notice = daemon.wait_event(
            lambda e: e.get("event") == "notice" and e.get("level") == "warning",
            "warning notice on touch-required Slot 2 background reload",
        )
        assert daemon.req("search", query="SlotTwo")["entries"][0]["title"] == "SlotTwo"
        print(f"[4c] Touch-required Slot 2 background reload warned cleanly: {notice['message']!r}")

        # 5. Lock/cancel mid-touch sends 0x8f abort to the virtual YubiKey!
        before_aborts = read_json(os.path.join(ctl, "telemetry.json"))["aborts"]
        assert daemon.req("lock", reason="manual")["ok"]
        qid = daemon.send("quickUnlock", pin="1357")
        daemon.wait_event(lambda e: e.get("event") == "state" and e.get("touchRequired") is True,
                          "touchRequired on quickUnlock")
        assert daemon.req("lock", reason="manual")["ok"]
        assert daemon.reply(qid)["error"] == "cancelled"
        after_aborts = read_json(os.path.join(ctl, "telemetry.json"))["aborts"]
        assert after_aborts > before_aborts, f"expected 0x8f abort ({before_aborts} -> {after_aborts})"
        # Verify kernel usbhid reattached cleanly to Interface 0 (helper drops nusb right after 0x8f abort).
        if0_driver_link = os.path.join(sysdev, f"{os.path.basename(sysdev)}:1.0", "driver")
        wait_for(
            lambda: os.path.exists(if0_driver_link) and os.path.basename(os.path.realpath(if0_driver_link)) == "usbhid",
            timeout=3.0, msg="usbhid reattach to Interface 0",
        )
        print(f"[5] Cancel mid-touch sent 0x8f abort ({before_aborts}->{after_aborts}) & reattached usbhid OK")

        # 6b. Permission denied surfaced cleanly when USB node is 000.
        os.chmod(usbnode, 0o000)
        denied = daemon.req("listHardwareKeys")
        assert denied["ok"] and denied["permissionDenied"] is True and denied["keys"] == [], denied
        os.chmod(usbnode, 0o666)
        print("[6b] Permission denied (chmod 000) surfaced cleanly OK")

        # Final telemetry check: non-OTP interfaces never touched.
        tel = read_json(os.path.join(ctl, "telemetry.json"))
        assert tel["other_interface_requests"] == [], tel
        print("[7] Non-OTP interfaces (FIDO & CCID) remained untouched OK")
        print("VM_HWKEY_TEST_PASS")
    finally:
        if daemon:
            daemon.close()
        stop_virtual_yk(yk_proc)

if __name__ == "__main__":
    run_all()
'''


def find_kernel(override):
    if override:
        return override
    kver = os.uname().release
    candidates = [
        f"/usr/lib/modules/{kver}/vmlinuz",
        f"/boot/vmlinuz-{kver}",
        "/boot/vmlinuz-linux",
    ]
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.R_OK):
            return path
    return None


def find_qemu():
    arch = platform.machine()
    name = "qemu-system-aarch64" if arch == "aarch64" else "qemu-system-x86_64"
    found = shutil.which(name)
    if found:
        return ("host", found)
    if shutil.which("podman") and arch == "x86_64":
        return ("podman", name)
    return (None, None)


def resolve_module_path(name):
    out = subprocess.check_output(["modinfo", "-F", "filename", name], text=True).strip()
    if not out or out == "(builtin)":
        return None
    return out


def cpio_add_entry(buf, name, data=b"", mode=0o100644, rdev=0, nlink=1):
    name_b = name.encode("utf-8") + b"\x00"
    hdr = (
        f"070701"
        f"{0:08x}{mode:08x}{0:08x}{0:08x}{nlink:08x}{0:08x}"
        f"{len(data):08x}{0:08x}{0:08x}{0:08x}{rdev:08x}"
        f"{len(name_b):08x}{0:08x}"
    ).encode("ascii")
    buf.write(hdr)
    buf.write(name_b)
    pad = (4 - ((len(hdr) + len(name_b)) % 4)) % 4
    buf.write(b"\x00" * pad)
    buf.write(data)
    dpad = (4 - (len(data) % 4)) % 4
    buf.write(b"\x00" * dpad)


def build_initramfs(out_path, binary_path):
    # Gather the small host binaries needed before switch_root: sh, mount, insmod, mkdir, chmod,
    # switch_root, plus their dynamic libraries.
    bins = ["sh", "mount", "insmod", "mkdir", "chmod", "switch_root", "poweroff"]
    files = {}
    dirs = {"bin", "lib", "lib64", "lib/modules", "proc", "sys", "dev", "mnt", "run", "tmp", "usr", "usr/lib"}

    def add_host_file(host_path, guest_path=None):
        gp = (guest_path or host_path).lstrip("/")
        if gp in files:
            return
        real = os.path.realpath(host_path)
        st = os.stat(real)
        with open(real, "rb") as fh:
            files[gp] = (fh.read(), st.st_mode & 0o7777)
        parent = os.path.dirname(gp)
        while parent:
            dirs.add(parent)
            parent = os.path.dirname(parent)

    for b in bins:
        p = shutil.which(b)
        if not p:
            continue
        add_host_file(p, f"/bin/{b}")
        ldd = subprocess.check_output(["ldd", p], text=True, stderr=subprocess.DEVNULL)
        for line in ldd.splitlines():
            parts = line.split()
            for tok in parts:
                if tok.startswith("/") and os.path.isfile(tok):
                    add_host_file(tok)

    # Arch/Omarchy uses merged /usr: ensure /usr/bin/sh exists too.
    if "bin/sh" in files and "usr/bin/sh" not in files:
        dirs.add("usr/bin")
        files["usr/bin/sh"] = files["bin/sh"]

    # Ensure loader symlink paths exist.
    for mod in REQUIRED_MODULES:
        mpath = resolve_module_path(mod)
        if not mpath:
            continue
        if mpath.endswith(".zst"):
            data = subprocess.check_output(["zstd", "-dc", mpath])
            mname = os.path.basename(mpath)[:-4]
        else:
            with open(mpath, "rb") as fh:
                data = fh.read()
            mname = os.path.basename(mpath)
        files[f"lib/modules/{mname}"] = (data, 0o644)

    # Keep root=none minimal init: mount host root at /mnt, move virtual filesystems, and
    # run the guest test script under chroot (avoids replacing /init and keeps stderr clean).
    init_sh = f"""#!/bin/sh
export PATH=/bin:/usr/bin:/sbin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
for m in netfs 9pnet 9pnet_virtio 9p usbip-core vhci-hcd; do
  if [ -f "/lib/modules/$m.ko" ]; then
    insmod "/lib/modules/$m.ko" || echo "insmod $m failed"
  fi
done
mount -t 9p -o trans=virtio,version=9p2000.L,ro hostroot /mnt || {{ echo "9p hostroot mount failed"; echo o > /proc/sysrq-trigger; }}
mount -t 9p -o trans=virtio,version=9p2000.L,rw work /mnt/tmp || {{ echo "9p work mount failed"; echo o > /proc/sysrq-trigger; }}
mount -t tmpfs tmpfs /mnt/run
mount -t tmpfs tmpfs /mnt/var/tmp
mount --bind /proc /mnt/proc
mount --bind /sys /mnt/sys
mount --bind /dev /mnt/dev
exec switch_root /mnt /bin/sh -c '
  export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
  python3 /tmp/guest.py "{binary_path}" "{VIRTUAL_YK}" "/tmp/fixtures"
  rc=$?
  echo "VM_EXIT_CODE=$rc"
  echo o > /proc/sysrq-trigger
'
""".encode("utf-8")

    buf = io.BytesIO()
    for d in sorted(dirs):
        cpio_add_entry(buf, d, mode=stat.S_IFDIR | 0o755, nlink=2)
    for path, (data, mode) in sorted(files.items()):
        cpio_add_entry(buf, path, data=data, mode=stat.S_IFREG | mode)
    cpio_add_entry(buf, "init", data=init_sh, mode=stat.S_IFREG | 0o755)
    cpio_add_entry(buf, "TRAILER!!!", data=b"", mode=0)
    with open(out_path, "wb") as fh:
        fh.write(buf.getvalue())


def write_test_kdbx4_fixtures(fixtures_dir):
    """Generates `slot1.kdbx` (passive, `salt[31] == 0x20`) and `slot2.kdbx` (touch, hwkey-only)
    via the ignored `generate_vm_hwkey_fixtures` helper test in `daemon/tests/vault.rs`."""
    os.makedirs(fixtures_dir, exist_ok=True)
    rust_src = os.path.join(REPO_ROOT, "daemon")
    salt = bytes([0x33] * 31 + [0x20])
    # Variable-length YubiKey slots strip trailing PKCS#7 padding (0x20) after padding to 64 bytes,
    # so a 32-byte seed ending in 0x20 is hashed as its first 31 bytes.
    pad_len = 64 - len(salt)
    padded = salt + bytes([pad_len]) * pad_len
    end = len(padded)
    while end > 0 and padded[end - 1] == padded[-1]:
        end -= 1
    hmac_hex = hmac.new(bytes.fromhex(SECRET_HEX), padded[:end], hashlib.sha1).hexdigest()
    env = dict(
        os.environ,
        OMAKEEPICK_GEN_FIXTURES_DIR=fixtures_dir,
        OMAKEEPICK_GEN_HMAC_HEX=hmac_hex,
    )
    subprocess.check_call(
        [
            "cargo", "test", "--locked", "--test", "vault", "--",
            "--ignored", "--exact", "generate_vm_hwkey_fixtures",
        ],
        cwd=rust_src,
        env=env,
        stderr=subprocess.DEVNULL,
    )


def main():
    parser = argparse.ArgumentParser(description="Run hardware key tests in an isolated KVM/QEMU VM")
    parser.add_argument("binary", nargs="?", help="Path to omakeepickd binary")
    parser.add_argument("--kernel", help="Path to host vmlinuz kernel image")
    args = parser.parse_args()

    binary = os.path.abspath(
        args.binary
        or os.path.join(REPO_ROOT, "daemon/target/release/omakeepickd")
    )
    if not os.path.isfile(binary):
        sys.exit(f"Binary not found: {binary}")

    mode, qemu = find_qemu()
    if not qemu:
        print("qemu-system-x86_64 (or qemu-system-aarch64) is not installed.")
        print("On Arch/Omarchy: sudo pacman -S qemu-base")
        sys.exit(2)

    if not os.path.exists("/dev/kvm"):
        sys.exit("/dev/kvm is not available")

    kernel = find_kernel(args.kernel)
    if not kernel:
        sys.exit("Could not find a readable host kernel (pass --kernel PATH)")

    with tempfile.TemporaryDirectory(prefix="omakeepick-vm-") as tmp:
        work = os.path.join(tmp, "work")
        fixtures = os.path.join(work, "fixtures")
        os.makedirs(fixtures)
        guest_py = os.path.join(work, "guest.py")
        with open(guest_py, "w", encoding="utf-8") as fh:
            fh.write(GUEST_SCRIPT)
        os.chmod(guest_py, 0o755)

        write_test_kdbx4_fixtures(fixtures)

        initrd = os.path.join(tmp, "initrd.cpio")
        build_initramfs(initrd, binary)

        # Use 2 vCPUs so keepassxc-cli's nested AsyncTask::runAndWaitForFuture calls
        # don't deadlock on a 1-thread QThreadPool.
        qemu_args = [
            "-enable-kvm",
            "-cpu", "host",
            "-smp", "2",
            "-m", "1024",
            "-nographic",
            "-no-reboot",
            "-kernel", kernel,
            "-initrd", initrd,
            "-append", "console=ttyS0 panic=-1 sysrq_always_enabled=1 quiet",
            "-virtfs", "local,path=/,mount_tag=hostroot,security_model=none,readonly=on",
            "-virtfs", f"local,path={work},mount_tag=work,security_model=none",
        ]
        if mode == "host":
            cmd = [qemu] + qemu_args
            print(f"Booting VM with {qemu} and kernel {kernel}...")
        else:
            # Rootless podman fallback when QEMU is not installed on the host.
            podman_qemu_args = [
                "-enable-kvm",
                "-cpu", "host",
                "-smp", "2",
                "-m", "1024",
                "-nographic",
                "-no-reboot",
                "-kernel", "/vm/vmlinuz",
                "-initrd", "/vm/initrd.cpio",
                "-append", "console=ttyS0 panic=-1 sysrq_always_enabled=1 quiet",
                "-virtfs", "local,path=/vmhost,mount_tag=hostroot,security_model=none,readonly=on",
                "-virtfs", "local,path=/vm/work,mount_tag=work,security_model=none",
            ]
            # Mount host paths cleanly under /vmhost inside the container.
            vol_args = [
                "-v", f"{kernel}:/vm/vmlinuz:ro",
                "-v", f"{initrd}:/vm/initrd.cpio:ro",
                "-v", f"{work}:/vm/work:rw",
            ]
            for name in ("usr", "lib", "lib64", "bin", "etc"):
                if os.path.exists(f"/{name}"):
                    vol_args += ["-v", f"/{name}:/vmhost/{name}:ro"]
            vol_args += ["-v", f"{REPO_ROOT}:/vmhost{REPO_ROOT}:ro"]
            if not os.path.abspath(binary).startswith(REPO_ROOT + "/"):
                bdir = os.path.dirname(os.path.abspath(binary))
                vol_args += ["-v", f"{bdir}:/vmhost{bdir}:ro"]
            cmd = [
                "podman", "run", "--rm",
                "--device", "/dev/kvm",
                *vol_args,
                "--entrypoint", "/bin/sh",
                "docker.io/library/alpine:latest",
                "-c",
                "mkdir -p /vmhost/proc /vmhost/sys /vmhost/dev /vmhost/run /vmhost/tmp /vmhost/var/tmp "
                "&& apk add --no-cache qemu-system-x86_64 >/dev/null "
                f"&& exec {shlex.quote(qemu)} " + " ".join(shlex.quote(a) for a in podman_qemu_args),
            ]
            print(f"Booting VM via rootless podman + {qemu} and kernel {kernel}...")

        output_lines = []
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            for line in proc.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                output_lines.append(line)
            proc.wait(timeout=180)
        except KeyboardInterrupt:
            proc.terminate()
            raise
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        output = "".join(output_lines)
        if "VM_HWKEY_TEST_PASS" not in output or "VM_EXIT_CODE=0" not in output:
            sys.exit(1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Pure-stdlib USB/IP virtual YubiKey 5 (1050:0407 OTP+FIDO+CCID) emulator.

Emulates a YubiKey 5 over Linux `vhci-hcd` with zero third-party dependencies and no `usbip` CLI:
  - Interface 0: HID Boot Keyboard / OTP (the only interface OmaKeePick should ever touch)
  - Interface 1: HID FIDO (untouched decoy; telemetry records any class/vendor/set_interface access)
  - Interface 2: CCID smart card (untouched decoy; telemetry records any class/vendor/set_interface access)
  - Slot 1 (0x30): passive HMAC-SHA1 challenge-response
  - Slot 2 (0x38): touch-required HMAC-SHA1 challenge-response (waits for `touch` file in --ctl-dir)

Attaches directly to `/sys/devices/platform/vhci_hcd.0/attach` with `--attach` (requires root inside
a VM or test namespace).
"""
import argparse
import hashlib
import hmac
import json
import os
import signal
import socket
import struct
import sys
import threading
import time

VENDOR_ID = 0x1050
PRODUCT_ID = 0x0407
BCD_DEVICE = 0x0543
SERIAL_NUM = 12345678
SERIAL_STR = str(SERIAL_NUM)

SLOT_DEVICE_SERIAL = 0x10
SLOT_CHAL_HMAC1 = 0x30
SLOT_CHAL_HMAC2 = 0x38

SLOT_WRITE_FLAG = 0x80
RESP_PENDING_FLAG = 0x40
RESP_TIMEOUT_WAIT_FLAG = 0x20
DUMMY_REPORT_WRITE = 0x8F

CONFIG1_VALID = 0x01
CONFIG2_VALID = 0x02
CONFIG2_TOUCH = 0x08

USBIP_CMD_SUBMIT = 1
USBIP_CMD_UNLINK = 2
USBIP_RET_SUBMIT = 3
USBIP_RET_UNLINK = 4
USB_SPEED_FULL = 2
EPIPE = 32
ECONNRESET = 104

# Minimal valid HID report descriptor for Interface 0 (keyboard + 8-byte feature report).
OTP_REPORT_DESC = bytes([
    0x05, 0x01,        # Usage Page (Generic Desktop)
    0x09, 0x06,        # Usage (Keyboard)
    0xA1, 0x01,        # Collection (Application)
    0x05, 0x07,        #   Usage Page (Keyboard/Keypad)
    0x19, 0xE0,        #   Usage Minimum (224)
    0x29, 0xE7,        #   Usage Maximum (231)
    0x15, 0x00,        #   Logical Minimum (0)
    0x25, 0x01,        #   Logical Maximum (1)
    0x75, 0x01,        #   Report Size (1)
    0x95, 0x08,        #   Report Count (8)
    0x81, 0x02,        #   Input (Data,Var,Abs)
    0x95, 0x01,        #   Report Count (1)
    0x75, 0x08,        #   Report Size (8)
    0x81, 0x01,        #   Input (Const,Array,Abs)
    0x95, 0x06,        #   Report Count (6)
    0x75, 0x08,        #   Report Size (8)
    0x15, 0x00,        #   Logical Minimum (0)
    0x25, 0x65,        #   Logical Maximum (101)
    0x05, 0x07,        #   Usage Page (Keyboard/Keypad)
    0x19, 0x00,        #   Usage Minimum (0)
    0x29, 0x65,        #   Usage Maximum (101)
    0x81, 0x00,        #   Input (Data,Array,Abs)
    0x09, 0x03,        #   Usage (Vendor 3)
    0x75, 0x08,        #   Report Size (8)
    0x95, 0x08,        #   Report Count (8)
    0xB1, 0x02,        #   Feature (Data,Var,Abs)
    0xC0,              # End Collection
])

# Minimal valid HID report descriptor for Interface 1 (FIDO CTAPHID).
FIDO_REPORT_DESC = bytes([
    0x06, 0xD0, 0xF1,  # Usage Page (FIDO Alliance)
    0x09, 0x01,        # Usage (U2F Authenticator Device)
    0xA1, 0x01,        # Collection (Application)
    0x09, 0x20,        #   Usage (Input Report Data)
    0x15, 0x00,        #   Logical Minimum (0)
    0x26, 0xFF, 0x00,  #   Logical Maximum (255)
    0x75, 0x08,        #   Report Size (8)
    0x95, 0x40,        #   Report Count (64)
    0x81, 0x02,        #   Input (Data,Var,Abs)
    0x09, 0x21,        #   Usage (Output Report Data)
    0x15, 0x00,        #   Logical Minimum (0)
    0x26, 0xFF, 0x00,  #   Logical Maximum (255)
    0x75, 0x08,        #   Report Size (8)
    0x95, 0x40,        #   Report Count (64)
    0x91, 0x02,        #   Output (Data,Var,Abs)
    0xC0,              # End Collection
])


def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408
            else:
                crc >>= 1
    return crc


def hmac_lt64_strip(padded: bytes) -> bytes:
    pad = padded[-1]
    end = len(padded)
    while end > 0 and padded[end - 1] == pad:
        end -= 1
    return padded[:end]


def str_desc(text: str) -> bytes:
    encoded = text.encode("utf-16-le")
    return struct.pack("<BB", 2 + len(encoded), 0x03) + encoded


def hid_desc(report_desc: bytes) -> bytes:
    return struct.pack("<BBHBBBH", 9, 0x21, 0x0110, 0, 1, 0x22, len(report_desc))


def build_device_desc() -> bytes:
    return struct.pack(
        "<BBHBBBBHHHBBBB",
        18, 0x01, 0x0200, 0x00, 0x00, 0x00, 64,
        VENDOR_ID, PRODUCT_ID, BCD_DEVICE, 1, 2, 3, 1,
    )


def build_config_desc() -> bytes:
    # Interface 0: HID Boot Keyboard / OTP
    if0 = struct.pack("<BBBBBBBBB", 9, 0x04, 0, 0, 1, 0x03, 0x01, 0x01, 0)
    if0_hid = hid_desc(OTP_REPORT_DESC)
    if0_ep = struct.pack("<BBBBHB", 7, 0x05, 0x81, 0x03, 8, 10)

    # Interface 1: HID FIDO
    if1 = struct.pack("<BBBBBBBBB", 9, 0x04, 1, 0, 2, 0x03, 0x00, 0x00, 0)
    if1_hid = hid_desc(FIDO_REPORT_DESC)
    if1_ep_in = struct.pack("<BBBBHB", 7, 0x05, 0x84, 0x03, 64, 5)
    if1_ep_out = struct.pack("<BBBBHB", 7, 0x05, 0x04, 0x03, 64, 5)

    # Interface 2: CCID decoy (no endpoints needed; class 0x0b identifies it as smartcard)
    if2 = struct.pack("<BBBBBBBBB", 9, 0x04, 2, 0, 0, 0x0B, 0x00, 0x00, 0)

    body = if0 + if0_hid + if0_ep + if1 + if1_hid + if1_ep_in + if1_ep_out + if2
    header = struct.pack("<BBHBBBBB", 9, 0x02, 9 + len(body), 3, 1, 0, 0x80, 50)
    return header + body


DEVICE_DESC = build_device_desc()
CONFIG_DESC = build_config_desc()
LANG_DESC = struct.pack("<BBH", 4, 0x03, 0x0409)


class YubiKeyState:
    def __init__(self, secret: bytes, ctl_dir: str, touch_timeout: float = 15.0):
        self.secret = secret
        self.ctl_dir = ctl_dir
        self.touch_timeout = touch_timeout
        self.frame = bytearray(70)
        self.resp = b""
        self.resp_seq = 0
        self.resp_pending = False
        self.waiting_touch = False
        self.touch_deadline = 0.0
        self.pending_payload = b""
        self.telemetry = {
            "aborts": 0,
            "challenges_slot1": 0,
            "challenges_slot2": 0,
            "touches_consumed": 0,
            "other_interface_requests": [],
        }
        self._write_telemetry()

    def _write_telemetry(self):
        path = os.path.join(self.ctl_dir, "telemetry.json")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.telemetry, fh)
        os.replace(tmp, path)

    def _consume_touch(self) -> bool:
        path = os.path.join(self.ctl_dir, "touch")
        if os.path.exists(path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                return False
            self.telemetry["touches_consumed"] += 1
            self._write_telemetry()
            return True
        return False

    def _set_response(self, payload: bytes):
        crc = (~crc16(payload)) & 0xFFFF
        self.resp = payload + struct.pack("<H", crc)
        self.resp_seq = 0
        self.resp_pending = True
        self.waiting_touch = False

    def _abort(self):
        self.telemetry["aborts"] += 1
        self.frame = bytearray(70)
        self.resp = b""
        self.resp_seq = 0
        self.resp_pending = False
        self.waiting_touch = False
        self.pending_payload = b""
        self._write_telemetry()

    def _status_prefix(self) -> bytes:
        touch_level = CONFIG1_VALID | CONFIG2_VALID | CONFIG2_TOUCH
        return struct.pack("<BBBBB H", 0x00, 5, 4, 3, 1, touch_level)

    def handle_set_report(self, data: bytes):
        if len(data) < 8:
            return
        flags = data[7]
        if flags == DUMMY_REPORT_WRITE:
            self._abort()
            return
        seq = flags & 0x1F
        if seq >= 10:
            return
        if seq == 0:
            self.frame = bytearray(70)
            self.resp_pending = False
            self.waiting_touch = False
        start = seq * 7
        self.frame[start:start + 7] = data[:7]
        if seq == 9:
            payload = bytes(self.frame[:64])
            slot_cmd = self.frame[64]
            self.frame = bytearray(70)
            if slot_cmd == SLOT_DEVICE_SERIAL:
                self._set_response(struct.pack(">I", SERIAL_NUM))
            elif slot_cmd == SLOT_CHAL_HMAC1:
                self.telemetry["challenges_slot1"] += 1
                self._write_telemetry()
                msg = hmac_lt64_strip(payload)
                digest = hmac.new(self.secret, msg, hashlib.sha1).digest()
                self._set_response(digest)
            elif slot_cmd == SLOT_CHAL_HMAC2:
                self.telemetry["challenges_slot2"] += 1
                self._write_telemetry()
                self.pending_payload = payload
                self.waiting_touch = True
                self.touch_deadline = time.monotonic() + self.touch_timeout
                # If a touch was pre-staged, satisfy immediately.
                if self._consume_touch():
                    msg = hmac_lt64_strip(self.pending_payload)
                    digest = hmac.new(self.secret, msg, hashlib.sha1).digest()
                    self._set_response(digest)

    def handle_get_report(self) -> bytes:
        if self.waiting_touch:
            if self._consume_touch():
                msg = hmac_lt64_strip(self.pending_payload)
                digest = hmac.new(self.secret, msg, hashlib.sha1).digest()
                self._set_response(digest)
            else:
                remaining = self.touch_deadline - time.monotonic()
                if remaining <= 0:
                    self.waiting_touch = False
                    self.pending_payload = b""
                    return self._status_prefix() + bytes([0])
                secs = max(1, min(31, int(remaining) + 1))
                return self._status_prefix() + bytes([RESP_TIMEOUT_WAIT_FLAG | secs])

        if self.resp_pending:
            offset = self.resp_seq * 7
            if offset >= len(self.resp):
                # End-of-response packet: RESP_PENDING_FLAG with seq == 0.
                self.resp_pending = False
                self.resp = b""
                self.resp_seq = 0
                return bytes(7) + bytes([RESP_PENDING_FLAG])
            chunk = self.resp[offset:offset + 7].ljust(7, b"\x00")
            status = RESP_PENDING_FLAG | (self.resp_seq & 0x1F)
            self.resp_seq += 1
            return chunk + bytes([status])

        return self._status_prefix() + bytes([0])


def recvall(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def handle_control(state: YubiKeyState, setup: bytes, data: bytes, length: int):
    bm_req_type, b_req, w_val, w_idx, _w_len = struct.unpack("<BBHHH", setup)
    req_in = (bm_req_type & 0x80) != 0
    req_type = (bm_req_type >> 5) & 0x03

    # Record any suspicious access to Interface 1 (FIDO) or Interface 2 (CCID).
    if (bm_req_type & 0x1F) == 0x01 and w_idx in (1, 2):
        # Ignore standard kernel hid-generic enumeration (GET_DESCRIPTOR, SET_IDLE).
        if not (req_type == 0 and b_req == 0x06) and not (req_type == 1 and b_req == 0x0A):
            state.telemetry["other_interface_requests"].append({
                "bmRequestType": bm_req_type,
                "bRequest": b_req,
                "wValue": w_val,
                "wIndex": w_idx,
            })
            state._write_telemetry()

    if req_type == 0:  # Standard
        if b_req == 0x06 and req_in:  # GET_DESCRIPTOR
            desc_type = w_val >> 8
            desc_idx = w_val & 0xFF
            if desc_type == 0x01:
                return 0, DEVICE_DESC[:length]
            if desc_type == 0x02:
                return 0, CONFIG_DESC[:length]
            if desc_type == 0x03:
                descs = {
                    0: LANG_DESC,
                    1: str_desc("Yubico"),
                    2: str_desc("YubiKey OTP+FIDO+CCID"),
                    3: str_desc(SERIAL_STR),
                }
                if desc_idx in descs:
                    return 0, descs[desc_idx][:length]
            if desc_type == 0x21:
                rd = OTP_REPORT_DESC if w_idx == 0 else FIDO_REPORT_DESC
                return 0, hid_desc(rd)[:length]
            if desc_type == 0x22:
                rd = OTP_REPORT_DESC if w_idx == 0 else FIDO_REPORT_DESC
                return 0, rd[:length]
            return -EPIPE, b""
        if b_req == 0x08 and req_in:  # GET_CONFIGURATION
            return 0, b"\x01"[:length]
        if b_req == 0x09 and not req_in:  # SET_CONFIGURATION
            return 0, b""
        if b_req == 0x0A and req_in:  # GET_INTERFACE
            return 0, b"\x00"[:length]
        if b_req == 0x0B and not req_in:  # SET_INTERFACE
            return 0, b""
        if b_req == 0x00 and req_in:  # GET_STATUS
            return 0, b"\x00\x00"[:length]
        if b_req in (0x01, 0x03) and not req_in:  # CLEAR_FEATURE / SET_FEATURE
            return 0, b""
        return -EPIPE, b""

    if req_type == 1:  # Class (HID)
        if w_idx == 0:
            if b_req == 0x01 and req_in:  # HID_GET_REPORT
                if (w_val >> 8) == 0x03:  # Feature report
                    return 0, state.handle_get_report()[:length]
                return 0, bytes(min(8, length))
            if b_req == 0x09 and not req_in:  # HID_SET_REPORT
                if (w_val >> 8) == 0x03:
                    state.handle_set_report(data)
                return 0, b""
            if b_req in (0x0A, 0x0B) and not req_in:  # SET_IDLE / SET_PROTOCOL
                return 0, b""
        elif w_idx == 1 and b_req in (0x0A, 0x0B) and not req_in:
            return 0, b""
        return -EPIPE, b""

    return -EPIPE, b""


def serve_urb_loop(conn: socket.socket, state: YubiKeyState, stop_event: threading.Event):
    conn.settimeout(0.25)
    try:
        while not stop_event.is_set():
            try:
                hdr = recvall(conn, 48)
            except socket.timeout:
                continue
            cmd, seqnum, _devid, direction, ep = struct.unpack_from(">IIIII", hdr, 0)
            if cmd == USBIP_CMD_UNLINK:
                reply = struct.pack(">IIIIIi", USBIP_RET_UNLINK, seqnum, 0, 0, 0, -ECONNRESET) + bytes(24)
                conn.sendall(reply)
                continue
            if cmd != USBIP_CMD_SUBMIT:
                break
            _flags, buf_len, _start, _npkts, _interval = struct.unpack_from(">IIIII", hdr, 20)
            setup = hdr[40:48]
            out_data = b""
            if direction == 0 and buf_len > 0:
                out_data = recvall(conn, buf_len)

            if ep == 0:
                status, in_data = handle_control(state, setup, out_data, buf_len)
                if direction == 1:
                    actual = len(in_data)
                    reply = struct.pack(
                        ">IIIIIIIIII",
                        USBIP_RET_SUBMIT, seqnum, 0, 0, 0,
                        status & 0xFFFFFFFF, actual, 0, 0, 0,
                    ) + bytes(8) + in_data
                else:
                    actual = buf_len if status == 0 else 0
                    reply = struct.pack(
                        ">IIIIIIIIII",
                        USBIP_RET_SUBMIT, seqnum, 0, 0, 0,
                        status & 0xFFFFFFFF, actual, 0, 0, 0,
                    ) + bytes(8)
                conn.sendall(reply)
            else:
                # Interrupt IN endpoints (0x81, 0x84): hold briefly then return -ECONNRESET on shutdown.
                # Dropping idle interrupt polls immediately stalls usbhid; wait slightly or sleep.
                # For simplicity, never send spurious keystrokes; only acknowledge OUT on ep 4.
                if direction == 0:
                    reply = struct.pack(
                        ">IIIIIIIIII",
                        USBIP_RET_SUBMIT, seqnum, 0, 0, 0,
                        0, buf_len, 0, 0, 0,
                    ) + bytes(8)
                    conn.sendall(reply)
                else:
                    # Do not reply to idle interrupt IN polls so kernel doesn't spin or inject keys.
                    continue
    except (ConnectionError, OSError):
        pass


def main():
    parser = argparse.ArgumentParser(description="Virtual YubiKey 5 USB/IP emulator")
    parser.add_argument("--secret-hex", default="00112233445566778899aabbccddeeff00112233")
    parser.add_argument("--ctl-dir", required=True)
    parser.add_argument("--port", type=int, default=0, help="vhci_hcd port index when using --attach")
    parser.add_argument("--attach", action="store_true", help="Attach directly to vhci_hcd.0")
    parser.add_argument("--touch-timeout", type=float, default=15.0)
    args = parser.parse_args()

    os.makedirs(args.ctl_dir, exist_ok=True)
    secret = bytes.fromhex(args.secret_hex)
    state = YubiKeyState(secret, args.ctl_dir, touch_timeout=args.touch_timeout)
    stop_event = threading.Event()

    def _stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    if args.attach:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        tcp_port = listener.getsockname()[1]
        listener.listen(1)

        client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_sock.connect(("127.0.0.1", tcp_port))
        server_conn, _ = listener.accept()
        listener.close()

        worker = threading.Thread(target=serve_urb_loop, args=(server_conn, state, stop_event), daemon=True)
        worker.start()

        devid = (1 << 16) | 1
        attach_path = "/sys/devices/platform/vhci_hcd.0/attach"
        detach_path = "/sys/devices/platform/vhci_hcd.0/detach"
        with open(attach_path, "w", encoding="utf-8") as fh:
            fh.write(f"{args.port} {client_sock.fileno()} {devid} {USB_SPEED_FULL}\n")

        ready_path = os.path.join(args.ctl_dir, "ready")
        with open(ready_path, "w", encoding="utf-8") as fh:
            fh.write("ok\n")

        try:
            while not stop_event.is_set():
                time.sleep(0.05)
        finally:
            stop_event.set()
            try:
                with open(detach_path, "w", encoding="utf-8") as fh:
                    fh.write(f"{args.port}\n")
            except OSError:
                pass
            try:
                server_conn.close()
            except OSError:
                pass
            try:
                client_sock.close()
            except OSError:
                pass
            worker.join(timeout=2)
    else:
        print("Pass --attach to attach to vhci_hcd.0", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()

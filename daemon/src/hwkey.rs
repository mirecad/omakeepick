//! KeePassXC-compatible hardware key (HMAC-SHA1 challenge-response) driver.
//!
//! Talks to YubiKey (Gen 1–5, NEO, Plus), OnlyKey and Nitrokey OTP HID interfaces over Linux
//! `usbfs` using pure-Rust `nusb` (detaching and reattaching *only* the OTP HID interface so
//! FIDO and CCID stay untouched). Optionally talks to NFC readers and CCID-only YubiKeys by
//! loading `libpcsclite.so.1` at runtime with `dlopen`, keeping builds free of C dependencies.

use std::ffi::CStr;
use std::fmt;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::harden;

pub const CHALLENGE_LEN: usize = 64;
pub const HMAC_LEN: usize = 20;

const SLOT_DEVICE_SERIAL: u8 = 0x10;
const SLOT_CHAL_HMAC1: u8 = 0x30;
const SLOT_CHAL_HMAC2: u8 = 0x38;

const SLOT_WRITE_FLAG: u8 = 0x80;
const RESP_PENDING_FLAG: u8 = 0x40;
const RESP_TIMEOUT_WAIT_FLAG: u8 = 0x20;
const DUMMY_REPORT_WRITE: u8 = 0x8f;

const CONFIG1_VALID: u16 = 0x01;
const CONFIG2_VALID: u16 = 0x02;
const CONFIG1_TOUCH: u16 = 0x04;
const CONFIG2_TOUCH: u16 = 0x08;

const HID_GET_REPORT: u8 = 0x01;
const HID_SET_REPORT: u8 = 0x09;
const REPORT_TYPE_FEATURE: u16 = 0x03;

const CRC_OK_RESIDUAL: u16 = 0xf0b8;
const INITIAL_WAIT: Duration = Duration::from_millis(1000);
const TOUCH_TIMEOUT: Duration = Duration::from_secs(30);
const ABORT_WAIT: Duration = Duration::from_millis(250);
const USB_TIMEOUT: Duration = Duration::from_secs(2);
const PCSC_POLL_WINDOW: Duration = Duration::from_secs(5);
const PCSC_POLL_INTERVAL: Duration = Duration::from_millis(250);

const YUBICO_VID: u16 = 0x1050;
const ONLYKEY_VID: u16 = 0x1d50;
const NITROKEY_VID: u16 = 0x20a0;

/// Selected hardware key slot. Serial `None` matches the single connected key with that slot
/// configured (or fails with [`HwKeyError::Ambiguous`] if more than one is connected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HwKeySpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u32>,
    pub slot: u8,
}

impl HwKeySpec {
    pub fn validate(&self) -> Result<(), String> {
        if self.slot != 1 && self.slot != 2 {
            return Err("Hardware key slot must be 1 or 2".into());
        }
        Ok(())
    }

    pub fn slot_cmd(self) -> u8 {
        if self.slot == 1 { SLOT_CHAL_HMAC1 } else { SLOT_CHAL_HMAC2 }
    }
}

/// One discovered challenge-response slot on a connected hardware key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedHwKey {
    pub serial: u32,
    pub slot: u8,
    pub name: String,
    pub transport: String,
    pub touch: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryResult {
    pub keys: Vec<DetectedHwKey>,
    pub connected_devices: usize,
    pub permission_denied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HwKeyError {
    NotFound(String),
    Ambiguous(String),
    WouldBlock,
    Timeout(String),
    PermissionDenied(String),
    Cancelled,
    Device(String),
}

impl fmt::Display for HwKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HwKeyError::NotFound(m)
            | HwKeyError::Ambiguous(m)
            | HwKeyError::Timeout(m)
            | HwKeyError::PermissionDenied(m)
            | HwKeyError::Device(m) => f.write_str(m),
            HwKeyError::WouldBlock => f.write_str("Hardware key requires touch"),
            HwKeyError::Cancelled => f.write_str("Hardware key operation was cancelled"),
        }
    }
}

impl std::error::Error for HwKeyError {}

/// Pads `challenge` to 64 bytes using PKCS#7, matching KeePassXC's `YubiKeyInterfaceUSB.cpp`
/// and `YubiKeyInterfacePCSC.cpp`.
///
/// The padding byte value is `64 - challenge.len()`. Keeping this exact matters for fixed-64
/// slots and for the 1-in-256 KDBX 4 saves whose 32-byte KDF seed ends with `0x20`.
pub fn pad_challenge_pkcs7(challenge: &[u8]) -> Result<Zeroizing<[u8; CHALLENGE_LEN]>, HwKeyError> {
    if challenge.is_empty() || challenge.len() > CHALLENGE_LEN {
        return Err(HwKeyError::Device(format!(
            "Invalid challenge length ({} bytes; expected 1..={CHALLENGE_LEN})",
            challenge.len()
        )));
    }
    let mut padded = Zeroizing::new([0u8; CHALLENGE_LEN]);
    padded[..challenge.len()].copy_from_slice(challenge);
    let pad_len = (CHALLENGE_LEN - challenge.len()) as u8;
    if pad_len > 0 {
        padded[challenge.len()..].fill(pad_len);
    }
    Ok(padded)
}

/// CRC-16/ISO-13239 used by YubiKey's HID OTP framing (init `0xFFFF`, LSB-first poly `0x8408`).
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb != 0 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

fn known_device_name(vid: u16, pid: u16) -> Option<&'static str> {
    match (vid, pid) {
        (YUBICO_VID, 0x0010) => Some("YubiKey %ver"),
        (YUBICO_VID, 0x0110) => Some("YubiKey NEO - OTP"),
        (YUBICO_VID, 0x0111) => Some("YubiKey NEO - OTP+CCID"),
        (YUBICO_VID, 0x0114) => Some("YubiKey NEO - OTP+FIDO"),
        (YUBICO_VID, 0x0116) => Some("YubiKey NEO - OTP+FIDO+CCID"),
        (YUBICO_VID, 0x0401) => Some("YubiKey %ver - OTP"),
        (YUBICO_VID, 0x0403) => Some("YubiKey %ver - OTP+FIDO"),
        (YUBICO_VID, 0x0405) => Some("YubiKey %ver - OTP+CCID"),
        (YUBICO_VID, 0x0407) => Some("YubiKey %ver - OTP+FIDO+CCID"),
        (YUBICO_VID, 0x0410) => Some("YubiKey Plus - OTP+FIDO"),
        (ONLYKEY_VID, 0x60fc) => Some("OnlyKey %ver"),
        (NITROKEY_VID, 0x4211) => Some("Nitrokey %ver"),
        _ => None,
    }
}

fn format_device_name(template: &str, version_major: u8) -> String {
    template.replace("%ver", &version_major.to_string())
}

fn is_neo_or_older(vid: u16, pid: u16) -> bool {
    vid == YUBICO_VID && pid <= 0x0116
}

fn slot_valid_bit(slot: u8) -> u16 {
    if slot == 1 { CONFIG1_VALID } else { CONFIG2_VALID }
}

fn slot_touch_bit(slot: u8) -> u16 {
    if slot == 1 { CONFIG1_TOUCH } else { CONFIG2_TOUCH }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeyStatus {
    version_major: u8,
    version_minor: u8,
    version_build: u8,
    pgm_seq: u8,
    touch_level: u16,
}

trait HidTransport {
    fn get_report(&mut self, buf: &mut [u8; 8]) -> Result<usize, HwKeyError>;
    fn set_report(&mut self, buf: &[u8; 8]) -> Result<(), HwKeyError>;
}

fn reset_read_mode(transport: &mut impl HidTransport) {
    let dummy = [0, 0, 0, 0, 0, 0, 0, DUMMY_REPORT_WRITE];
    if transport.set_report(&dummy).is_ok() {
        let deadline = Instant::now() + ABORT_WAIT;
        let mut buf = Zeroizing::new([0u8; 8]);
        let mut backoff = Duration::from_millis(1);
        while Instant::now() < deadline {
            if transport.get_report(&mut buf).is_err() {
                break;
            }
            if (buf[7] & SLOT_WRITE_FLAG) == 0 {
                break;
            }
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_millis(20));
        }
    }
}

#[cfg(debug_assertions)]
type ChallengeOutput = Result<(u32, Zeroizing<[u8; HMAC_LEN]>), HwKeyError>;

#[derive(Clone, Copy)]
struct StatusWait {
    max_wait: Duration,
    may_block: bool,
    need_set: bool,
    mask: u8,
}

fn wait_for_status(
    transport: &mut impl HidTransport,
    wait: StatusWait,
    cancel: &AtomicBool,
    out: &mut [u8; 8],
    on_touch: &mut impl FnMut(),
) -> Result<(), HwKeyError> {
    let mut deadline = Instant::now() + wait.max_wait;
    let mut backoff = Duration::from_millis(1);
    let mut blocking = false;

    loop {
        if cancel.load(Ordering::Relaxed) {
            reset_read_mode(transport);
            return Err(HwKeyError::Cancelled);
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(50));

        if cancel.load(Ordering::Relaxed) {
            reset_read_mode(transport);
            return Err(HwKeyError::Cancelled);
        }

        out.fill(0);
        let n = transport.get_report(out)?;
        if n < 8 {
            return Err(HwKeyError::Device("Short status report from hardware key".into()));
        }

        let status = out[7];
        let matched =
            if wait.need_set { (status & wait.mask) == wait.mask } else { (status & wait.mask) == 0 };
        if matched {
            return Ok(());
        }

        if (status & RESP_TIMEOUT_WAIT_FLAG) != 0 {
            if !wait.may_block {
                reset_read_mode(transport);
                return Err(HwKeyError::WouldBlock);
            }
            if !blocking {
                blocking = true;
                on_touch();
                deadline = Instant::now() + TOUCH_TIMEOUT;
            }
        } else if blocking {
            reset_read_mode(transport);
            return Err(HwKeyError::Timeout("Hardware key timed out waiting for touch".into()));
        }

        if Instant::now() >= deadline {
            reset_read_mode(transport);
            return Err(HwKeyError::Timeout(if blocking {
                "Hardware key timed out waiting for touch".into()
            } else {
                "Hardware key did not respond in time".into()
            }));
        }
    }
}

fn read_status(transport: &mut impl HidTransport) -> Result<KeyStatus, HwKeyError> {
    let mut buf = Zeroizing::new([0u8; 8]);
    let n = transport.get_report(&mut buf)?;
    if n < 8 {
        return Err(HwKeyError::Device("Short status report from hardware key".into()));
    }
    Ok(KeyStatus {
        version_major: buf[1],
        version_minor: buf[2],
        version_build: buf[3],
        pgm_seq: buf[4],
        touch_level: u16::from_le_bytes([buf[5], buf[6]]),
    })
}

fn write_frame(
    transport: &mut impl HidTransport,
    slot_cmd: u8,
    payload: &[u8],
    cancel: &AtomicBool,
    on_touch: &mut impl FnMut(),
) -> Result<(), HwKeyError> {
    if payload.len() > CHALLENGE_LEN {
        return Err(HwKeyError::Device("Hardware key payload too large".into()));
    }
    // Frame layout: [64-byte payload][slot_cmd: 1][crc16 LE: 2][filler: 3] = 70 bytes (10 * 7).
    let mut frame = Zeroizing::new([0u8; 70]);
    frame[..payload.len()].copy_from_slice(payload);
    frame[64] = slot_cmd;
    let crc = crc16(&frame[..64]).to_le_bytes();
    frame[65] = crc[0];
    frame[66] = crc[1];

    let mut status = Zeroizing::new([0u8; 8]);
    let mut packet = Zeroizing::new([0u8; 8]);
    let total_chunks = 70 / 7;
    for seq in 0..total_chunks {
        let chunk = &frame[seq * 7..(seq + 1) * 7];
        // Skip middle all-zero chunks, matching ykcore.
        if seq > 0 && seq + 1 < total_chunks && chunk.iter().all(|&b| b == 0) {
            continue;
        }
        wait_for_status(
            transport,
            StatusWait { max_wait: INITIAL_WAIT, may_block: false, need_set: false, mask: SLOT_WRITE_FLAG },
            cancel,
            &mut status,
            on_touch,
        )?;
        packet[..7].copy_from_slice(chunk);
        packet[7] = (seq as u8) | SLOT_WRITE_FLAG;
        transport.set_report(&packet)?;
    }
    Ok(())
}

fn read_response(
    transport: &mut impl HidTransport,
    expect_bytes: usize,
    may_block: bool,
    cancel: &AtomicBool,
    on_touch: &mut impl FnMut(),
) -> Result<Zeroizing<Vec<u8>>, HwKeyError> {
    let mut data = Zeroizing::new([0u8; 8]);
    let mut out = Zeroizing::new([0u8; 64]);
    let mut read_len = 0usize;

    wait_for_status(
        transport,
        StatusWait { max_wait: INITIAL_WAIT, may_block, need_set: true, mask: RESP_PENDING_FLAG },
        cancel,
        &mut data,
        on_touch,
    )?;
    out[..7].copy_from_slice(&data[..7]);
    read_len += 7;

    while read_len + 8 <= out.len() {
        if cancel.load(Ordering::Relaxed) {
            reset_read_mode(transport);
            return Err(HwKeyError::Cancelled);
        }
        data.fill(0);
        let n = transport.get_report(&mut data)?;
        if n < 8 {
            reset_read_mode(transport);
            return Err(HwKeyError::Device("Short response packet from hardware key".into()));
        }
        let status = data[7];
        if (status & RESP_PENDING_FLAG) == 0 {
            reset_read_mode(transport);
            return Err(HwKeyError::Device("Incomplete response from hardware key".into()));
        }
        if (status & 0x1f) == 0 {
            let need_crc = expect_bytes + 2;
            if crc16(&out[..need_crc]) != CRC_OK_RESIDUAL {
                reset_read_mode(transport);
                return Err(HwKeyError::Device("Hardware key response checksum mismatch".into()));
            }
            let expected_rounded = need_crc.div_ceil(7) * 7;
            if read_len != expected_rounded {
                reset_read_mode(transport);
                return Err(HwKeyError::Device("Unexpected response size from hardware key".into()));
            }
            reset_read_mode(transport);
            return Ok(Zeroizing::new(out[..expect_bytes].to_vec()));
        }
        out[read_len..read_len + 7].copy_from_slice(&data[..7]);
        read_len += 7;
    }

    reset_read_mode(transport);
    Err(HwKeyError::Device("Hardware key response exceeded buffer".into()))
}

fn read_serial(transport: &mut impl HidTransport) -> Result<u32, HwKeyError> {
    let cancel = AtomicBool::new(false);
    let mut noop = || {};
    write_frame(transport, SLOT_DEVICE_SERIAL, &[], &cancel, &mut noop)?;
    let resp = read_response(transport, 4, false, &cancel, &mut noop)?;
    Ok(u32::from_be_bytes([resp[0], resp[1], resp[2], resp[3]]))
}

fn perform_hid_hmac(
    transport: &mut impl HidTransport,
    slot: u8,
    challenge: &[u8],
    may_block: bool,
    cancel: &AtomicBool,
    on_touch: &mut impl FnMut(),
) -> Result<Zeroizing<[u8; HMAC_LEN]>, HwKeyError> {
    let padded = pad_challenge_pkcs7(challenge)?;
    let cmd = if slot == 1 { SLOT_CHAL_HMAC1 } else { SLOT_CHAL_HMAC2 };
    write_frame(transport, cmd, padded.as_ref(), cancel, on_touch)?;
    let resp = read_response(transport, HMAC_LEN, may_block, cancel, on_touch)?;
    let mut hmac = Zeroizing::new([0u8; HMAC_LEN]);
    hmac.copy_from_slice(&resp);
    Ok(hmac)
}

fn pick_otp_interface(device_info: &nusb::DeviceInfo) -> Option<u8> {
    device_info
        .interfaces()
        .find(|i| i.class() == 0x03 && i.protocol() == 0x01)
        .or_else(|| device_info.interfaces().find(|i| i.interface_number() == 0))
        .map(nusb::InterfaceInfo::interface_number)
}

struct UsbHidTransport {
    iface: nusb::Interface,
    iface_num: u16,
}

impl UsbHidTransport {
    fn open(device_info: &nusb::DeviceInfo) -> Result<Self, HwKeyError> {
        let iface_num = pick_otp_interface(device_info)
            .ok_or_else(|| HwKeyError::Device("Hardware key has no OTP HID interface".into()))?;
        let device = nusb::MaybeFuture::wait(device_info.open()).map_err(|e| match e.kind() {
            nusb::ErrorKind::PermissionDenied => HwKeyError::PermissionDenied(
                "Permission denied opening hardware key (check udev rules)".into(),
            ),
            nusb::ErrorKind::Disconnected => HwKeyError::NotFound("Hardware key was disconnected".into()),
            _ => HwKeyError::Device(format!("Cannot open hardware key: {e}")),
        })?;
        // Detach and claim ONLY the OTP HID interface; dropping `nusb::Interface` reattaches
        // usbhid automatically and leaves FIDO and CCID untouched.
        let iface =
            nusb::MaybeFuture::wait(device.detach_and_claim_interface(iface_num)).map_err(|e| {
                match e.kind() {
                    nusb::ErrorKind::Busy => HwKeyError::Device("Hardware key interface is busy".into()),
                    nusb::ErrorKind::PermissionDenied => HwKeyError::PermissionDenied(
                        "Permission denied accessing hardware key (check udev rules)".into(),
                    ),
                    _ => HwKeyError::Device(format!("Cannot claim hardware key OTP interface: {e}")),
                }
            })?;
        Ok(UsbHidTransport { iface, iface_num: u16::from(iface_num) })
    }
}

impl HidTransport for UsbHidTransport {
    fn get_report(&mut self, buf: &mut [u8; 8]) -> Result<usize, HwKeyError> {
        let req = nusb::transfer::ControlIn {
            control_type: nusb::transfer::ControlType::Class,
            recipient: nusb::transfer::Recipient::Interface,
            request: HID_GET_REPORT,
            value: REPORT_TYPE_FEATURE << 8,
            index: self.iface_num,
            length: 8,
        };
        let data = nusb::MaybeFuture::wait(self.iface.control_in(req, USB_TIMEOUT))
            .map_err(|e| HwKeyError::Device(format!("Cannot read from hardware key: {e}")))?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    fn set_report(&mut self, buf: &[u8; 8]) -> Result<(), HwKeyError> {
        let req = nusb::transfer::ControlOut {
            control_type: nusb::transfer::ControlType::Class,
            recipient: nusb::transfer::Recipient::Interface,
            request: HID_SET_REPORT,
            value: REPORT_TYPE_FEATURE << 8,
            index: self.iface_num,
            data: buf,
        };
        nusb::MaybeFuture::wait(self.iface.control_out(req, USB_TIMEOUT))
            .map_err(|e| HwKeyError::Device(format!("Cannot write to hardware key: {e}")))
    }
}

fn discover_usb() -> DiscoveryResult {
    let mut result = DiscoveryResult::default();
    let Ok(devices) = nusb::MaybeFuture::wait(nusb::list_devices()) else {
        return result;
    };
    let cancel = AtomicBool::new(false);
    let mut noop = || {};

    for info in devices {
        let vid = info.vendor_id();
        let pid = info.product_id();
        let Some(name_tmpl) = known_device_name(vid, pid) else {
            continue;
        };
        result.connected_devices += 1;

        let mut transport = match UsbHidTransport::open(&info) {
            Ok(t) => t,
            Err(HwKeyError::PermissionDenied(_)) => {
                result.permission_denied = true;
                continue;
            }
            Err(_) => continue,
        };
        let Ok(status) = read_status(&mut transport) else {
            continue;
        };
        let Ok(serial) = read_serial(&mut transport) else {
            continue;
        };
        if serial == 0 {
            continue;
        }
        let name = format_device_name(name_tmpl, status.version_major);
        for slot in [1u8, 2u8] {
            if (status.touch_level & slot_valid_bit(slot)) == 0 {
                continue;
            }
            if is_neo_or_older(vid, pid) {
                result.keys.push(DetectedHwKey {
                    serial,
                    slot,
                    name: name.clone(),
                    transport: "usb".into(),
                    touch: (status.touch_level & slot_touch_bit(slot)) != 0,
                });
            } else {
                match perform_hid_hmac(&mut transport, slot, &[0x42], false, &cancel, &mut noop) {
                    Ok(_) => result.keys.push(DetectedHwKey {
                        serial,
                        slot,
                        name: name.clone(),
                        transport: "usb".into(),
                        touch: false,
                    }),
                    Err(HwKeyError::WouldBlock) => result.keys.push(DetectedHwKey {
                        serial,
                        slot,
                        name: name.clone(),
                        transport: "usb".into(),
                        touch: true,
                    }),
                    Err(_) => {}
                }
            }
        }
    }
    result
}

fn not_found_message(spec: HwKeySpec, seen_serials: &[u32]) -> String {
    let mut others: Vec<u32> =
        seen_serials.iter().copied().filter(|&s| s != 0 && Some(s) != spec.serial).collect();
    others.sort_unstable();
    others.dedup();
    match spec.serial {
        Some(wanted) if !others.is_empty() => {
            let list = others.iter().map(|s| format!("[{s}]")).collect::<Vec<_>>().join(", ");
            format!("Hardware key [{wanted}] is not connected (detected {list}; switch key to unlock)")
        }
        Some(wanted) => format!("Hardware key [{wanted}] is not connected"),
        None => "No hardware key is connected".into(),
    }
}

fn challenge_usb(
    spec: HwKeySpec,
    challenge: &[u8],
    may_block: bool,
    cancel: &AtomicBool,
    on_touch: &mut impl FnMut(),
    seen_serials: &mut Vec<u32>,
) -> Result<(u32, Zeroizing<[u8; HMAC_LEN]>), HwKeyError> {
    let devices = nusb::MaybeFuture::wait(nusb::list_devices())
        .map_err(|e| HwKeyError::Device(format!("Cannot list USB devices: {e}")))?;

    let mut matched: Option<(u32, UsbHidTransport)> = None;
    let mut permission_denied = false;

    for info in devices {
        if known_device_name(info.vendor_id(), info.product_id()).is_none() {
            continue;
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(HwKeyError::Cancelled);
        }
        let mut transport = match UsbHidTransport::open(&info) {
            Ok(t) => t,
            Err(HwKeyError::PermissionDenied(_)) => {
                permission_denied = true;
                continue;
            }
            Err(_) => continue,
        };
        let Ok(serial) = read_serial(&mut transport) else {
            continue;
        };
        if serial == 0 {
            continue;
        }
        seen_serials.push(serial);
        if let Some(wanted) = spec.serial {
            if serial == wanted {
                matched = Some((serial, transport));
                break;
            }
        } else {
            // Confirm this slot is configured when serial is unspecified.
            let Ok(status) = read_status(&mut transport) else {
                continue;
            };
            if (status.touch_level & slot_valid_bit(spec.slot)) == 0 {
                continue;
            }
            if matched.is_some() {
                return Err(HwKeyError::Ambiguous(
                    "Multiple hardware keys are connected; select one explicitly".into(),
                ));
            }
            matched = Some((serial, transport));
        }
    }

    let Some((serial, mut transport)) = matched else {
        if permission_denied {
            return Err(HwKeyError::PermissionDenied(
                "Permission denied opening hardware key (check udev rules)".into(),
            ));
        }
        return Err(HwKeyError::NotFound(not_found_message(spec, seen_serials)));
    };

    let response = perform_hid_hmac(&mut transport, spec.slot, challenge, may_block, cancel, on_touch)?;
    Ok((serial, response))
}

/// Optional PC/SC transport for NFC readers and CCID-only YubiKeys, loaded dynamically from
/// `libpcsclite.so.1` so `omakeepickd` keeps zero C build/link dependencies.
mod pcsc {
    use super::*;
    use std::ffi::{CString, c_char, c_long, c_uchar, c_ulong, c_void};
    use std::ptr;

    const SCARD_S_SUCCESS: c_long = 0;
    const SCARD_SCOPE_SYSTEM: c_ulong = 2;
    const SCARD_SHARE_SHARED: c_ulong = 2;
    const SCARD_PROTOCOL_T0: c_ulong = 1;
    const SCARD_PROTOCOL_T1: c_ulong = 2;
    const SCARD_LEAVE_CARD: c_ulong = 0;
    const MAX_READERNAME: usize = 128;
    const MAX_ATR_SIZE: usize = 33;

    const CLA_ISO: u8 = 0x00;
    const INS_SELECT: u8 = 0xa4;
    const INS_GET_RESPONSE: u8 = 0xc0;
    const INS_API_REQ: u8 = 0x01;
    const SEL_APP_AID: u8 = 0x04;
    const CMD_GET_SERIAL: u8 = 0x10;

    const YK_OTP_AIDS: [&[u8]; 2] =
        [&[0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01], &[0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01]];

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SCardIoRequest {
        protocol: c_ulong,
        pci_length: c_ulong,
    }

    type EstablishFn = unsafe extern "C" fn(c_ulong, *const c_void, *const c_void, *mut c_long) -> c_long;
    type ReleaseFn = unsafe extern "C" fn(c_long) -> c_long;
    type ListReadersFn = unsafe extern "C" fn(c_long, *const c_char, *mut c_char, *mut c_ulong) -> c_long;
    type ConnectFn =
        unsafe extern "C" fn(c_long, *const c_char, c_ulong, c_ulong, *mut c_long, *mut c_ulong) -> c_long;
    type DisconnectFn = unsafe extern "C" fn(c_long, c_ulong) -> c_long;
    type StatusFn = unsafe extern "C" fn(
        c_long,
        *mut c_char,
        *mut c_ulong,
        *mut c_ulong,
        *mut c_ulong,
        *mut c_uchar,
        *mut c_ulong,
    ) -> c_long;
    type TransmitFn = unsafe extern "C" fn(
        c_long,
        *const SCardIoRequest,
        *const c_uchar,
        c_ulong,
        *mut SCardIoRequest,
        *mut c_uchar,
        *mut c_ulong,
    ) -> c_long;
    type BeginTxFn = unsafe extern "C" fn(c_long) -> c_long;
    type EndTxFn = unsafe extern "C" fn(c_long, c_ulong) -> c_long;

    struct PcscLib {
        establish: EstablishFn,
        release: ReleaseFn,
        list_readers: ListReadersFn,
        connect: ConnectFn,
        disconnect: DisconnectFn,
        status: StatusFn,
        transmit: TransmitFn,
        begin_tx: BeginTxFn,
        end_tx: EndTxFn,
    }

    unsafe fn load_sym<T: Copy>(handle: *mut c_void, name: &CStr) -> Option<T> {
        let sym = unsafe { libc::dlsym(handle, name.as_ptr()) };
        if sym.is_null() {
            return None;
        }
        Some(unsafe { std::mem::transmute_copy(&sym) })
    }

    impl PcscLib {
        fn load() -> Option<Self> {
            // Intentionally not dlclose'd: loaded at most once per short-lived helper process.
            let handle = unsafe { libc::dlopen(c"libpcsclite.so.1".as_ptr(), libc::RTLD_LAZY) };
            if handle.is_null() {
                return None;
            }
            unsafe {
                Some(PcscLib {
                    establish: load_sym(handle, c"SCardEstablishContext")?,
                    release: load_sym(handle, c"SCardReleaseContext")?,
                    list_readers: load_sym(handle, c"SCardListReaders")?,
                    connect: load_sym(handle, c"SCardConnect")?,
                    disconnect: load_sym(handle, c"SCardDisconnect")?,
                    status: load_sym(handle, c"SCardStatus")?,
                    transmit: load_sym(handle, c"SCardTransmit")?,
                    begin_tx: load_sym(handle, c"SCardBeginTransaction")?,
                    end_tx: load_sym(handle, c"SCardEndTransaction")?,
                })
            }
        }
    }

    pub(super) trait ApduTransport {
        fn send_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, HwKeyError>;
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum SwError {
        PreconditionsNotMet,
        NotFound,
        Other(u8, u8),
    }

    pub(super) fn build_select_apdu(aid: &[u8]) -> Vec<u8> {
        let mut apdu = Vec::with_capacity(5 + aid.len());
        apdu.extend_from_slice(&[CLA_ISO, INS_SELECT, SEL_APP_AID, 0x00, aid.len() as u8]);
        apdu.extend_from_slice(aid);
        apdu
    }

    pub(super) fn build_serial_apdu() -> [u8; 5] {
        [CLA_ISO, INS_API_REQ, CMD_GET_SERIAL, 0x00, 0x06]
    }

    pub(super) fn build_hmac_apdu(slot: u8, padded: &[u8; CHALLENGE_LEN]) -> Zeroizing<Vec<u8>> {
        let cmd = if slot == 1 { SLOT_CHAL_HMAC1 } else { SLOT_CHAL_HMAC2 };
        let mut apdu = Zeroizing::new(Vec::with_capacity(5 + CHALLENGE_LEN));
        apdu.extend_from_slice(&[CLA_ISO, INS_API_REQ, cmd, 0x00, CHALLENGE_LEN as u8]);
        apdu.extend_from_slice(padded);
        apdu
    }

    pub(super) fn decode_sw(sw1: u8, sw2: u8) -> Result<(), SwError> {
        match (sw1, sw2) {
            (0x90, 0x00) => Ok(()),
            (0x69, 0x85) => Err(SwError::PreconditionsNotMet),
            (0x6a, 0x82) | (0x6d, _) => Err(SwError::NotFound),
            _ => Err(SwError::Other(sw1, sw2)),
        }
    }

    pub(super) fn transmit_with_chaining(
        transport: &mut impl ApduTransport,
        apdu: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Result<SwError, HwKeyError>> {
        let mut raw = Zeroizing::new(transport.send_apdu(apdu).map_err(Err)?);
        if raw.len() < 2 {
            return Err(Err(HwKeyError::Device("Short APDU response".into())));
        }
        let mut sw1 = raw[raw.len() - 2];
        let mut sw2 = raw[raw.len() - 1];
        let mut out = Zeroizing::new(raw[..raw.len() - 2].to_vec());
        while sw1 == 0x61 {
            let get_resp = [CLA_ISO, INS_GET_RESPONSE, 0x00, 0x00, sw2];
            raw = Zeroizing::new(transport.send_apdu(&get_resp).map_err(Err)?);
            if raw.len() < 2 {
                return Err(Err(HwKeyError::Device("Short GET RESPONSE".into())));
            }
            sw1 = raw[raw.len() - 2];
            sw2 = raw[raw.len() - 1];
            out.extend_from_slice(&raw[..raw.len() - 2]);
            if out.len() > 256 {
                return Err(Err(HwKeyError::Device("APDU response too large".into())));
            }
        }
        match decode_sw(sw1, sw2) {
            Ok(()) => Ok(out),
            Err(sw) => Err(Ok(sw)),
        }
    }

    pub(super) fn perform_apdu_hmac(
        transport: &mut impl ApduTransport,
        aid: &[u8],
        slot: u8,
        challenge: &[u8],
    ) -> Result<Zeroizing<[u8; HMAC_LEN]>, HwKeyError> {
        let select = build_select_apdu(aid);
        match transmit_with_chaining(transport, &select) {
            Ok(_) => {}
            Err(Ok(SwError::PreconditionsNotMet)) => return Err(HwKeyError::WouldBlock),
            Err(Ok(SwError::NotFound)) => {
                return Err(HwKeyError::NotFound("Hardware key applet not found".into()));
            }
            Err(Ok(SwError::Other(a, b))) => {
                return Err(HwKeyError::Device(format!("SELECT failed (SW {a:02X}{b:02X})")));
            }
            Err(Err(e)) => return Err(e),
        }
        let padded = pad_challenge_pkcs7(challenge)?;
        let apdu = build_hmac_apdu(slot, &padded);
        let data = match transmit_with_chaining(transport, &apdu) {
            Ok(d) => d,
            Err(Ok(SwError::PreconditionsNotMet)) => return Err(HwKeyError::WouldBlock),
            Err(Ok(SwError::NotFound)) => {
                return Err(HwKeyError::Device("Hardware key slot is not configured for HMAC-SHA1".into()));
            }
            Err(Ok(SwError::Other(a, b))) => {
                return Err(HwKeyError::Device(format!("HMAC failed (SW {a:02X}{b:02X})")));
            }
            Err(Err(e)) => return Err(e),
        };
        if data.len() != HMAC_LEN {
            return Err(HwKeyError::Device("Hardware key slot is not configured for HMAC-SHA1".into()));
        }
        let mut out = Zeroizing::new([0u8; HMAC_LEN]);
        out.copy_from_slice(&data);
        Ok(out)
    }

    struct Card<'a> {
        lib: &'a PcscLib,
        handle: c_long,
        pci: SCardIoRequest,
    }

    impl Drop for Card<'_> {
        fn drop(&mut self) {
            unsafe { (self.lib.disconnect)(self.handle, SCARD_LEAVE_CARD) };
        }
    }

    impl ApduTransport for Card<'_> {
        fn send_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, HwKeyError> {
            let mut recv = Zeroizing::new(vec![0u8; 258]);
            let mut recv_len = recv.len() as c_ulong;
            let rv = unsafe {
                (self.lib.transmit)(
                    self.handle,
                    &self.pci,
                    apdu.as_ptr(),
                    apdu.len() as c_ulong,
                    ptr::null_mut(),
                    recv.as_mut_ptr(),
                    &mut recv_len,
                )
            };
            if rv != SCARD_S_SUCCESS {
                return Err(HwKeyError::Device(format!("PC/SC transmit failed ({rv:#x})")));
            }
            Ok(recv[..recv_len as usize].to_vec())
        }
    }

    struct Context<'a> {
        lib: &'a PcscLib,
        handle: c_long,
    }

    impl Drop for Context<'_> {
        fn drop(&mut self) {
            unsafe { (self.lib.release)(self.handle) };
        }
    }

    impl<'a> Context<'a> {
        fn new(lib: &'a PcscLib) -> Option<Self> {
            let mut handle: c_long = 0;
            let rv = unsafe { (lib.establish)(SCARD_SCOPE_SYSTEM, ptr::null(), ptr::null(), &mut handle) };
            (rv == SCARD_S_SUCCESS).then_some(Context { lib, handle })
        }

        fn readers(&self) -> Vec<String> {
            let mut len: c_ulong = 0;
            if unsafe { (self.lib.list_readers)(self.handle, ptr::null(), ptr::null_mut(), &mut len) }
                != SCARD_S_SUCCESS
                || len == 0
                || len > 16384
            {
                return Vec::new();
            }
            let mut buf = vec![0u8; len as usize + 2];
            if unsafe {
                (self.lib.list_readers)(self.handle, ptr::null(), buf.as_mut_ptr().cast::<c_char>(), &mut len)
            } != SCARD_S_SUCCESS
            {
                return Vec::new();
            }
            let mut out = Vec::new();
            let mut i = 0;
            while i < len as usize && buf[i] != 0 {
                let end = buf[i..].iter().position(|&b| b == 0).map_or(buf.len(), |p| i + p);
                out.push(String::from_utf8_lossy(&buf[i..end]).into_owned());
                i = end + 1;
            }
            out
        }

        fn connect(&self, reader: &str) -> Option<Card<'a>> {
            let c_reader = CString::new(reader).ok()?;
            let mut card: c_long = 0;
            let mut active: c_ulong = 0;
            if unsafe {
                (self.lib.connect)(
                    self.handle,
                    c_reader.as_ptr(),
                    SCARD_SHARE_SHARED,
                    SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                    &mut card,
                    &mut active,
                )
            } != SCARD_S_SUCCESS
            {
                return None;
            }
            let mut name_buf = [0u8; MAX_READERNAME];
            let mut name_len = name_buf.len() as c_ulong;
            let mut state: c_ulong = 0;
            let mut proto: c_ulong = 0;
            let mut atr = [0u8; MAX_ATR_SIZE];
            let mut atr_len = atr.len() as c_ulong;
            let rv = unsafe {
                (self.lib.status)(
                    card,
                    name_buf.as_mut_ptr().cast::<c_char>(),
                    &mut name_len,
                    &mut state,
                    &mut proto,
                    atr.as_mut_ptr(),
                    &mut atr_len,
                )
            };
            let pci = match proto {
                SCARD_PROTOCOL_T0 => SCardIoRequest {
                    protocol: SCARD_PROTOCOL_T0,
                    pci_length: std::mem::size_of::<SCardIoRequest>() as c_ulong,
                },
                SCARD_PROTOCOL_T1 => SCardIoRequest {
                    protocol: SCARD_PROTOCOL_T1,
                    pci_length: std::mem::size_of::<SCardIoRequest>() as c_ulong,
                },
                _ => {
                    unsafe { (self.lib.disconnect)(card, SCARD_LEAVE_CARD) };
                    return None;
                }
            };
            if rv != SCARD_S_SUCCESS {
                unsafe { (self.lib.disconnect)(card, SCARD_LEAVE_CARD) };
                return None;
            }
            Some(Card { lib: self.lib, handle: card, pci })
        }
    }

    fn select_and_serial(card: &mut Card<'_>) -> Option<(&'static [u8], u32)> {
        let _ = unsafe { (card.lib.begin_tx)(card.handle) };
        let found = YK_OTP_AIDS.iter().find_map(|&aid| {
            transmit_with_chaining(card, &build_select_apdu(aid)).ok()?;
            let data = transmit_with_chaining(card, &build_serial_apdu()).ok()?;
            let serial =
                if data.len() >= 4 { u32::from_be_bytes([data[0], data[1], data[2], data[3]]) } else { 0 };
            Some((aid, serial))
        });
        let _ = unsafe { (card.lib.end_tx)(card.handle, SCARD_LEAVE_CARD) };
        found
    }

    pub(super) fn discover(existing: &[DetectedHwKey]) -> (Vec<DetectedHwKey>, usize) {
        let Some(lib) = PcscLib::load() else { return (Vec::new(), 0) };
        let Some(ctx) = Context::new(&lib) else { return (Vec::new(), 0) };
        let mut out = Vec::new();
        let mut new_devices = 0usize;
        for reader in ctx.readers() {
            if !existing.is_empty() && reader.to_ascii_lowercase().contains("yubikey") {
                continue;
            }
            let Some(mut card) = ctx.connect(&reader) else { continue };
            let Some((aid, serial)) = select_and_serial(&mut card) else { continue };
            if serial == 0 {
                continue;
            }
            let mut saw_new_slot = false;
            for slot in [1u8, 2u8] {
                if existing.iter().any(|k| k.serial == serial && k.slot == slot) {
                    continue;
                }
                let _ = unsafe { (card.lib.begin_tx)(card.handle) };
                let res = perform_apdu_hmac(&mut card, aid, slot, &[0x42]);
                let _ = unsafe { (card.lib.end_tx)(card.handle, SCARD_LEAVE_CARD) };
                match res {
                    Ok(_) => {
                        saw_new_slot = true;
                        out.push(DetectedHwKey {
                            serial,
                            slot,
                            name: format!("NFC {reader}"),
                            transport: "pcsc".into(),
                            touch: false,
                        });
                    }
                    Err(HwKeyError::WouldBlock) => {
                        saw_new_slot = true;
                        out.push(DetectedHwKey {
                            serial,
                            slot,
                            name: format!("NFC {reader}"),
                            transport: "pcsc".into(),
                            touch: true,
                        });
                    }
                    Err(_) => {}
                }
            }
            if saw_new_slot && !existing.iter().any(|k| k.serial == serial) {
                new_devices += 1;
            }
        }
        (out, new_devices)
    }

    pub(super) fn challenge(
        spec: HwKeySpec,
        challenge: &[u8],
        may_block: bool,
        cancel: &AtomicBool,
        on_touch: &mut impl FnMut(),
        seen_serials: &mut Vec<u32>,
    ) -> Result<(u32, Zeroizing<[u8; HMAC_LEN]>), HwKeyError> {
        let Some(lib) = PcscLib::load() else {
            return Err(HwKeyError::NotFound(not_found_message(spec, seen_serials)));
        };
        let Some(ctx) = Context::new(&lib) else {
            return Err(HwKeyError::NotFound(not_found_message(spec, seen_serials)));
        };
        let deadline = if may_block { Instant::now() + PCSC_POLL_WINDOW } else { Instant::now() };
        let mut notified = false;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(HwKeyError::Cancelled);
            }
            let readers = ctx.readers();
            let mut matched = Vec::new();
            for reader in readers {
                let Some(mut card) = ctx.connect(&reader) else { continue };
                let Some((aid, serial)) = select_and_serial(&mut card) else { continue };
                if serial != 0 {
                    seen_serials.push(serial);
                }
                if let Some(wanted) = spec.serial
                    && serial != wanted
                {
                    continue;
                }
                let _ = unsafe { (card.lib.begin_tx)(card.handle) };
                let res = perform_apdu_hmac(&mut card, aid, spec.slot, challenge);
                let _ = unsafe { (card.lib.end_tx)(card.handle, SCARD_LEAVE_CARD) };
                match res {
                    Ok(hmac) => {
                        matched.push((serial, hmac));
                        if spec.serial.is_some() {
                            break;
                        }
                    }
                    Err(HwKeyError::WouldBlock) if !may_block => return Err(HwKeyError::WouldBlock),
                    Err(HwKeyError::WouldBlock) => {
                        if !notified {
                            notified = true;
                            on_touch();
                        }
                    }
                    Err(HwKeyError::NotFound(_)) => continue,
                    Err(e) => return Err(e),
                }
            }
            if matched.len() > 1 {
                return Err(HwKeyError::Ambiguous(
                    "Multiple hardware keys are connected; select one explicitly".into(),
                ));
            }
            if let Some(pair) = matched.into_iter().next() {
                return Ok(pair);
            }
            if !may_block || Instant::now() >= deadline {
                return Err(HwKeyError::NotFound(not_found_message(spec, seen_serials)));
            }
            std::thread::sleep(PCSC_POLL_INTERVAL);
        }
    }
}

/// Debug-only virtual hardware key provider configured by `OMAKEEPICK_TEST_HWKEY` (a JSON file
/// describing virtual keys). Not compiled into release builds.
#[cfg(debug_assertions)]
mod test_provider {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha1::Sha1;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct VirtualKey {
        serial: u32,
        slot: u8,
        #[serde(default = "default_name")]
        name: String,
        secret_hex: String,
        #[serde(default)]
        touch_fifo: Option<String>,
        #[serde(default = "default_true")]
        present: bool,
        #[serde(default)]
        permission_denied: bool,
        #[serde(default = "default_transport")]
        transport: String,
    }

    fn default_name() -> String {
        "Virtual YubiKey".into()
    }

    fn default_true() -> bool {
        true
    }

    fn default_transport() -> String {
        "usb".into()
    }

    fn load() -> Option<Vec<VirtualKey>> {
        let path = std::env::var_os("OMAKEEPICK_TEST_HWKEY")?;
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn hmac_lt64_strip(padded: &[u8; CHALLENGE_LEN]) -> &[u8] {
        let pad = padded[CHALLENGE_LEN - 1];
        let mut len = CHALLENGE_LEN;
        while len > 0 && padded[len - 1] == pad {
            len -= 1;
        }
        &padded[..len]
    }

    fn decode_hex(s: &str) -> Result<Zeroizing<Vec<u8>>, HwKeyError> {
        let bytes = s.as_bytes();
        let (pairs, remainder) = bytes.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(HwKeyError::Device("Invalid test key hex".into()));
        }
        let mut out = Zeroizing::new(Vec::with_capacity(pairs.len()));
        for pair in pairs {
            let text =
                std::str::from_utf8(pair).map_err(|_| HwKeyError::Device("Invalid test key hex".into()))?;
            let b = u8::from_str_radix(text, 16)
                .map_err(|_| HwKeyError::Device("Invalid test key hex".into()))?;
            out.push(b);
        }
        Ok(out)
    }

    fn wait_touch_fifo(path: &str, cancel: &AtomicBool) -> Result<(), HwKeyError> {
        use std::ffi::CString;
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let c_path = CString::new(path).map_err(|_| HwKeyError::Device("Invalid touch FIFO path".into()))?;
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
        if fd < 0 {
            return Err(HwKeyError::Device(format!(
                "Cannot open touch FIFO: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let deadline = Instant::now() + TOUCH_TIMEOUT;
        let mut buf = [0u8; 64];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(HwKeyError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(HwKeyError::Timeout("Hardware key timed out waiting for touch".into()));
            }
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let rc = unsafe { libc::poll(&mut pfd, 1, 25) };
            if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                match file.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_ascii_lowercase();
                        if cmd == "timeout" {
                            return Err(HwKeyError::Timeout(
                                "Hardware key timed out waiting for touch".into(),
                            ));
                        }
                        if cmd == "cancel" {
                            return Err(HwKeyError::Cancelled);
                        }
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }

    pub(super) fn discover() -> Option<DiscoveryResult> {
        let keys = load()?;
        let mut out = DiscoveryResult::default();
        let mut seen_serials = std::collections::HashSet::new();
        for key in keys {
            if !key.present {
                continue;
            }
            if seen_serials.insert(key.serial) {
                out.connected_devices += 1;
            }
            if key.permission_denied {
                out.permission_denied = true;
                continue;
            }
            out.keys.push(DetectedHwKey {
                serial: key.serial,
                slot: key.slot,
                name: key.name,
                transport: key.transport,
                touch: key.touch_fifo.is_some(),
            });
        }
        Some(out)
    }

    pub(super) fn challenge(
        spec: HwKeySpec,
        challenge: &[u8],
        may_block: bool,
        cancel: &AtomicBool,
        on_touch: &mut impl FnMut(),
    ) -> Option<ChallengeOutput> {
        let keys = load()?;
        let present: Vec<VirtualKey> = keys.into_iter().filter(|k| k.present).collect();
        let permission_denied = present.iter().any(|k| k.permission_denied);
        let seen_serials: Vec<u32> =
            present.iter().filter(|k| !k.permission_denied && k.serial != 0).map(|k| k.serial).collect();
        let matching: Vec<VirtualKey> = present
            .into_iter()
            .filter(|k| !k.permission_denied && k.slot == spec.slot)
            .filter(|k| spec.serial.is_none_or(|s| k.serial == s))
            .collect();
        if matching.is_empty() {
            return Some(if permission_denied {
                Err(HwKeyError::PermissionDenied(
                    "Permission denied opening hardware key (check udev rules)".into(),
                ))
            } else {
                Err(HwKeyError::NotFound(not_found_message(spec, &seen_serials)))
            });
        }
        if matching.len() > 1 {
            return Some(Err(HwKeyError::Ambiguous(
                "Multiple hardware keys are connected; select one explicitly".into(),
            )));
        }
        let key = matching.into_iter().next().expect("len == 1");
        if let Some(fifo) = &key.touch_fifo {
            if !may_block {
                return Some(Err(HwKeyError::WouldBlock));
            }
            on_touch();
            if let Err(e) = wait_touch_fifo(fifo, cancel) {
                return Some(Err(e));
            }
        }
        let secret = match decode_hex(&key.secret_hex) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        let padded = match pad_challenge_pkcs7(challenge) {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        let stripped = hmac_lt64_strip(&padded);
        let mut mac = match Hmac::<Sha1>::new_from_slice(&secret) {
            Ok(m) => m,
            Err(e) => return Some(Err(HwKeyError::Device(e.to_string()))),
        };
        mac.update(stripped);
        let digest = mac.finalize().into_bytes();
        let mut resp = Zeroizing::new([0u8; HMAC_LEN]);
        resp.copy_from_slice(&digest);
        Some(Ok((key.serial, resp)))
    }
}

/// Discovers connected hardware keys configured for HMAC-SHA1 challenge-response.
pub fn discover() -> DiscoveryResult {
    #[cfg(debug_assertions)]
    if let Some(res) = test_provider::discover() {
        return res;
    }
    let mut res = discover_usb();
    let (extra, extra_devices) = pcsc::discover(&res.keys);
    res.connected_devices += extra_devices;
    res.keys.extend(extra);
    res.keys.sort_by_key(|k| (k.serial, k.slot));
    res
}

/// Runs an HMAC-SHA1 challenge-response against the hardware key matching `spec`.
/// Returns `(resolved_serial, 20-byte HMAC response)`.
pub fn challenge(
    spec: HwKeySpec,
    challenge_bytes: &[u8],
    may_block: bool,
    cancel: &AtomicBool,
    mut on_touch: impl FnMut(),
) -> Result<(u32, Zeroizing<[u8; HMAC_LEN]>), HwKeyError> {
    spec.validate().map_err(HwKeyError::Device)?;
    #[cfg(debug_assertions)]
    if let Some(res) = test_provider::challenge(spec, challenge_bytes, may_block, cancel, &mut on_touch) {
        return res;
    }
    let mut seen_serials = Vec::new();
    match challenge_usb(spec, challenge_bytes, may_block, cancel, &mut on_touch, &mut seen_serials) {
        Err(HwKeyError::NotFound(_)) => {
            pcsc::challenge(spec, challenge_bytes, may_block, cancel, &mut on_touch, &mut seen_serials)
        }
        other => other,
    }
}

/// `omakeepickd list-hwkeys`: short-lived helper that discovers hardware keys and writes a
/// [`DiscoveryResult`] JSON line to stdout.
pub fn list_hwkeys_main() -> ExitCode {
    harden::harden_process();
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        libc::prctl(libc::PR_SET_NAME, c"omakeepickd".as_ptr(), 0, 0, 0);
    }
    let result = discover();
    match serde_json::to_string(&result) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct MockHid {
        /// Reports returned by `get_report`. The last report repeats if exhausted.
        reads: VecDeque<[u8; 8]>,
        /// Reports written by `set_report`.
        writes: Vec<[u8; 8]>,
    }

    impl MockHid {
        fn new(reads: Vec<[u8; 8]>) -> Self {
            MockHid { reads: reads.into(), writes: Vec::new() }
        }
    }

    impl HidTransport for MockHid {
        fn get_report(&mut self, buf: &mut [u8; 8]) -> Result<usize, HwKeyError> {
            let next = self.reads.pop_front().unwrap_or([0; 8]);
            *buf = next;
            Ok(8)
        }

        fn set_report(&mut self, buf: &[u8; 8]) -> Result<(), HwKeyError> {
            self.writes.push(*buf);
            Ok(())
        }
    }

    fn response_reports(payload: &[u8]) -> Vec<[u8; 8]> {
        let mut with_crc = payload.to_vec();
        with_crc.extend_from_slice(&(!crc16(payload)).to_le_bytes());
        let mut out = Vec::new();
        for (seq, chunk) in with_crc.chunks(7).enumerate() {
            let mut rpt = [0u8; 8];
            rpt[..chunk.len()].copy_from_slice(chunk);
            rpt[7] = RESP_PENDING_FLAG | (seq as u8);
            out.push(rpt);
        }
        // Final report with sequence 0 terminates the response.
        out.push([0, 0, 0, 0, 0, 0, 0, RESP_PENDING_FLAG]);
        out
    }

    #[test]
    fn crc16_matches_yubico_residue() {
        let sample = b"123456789";
        let crc = crc16(sample);
        assert_eq!(crc, 0x6f91);
        let mut with_crc = sample.to_vec();
        with_crc.extend_from_slice(&(!crc).to_le_bytes());
        assert_eq!(crc16(&with_crc), CRC_OK_RESIDUAL);
    }

    #[test]
    fn pad_challenge_pkcs7_matches_keepassxc() {
        // 1-byte test challenge pads with 63 bytes of 0x3f.
        let one = pad_challenge_pkcs7(&[0x42]).unwrap();
        assert_eq!(one[0], 0x42);
        assert!(one[1..].iter().all(|&b| b == 63));

        // 32-byte KDBX 4 seed ending in 0x20 pads with 32 bytes of 0x20.
        let mut seed = [0xaa; 32];
        seed[31] = 0x20;
        let padded = pad_challenge_pkcs7(&seed).unwrap();
        assert_eq!(&padded[..32], &seed);
        assert!(padded[32..].iter().all(|&b| b == 0x20));

        // 64-byte full challenge is unchanged.
        let full = [0x55; 64];
        assert_eq!(&*pad_challenge_pkcs7(&full).unwrap(), &full);

        // Empty or >64 rejected.
        assert!(pad_challenge_pkcs7(&[]).is_err());
        assert!(pad_challenge_pkcs7(&[0u8; 65]).is_err());
    }

    #[test]
    fn status_and_serial_parsing() {
        let mut mock = MockHid::new(vec![[0, 5, 4, 3, 1, 0x0b, 0x00, 0]]);
        let status = read_status(&mut mock).unwrap();
        assert_eq!(
            status,
            KeyStatus {
                version_major: 5,
                version_minor: 4,
                version_build: 3,
                pgm_seq: 1,
                touch_level: 0x000b
            }
        );

        let serial_bytes = 12_345_678u32.to_be_bytes();
        let mut reads = vec![[0; 8], [0; 8]]; // ready for seq 0 & seq 9
        reads.extend(response_reports(&serial_bytes));
        reads.push([0; 8]); // reset ack
        let mut mock = MockHid::new(reads);
        assert_eq!(read_serial(&mut mock).unwrap(), 12_345_678);
        assert_eq!(mock.writes.len(), 3); // seq 0, seq 9 (all-zero middle skipped), reset
        assert_eq!(mock.writes[0][7], SLOT_WRITE_FLAG);
        assert_eq!(mock.writes[1][7], SLOT_WRITE_FLAG | 9);
        assert_eq!(mock.writes[2][7], DUMMY_REPORT_WRITE);
    }

    #[test]
    fn passive_and_touch_hmac_protocol() {
        let expected: [u8; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19];
        // Write sends all 10 chunks because padded challenge is non-zero everywhere.
        let mut reads = vec![[0; 8]; 10];
        reads.push([0, 0, 0, 0, 0, 0, 0, RESP_TIMEOUT_WAIT_FLAG | 15]);
        reads.push([0, 0, 0, 0, 0, 0, 0, RESP_TIMEOUT_WAIT_FLAG | 14]);
        reads.extend(response_reports(&expected));
        reads.push([0; 8]); // reset ack

        let mut mock = MockHid::new(reads);
        let cancel = AtomicBool::new(false);
        let mut touched = 0;
        let got = perform_hid_hmac(&mut mock, 2, b"seed", true, &cancel, &mut || touched += 1).unwrap();
        assert_eq!(&*got, &expected);
        assert_eq!(touched, 1);
        assert_eq!(mock.writes.last().unwrap()[7], DUMMY_REPORT_WRITE);

        // Non-blocking on touch-required slot returns WouldBlock and sends 0x8f abort.
        let mut reads = vec![[0; 8]; 10];
        reads.push([0, 0, 0, 0, 0, 0, 0, RESP_TIMEOUT_WAIT_FLAG | 15]);
        reads.push([0; 8]);
        let mut mock = MockHid::new(reads);
        let err = perform_hid_hmac(&mut mock, 2, b"seed", false, &cancel, &mut || touched += 1).unwrap_err();
        assert_eq!(err, HwKeyError::WouldBlock);
        assert_eq!(touched, 1);
        assert_eq!(mock.writes.last().unwrap()[7], DUMMY_REPORT_WRITE);

        // Cancel mid-touch returns Cancelled and sends 0x8f abort.
        let mut reads = vec![[0; 8]; 10];
        reads.push([0, 0, 0, 0, 0, 0, 0, RESP_TIMEOUT_WAIT_FLAG | 15]);
        reads.push([0; 8]);
        let mut mock = MockHid::new(reads);
        let cancel = AtomicBool::new(false);
        let err = perform_hid_hmac(&mut mock, 2, b"seed", true, &cancel, &mut || {
            cancel.store(true, Ordering::Relaxed)
        })
        .unwrap_err();
        assert_eq!(err, HwKeyError::Cancelled);
        assert_eq!(mock.writes.last().unwrap()[7], DUMMY_REPORT_WRITE);
    }

    #[test]
    fn bad_crc_and_timeout_are_reported() {
        let mut bad = response_reports(&[1; 20]);
        bad[0][0] ^= 0xff; // corrupt CRC
        let mut reads = vec![[0; 8]; 10];
        reads.extend(bad);
        reads.push([0; 8]);
        let mut mock = MockHid::new(reads);
        let cancel = AtomicBool::new(false);
        let err = perform_hid_hmac(&mut mock, 1, b"seed", false, &cancel, &mut || {}).unwrap_err();
        assert!(matches!(err, HwKeyError::Device(m) if m.contains("checksum")));

        // RESP_TIMEOUT_WAIT_FLAG clears before RESP_PENDING_FLAG -> Timeout.
        let mut reads = vec![[0; 8]; 10];
        reads.push([0, 0, 0, 0, 0, 0, 0, RESP_TIMEOUT_WAIT_FLAG | 1]);
        reads.push([0, 0, 0, 0, 0, 0, 0, 0]);
        reads.push([0; 8]);
        let mut mock = MockHid::new(reads);
        let err = perform_hid_hmac(&mut mock, 2, b"seed", true, &cancel, &mut || {}).unwrap_err();
        assert!(matches!(err, HwKeyError::Timeout(_)));
    }

    struct MockApdu {
        replies: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl pcsc::ApduTransport for MockApdu {
        fn send_apdu(&mut self, apdu: &[u8]) -> Result<Vec<u8>, HwKeyError> {
            self.sent.push(apdu.to_vec());
            Ok(self.replies.pop_front().expect("mock reply"))
        }
    }

    #[test]
    fn pcsc_apdu_chaining_and_errors() {
        let hmac: Vec<u8> = (0..20).collect();
        let mut part1 = hmac[..10].to_vec();
        part1.extend_from_slice(&[0x61, 10]); // 10 more bytes
        let mut part2 = hmac[10..].to_vec();
        part2.extend_from_slice(&[0x90, 0x00]);
        let mut mock = MockApdu { replies: vec![vec![0x90, 0x00], part1, part2].into(), sent: Vec::new() };
        let got =
            pcsc::perform_apdu_hmac(&mut mock, &[0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01], 2, b"x").unwrap();
        assert_eq!(&got[..], &hmac[..]);
        assert_eq!(mock.sent[1][..5], [0x00, 0x01, 0x38, 0x00, 0x40]);
        assert_eq!(mock.sent[1].len(), 69);
        assert_eq!(mock.sent[2], vec![0x00, 0xc0, 0x00, 0x00, 10]);

        let mut mock =
            MockApdu { replies: vec![vec![0x90, 0x00], vec![0x69, 0x85]].into(), sent: Vec::new() };
        assert_eq!(pcsc::perform_apdu_hmac(&mut mock, &[0xa0], 1, b"x").unwrap_err(), HwKeyError::WouldBlock);

        let mut mock =
            MockApdu { replies: vec![vec![0x90, 0x00], vec![0x6a, 0x82]].into(), sent: Vec::new() };
        assert!(matches!(
            pcsc::perform_apdu_hmac(&mut mock, &[0xa0], 1, b"x").unwrap_err(),
            HwKeyError::Device(_)
        ));
    }

    #[test]
    fn device_names_and_validation() {
        assert_eq!(
            format_device_name(known_device_name(YUBICO_VID, 0x0407).unwrap(), 5),
            "YubiKey 5 - OTP+FIDO+CCID"
        );
        assert!(known_device_name(ONLYKEY_VID, 0x60fc).is_some());
        assert!(known_device_name(NITROKEY_VID, 0x4211).is_some());
        assert!(HwKeySpec { serial: None, slot: 1 }.validate().is_ok());
        assert!(HwKeySpec { serial: Some(1), slot: 2 }.validate().is_ok());
        assert!(HwKeySpec { serial: None, slot: 3 }.validate().is_err());
    }

    #[test]
    fn not_found_message_reports_detected_serials() {
        assert_eq!(
            not_found_message(HwKeySpec { serial: None, slot: 2 }, &[]),
            "No hardware key is connected"
        );
        assert_eq!(
            not_found_message(HwKeySpec { serial: Some(11336628), slot: 2 }, &[]),
            "Hardware key [11336628] is not connected"
        );
        assert_eq!(
            not_found_message(HwKeySpec { serial: Some(11336628), slot: 2 }, &[22222222]),
            "Hardware key [11336628] is not connected (detected [22222222]; switch key to unlock)"
        );
        assert_eq!(
            not_found_message(
                HwKeySpec { serial: Some(11336628), slot: 2 },
                &[33333333, 0, 22222222, 22222222, 11336628]
            ),
            "Hardware key [11336628] is not connected (detected [22222222], [33333333]; switch key to unlock)"
        );
    }
}

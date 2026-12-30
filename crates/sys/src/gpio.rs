//! One input line of the GPIO character device (`/dev/gpiochipN`, uAPI v2):
//! enough for a button to ground.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

const LINES_MAX: usize = 64;
const NAME_SIZE: usize = 32;
const ATTRS_MAX: usize = 10;

// From <linux/gpio.h>; the numbers contain the struct sizes, which the
// compile-time checks below compare with ours.
const GET_CHIPINFO: u32 = 0x8044_b401;
const GET_LINE: u32 = 0xc250_b407;
const GET_VALUES: u32 = 0xc010_b40e;
const FLAG_ACTIVE_LOW: u64 = 1 << 1;
const FLAG_INPUT: u64 = 1 << 2;
const FLAG_BIAS_PULL_UP: u64 = 1 << 8;

#[repr(C)]
struct ChipInfo {
    name: [u8; NAME_SIZE],
    label: [u8; NAME_SIZE],
    lines: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LineAttribute {
    id: u32,
    padding: u32,
    value: u64,
    mask: u64,
}

#[repr(C)]
struct LineConfig {
    flags: u64,
    num_attrs: u32,
    padding: [u32; 5],
    attrs: [LineAttribute; ATTRS_MAX],
}

#[repr(C)]
struct LineRequest {
    offsets: [u32; LINES_MAX],
    consumer: [u8; NAME_SIZE],
    config: LineConfig,
    num_lines: u32,
    event_buffer_size: u32,
    padding: [u32; 5],
    fd: i32,
}

#[repr(C)]
struct LineValues {
    bits: u64,
    mask: u64,
}

const _: () = {
    assert!(size_of::<ChipInfo>() == (GET_CHIPINFO >> 16 & 0x3fff) as usize);
    assert!(size_of::<LineRequest>() == (GET_LINE >> 16 & 0x3fff) as usize);
    assert!(size_of::<LineValues>() == (GET_VALUES >> 16 & 0x3fff) as usize);
    assert!(std::mem::offset_of!(LineRequest, config) == 288);
    assert!(std::mem::offset_of!(LineRequest, fd) == 588);
};

/// A button between a GPIO line and ground, with the chip's own pull-up.
#[derive(Debug)]
pub struct Button {
    line: OwnedFd,
}

/// The device of the header's GPIO lines on any Raspberry Pi. Other chips
/// (the firmware's expander, an add-on board) have other labels.
fn header_chip() -> io::Result<File> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir("/dev")?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("gpiochip"))
        })
        .collect();
    paths.sort();
    for path in paths {
        let file = open(&path)?;
        if label(&file)?.starts_with("pinctrl-") {
            return Ok(file);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no GPIO header on this device",
    ))
}

fn open(path: &Path) -> io::Result<File> {
    File::options().read(true).write(true).open(path)
}

fn label(chip: &File) -> io::Result<String> {
    let mut info = ChipInfo {
        name: [0; NAME_SIZE],
        label: [0; NAME_SIZE],
        lines: 0,
    };
    ioctl(chip.as_raw_fd(), GET_CHIPINFO, &mut info)?;
    Ok(CStr::from_bytes_until_nul(&info.label)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default())
}

/// Private and generic over our four structs only: every caller pairs a
/// request number with the struct it belongs to (checked above).
fn ioctl<T>(fd: RawFd, request: u32, arg: &mut T) -> io::Result<()> {
    #[allow(unsafe_code)]
    // SAFETY: `arg` is a live, exclusively borrowed `repr(C)` struct of the
    // size the request number names, so the kernel reads and writes only
    // inside it. All fields are integers, for which any bit pattern is valid.
    let rc = unsafe { libc::ioctl(fd, request as _, std::ptr::from_mut(arg)) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Button {
    /// Takes the header line with this BCM number.
    pub fn open(line: u8, consumer: &str) -> io::Result<Self> {
        let chip = header_chip()?;
        let attr = LineAttribute {
            id: 0,
            padding: 0,
            value: 0,
            mask: 0,
        };
        let mut request = LineRequest {
            offsets: [0; LINES_MAX],
            consumer: [0; NAME_SIZE],
            config: LineConfig {
                flags: FLAG_INPUT | FLAG_BIAS_PULL_UP | FLAG_ACTIVE_LOW,
                num_attrs: 0,
                padding: [0; 5],
                attrs: [attr; ATTRS_MAX],
            },
            num_lines: 1,
            event_buffer_size: 0,
            padding: [0; 5],
            fd: -1,
        };
        if let Some(first) = request.offsets.first_mut() {
            *first = u32::from(line);
        }
        // The last byte stays zero: the kernel wants a terminated name.
        for (to, from) in request
            .consumer
            .iter_mut()
            .take(NAME_SIZE - 1)
            .zip(consumer.bytes())
        {
            *to = from;
        }
        ioctl(chip.as_raw_fd(), GET_LINE, &mut request)?;
        if request.fd < 0 {
            return Err(io::Error::other("no line descriptor"));
        }
        #[allow(unsafe_code)]
        // SAFETY: on success the kernel stored a new descriptor in `fd`,
        // which nothing else in this process knows or owns.
        let line = unsafe { OwnedFd::from_raw_fd(request.fd) };
        Ok(Self { line })
    }

    /// Whether the button is down now.
    pub fn is_down(&self) -> io::Result<bool> {
        let mut v = LineValues { bits: 0, mask: 1 };
        ioctl(self.line.as_raw_fd(), GET_VALUES, &mut v)?;
        Ok(v.bits & 1 == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_without_a_header_is_an_error_not_a_crash() {
        // On a build machine there is no gpiochip, or one of another kind.
        assert!(Button::open(17, "ruddi-test").is_err());
    }

    #[test]
    fn a_file_that_is_no_gpio_chip_is_refused() -> io::Result<()> {
        let f = tempfile::tempfile()?;
        assert!(label(&f).is_err());
        Ok(())
    }
}

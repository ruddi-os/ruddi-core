//! Watches the kernel log (`/dev/kmsg`) for storage I/O errors, the early
//! warning of a failing SD card (plan section 5.4).

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, Mutex};

use ruddi_common::proto::StorageErrors;

/// Shared counter updated by the watcher thread.
pub type Shared = Arc<Mutex<StorageErrors>>;

/// Returns the message part of a `/dev/kmsg` record
/// (`"prio,seq,usec,flags;message"`).
pub fn record_message(record: &str) -> Option<&str> {
    let (header, msg) = record.split_once(';')?;
    // Continuation lines (" KEY=value") follow the first line.
    let msg = msg.lines().next()?;
    header.split(',').nth(1)?.parse::<u64>().ok()?;
    Some(msg.trim_end())
}

/// Kernel messages that mean storage trouble. Wi-Fi SDIO also uses `mmcN:`
/// names, so only block-level (`mmcblk`) and filesystem messages count.
pub fn is_storage_error(msg: &str) -> bool {
    msg.contains("I/O error, dev ")
        || msg.starts_with("Buffer I/O error on dev")
        || msg.starts_with("EXT4-fs error")
        || (msg.starts_with("EXT4-fs (") && msg.contains("I/O error"))
        || msg.starts_with("SQUASHFS error")
        || (msg.starts_with("FAT-fs (") && msg.contains("error"))
        || (msg.starts_with("mmcblk") && (msg.contains("error") || msg.contains("failed")))
        || msg.contains("critical medium error")
}

fn record(shared: &Shared, msg: &str) {
    if let Ok(mut s) = shared.lock() {
        s.count = s.count.saturating_add(1);
        s.last = Some(msg.chars().take(200).collect());
    }
}

/// Reads `/dev/kmsg` from the oldest buffered record and keeps following
/// it. Runs on its own thread for the life of the daemon.
pub fn watch(path: &Path, shared: Shared) -> io::Result<()> {
    let mut f = File::open(path)?;
    // Each read returns exactly one record (max 8 KiB in current kernels).
    let mut buf = vec![0u8; 8192];
    loop {
        match f.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                let Some(bytes) = buf.get(..n) else { continue };
                let text = String::from_utf8_lossy(bytes);
                if let Some(msg) = record_message(&text)
                    && is_storage_error(msg)
                {
                    tracing::warn!(kernel = msg, "storage error in kernel log");
                    record(&shared, msg);
                }
            }
            // Records were overwritten before we read them; carry on.
            Err(e) if e.raw_os_error() == Some(libc_epipe()) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

const fn libc_epipe() -> i32 {
    32 // EPIPE on all Linux architectures
}

/// Starts the watcher thread. Failure to open `/dev/kmsg` is logged once
/// and leaves the counter at zero.
pub fn spawn(path: &Path, shared: Shared) {
    let path = path.to_owned();
    let spawned = std::thread::Builder::new()
        .name("kmsg".into())
        .spawn(move || {
            if let Err(e) = watch(&path, shared) {
                tracing::warn!(path = %path.display(), error = %e, "kernel log watcher stopped");
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "could not start kernel log watcher");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_records() {
        assert_eq!(
            record_message(
                "3,1234,5678901,-;mmcblk0: error -110 transferring data\n SUBSYSTEM=block\n"
            ),
            Some("mmcblk0: error -110 transferring data")
        );
        assert_eq!(record_message("garbage"), None);
        assert_eq!(record_message("a,b;msg"), None);
    }

    #[test]
    fn classifies_storage_errors() {
        for yes in [
            "I/O error, dev mmcblk0, sector 123456 op 0x1:(WRITE) flags 0x800 phys_seg 1 prio class 2",
            "Buffer I/O error on dev mmcblk0p7, logical block 1024, lost async page write",
            "EXT4-fs error (device mmcblk0p7): ext4_find_entry:1455: inode #2: comm sysd: reading directory lblock 0",
            "EXT4-fs (mmcblk0p7): I/O error while writing superblock",
            "SQUASHFS error: Unable to read data cache entry [4a1c2]",
            "mmcblk0: error -110 sending stop command, original cmd response 0x900, card status 0xe00",
            "mmcblk0: recovery failed!",
            "blk_update_request: I/O error, dev sda, sector 2048",
        ] {
            assert!(is_storage_error(yes), "{yes}");
        }
        for no in [
            "mmc1: queuing unknown CIS tuple 0x80 (2 bytes)",
            "brcmfmac: brcmf_sdio_readframes: RXHEADER FAILED: -84",
            "mmc0: new high speed SDHC card at address aaaa",
            "EXT4-fs (mmcblk0p7): mounted filesystem with ordered data mode",
            "Undervoltage detected!",
        ] {
            assert!(!is_storage_error(no), "{no}");
        }
    }

    #[test]
    fn counts_from_a_fake_log() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("kmsg");
        // A regular file returns everything in one read, so write one record.
        std::fs::write(&p, "3,1,100,-;mmcblk0: error -84 transferring data\n").unwrap();
        let shared = Shared::default();
        watch(&p, shared.clone()).unwrap();
        let s = shared.lock().unwrap();
        assert_eq!(s.count, 1);
        assert!(s.last.as_deref().unwrap().starts_with("mmcblk0"));
    }
}

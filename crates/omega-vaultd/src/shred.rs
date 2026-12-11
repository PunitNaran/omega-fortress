//! Multipass overwrite + fsync for used pads.
//!
//! A one-time pad byte is only as good as its final destruction. `shred`
//! overwrites a buffer (in memory, before it is dropped) and a backing file
//! (multiple passes + `fsync`) so the pad never lingers on NVMe.
//!
//! ponytail: in-memory shred is a single pass of zeros; the *file* path does
//! the multipass + fsync the spec demands. Add a Gutmann 35-pass if the
//! storage is older magnetic media (NVMe flash doesn't need it).

use std::fs::File;
use std::io::{Write, Seek, SeekFrom};

const PASSES: usize = 3;

/// Overwrite a in-memory buffer with zeros (single pass is enough for RAM
/// before the vector is dropped).
pub fn shred_mem(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
}

/// Multipass a file: `PASSES` full overwrites (distinct fill bytes) + `fsync`
/// after each, so the pad is scrubbed from NVMe before the file is truncated.
pub fn shred_file(path: &std::path::Path, size: u64) -> std::io::Result<()> {
    if size == 0 {
        return Ok(());
    }
    let mut f = File::options()
        .read(true)
        .write(true)
        .open(path)?;
    for pass in 0..PASSES {
        let fill: u8 = (pass as u8).wrapping_add(1);
        let block = vec![fill; 65536];
        let mut written = 0u64;
        while written < size {
            let n = std::cmp::min(block.len() as u64, size - written) as usize;
            f.seek(SeekFrom::Start(written))?;
            f.write_all(&block[..n])?;
            written += n as u64;
        }
        f.flush()?;
        f.sync_all()?; // fsync after every pass
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shred_mem_zeroes() {
        let mut b = [1u8, 2, 3, 255];
        shred_mem(&mut b);
        assert_eq!(b, [0, 0, 0, 0]);
    }

    #[test]
    fn shred_file_writes_all_bytes() {
        let p = std::path::Path::new("/tmp/omega_shred_test.bin");
        std::fs::write(p, [0xab; 200]).unwrap();
        shred_file(p, 200).unwrap();
        let data = std::fs::read(p).unwrap();
        // After 3 passes the last fill byte (3) wins across the whole file.
        assert!(data.iter().all(|&b| b == 3), "all bytes must be the last pass's fill");
        std::fs::remove_file(p).ok();
    }
}

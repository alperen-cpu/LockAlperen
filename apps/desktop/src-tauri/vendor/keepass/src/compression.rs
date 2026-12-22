use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

/// LockAlperen patch: the most ALL gzip streams of one `Database::parse` may
/// inflate to together (the XML body plus every compressed binary). The
/// importer accepts 64 MiB files with up to 256 MiB of attachments in total.
pub const MAX_DECOMPRESSED: u64 = 384 * 1024 * 1024;

thread_local! {
    /// Bytes still allowed in the current parse (LockAlperen patch). A
    /// per-stream bound alone is not enough: a crafted file can carry many
    /// small compressed binaries, each inflating to the per-stream maximum.
    static BUDGET: std::cell::Cell<u64> = const { std::cell::Cell::new(MAX_DECOMPRESSED) };
}

/// Starts a new budget; called at the start of every `Database::parse`.
pub(crate) fn reset_budget() {
    BUDGET.with(|b| b.set(MAX_DECOMPRESSED));
}

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
}

pub struct GZipCompression;

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        // LockAlperen patch: a bounded read, so a small file that inflates to
        // gigabytes (gzip bomb) fails instead of exhausting memory.
        let left = BUDGET.with(|b| b.get());
        let mut res = Vec::new();
        GzDecoder::new(in_buffer).take(left + 1).read_to_end(&mut res)?;
        let used = res.len() as u64;
        if used > left {
            BUDGET.with(|b| b.set(0));
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed data is too large",
            ));
        }
        BUDGET.with(|b| b.set(left - used));
        Ok(res)
    }
}

#[cfg(all(test, feature = "save_kdbx4"))]
mod lockalperen_tests {
    use super::*;

    #[test]
    fn gzip_bomb_is_refused() {
        reset_budget();
        let bomb = GZipCompression
            .compress(&vec![0u8; MAX_DECOMPRESSED as usize + 1])
            .unwrap();
        assert!(bomb.len() < 1024 * 1024);
        assert!(GZipCompression.decompress(&bomb).is_err());
        let ok = GZipCompression.compress(b"hello").unwrap();
        reset_budget();
        assert_eq!(GZipCompression.decompress(&ok).unwrap(), b"hello");
    }

    #[test]
    fn many_small_bombs_share_one_budget() {
        reset_budget();
        let quarter = (MAX_DECOMPRESSED / 4) as usize;
        let bomb = GZipCompression.compress(&vec![0u8; quarter]).unwrap();
        for _ in 0..4 {
            assert!(GZipCompression.decompress(&bomb).is_ok());
        }
        // The fifth would exceed the total, although alone it is small.
        assert!(GZipCompression.decompress(&bomb).is_err());
        reset_budget();
        assert!(GZipCompression.decompress(&bomb).is_ok());
    }
}

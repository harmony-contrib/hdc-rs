//! Raw LZ4 block compression matching `src/common/transfer.cpp`.
//!
//! Uses raw block format (`LZ4_compress_default` / `LZ4_decompress_safe`), NOT LZ4 frame.
//! If compressed output is not strictly smaller than the raw input, falls back to
//! `CompressType::None` for that chunk.

use crate::constants::MAX_SIZE_IOBUF;
use crate::enums::CompressType;
use crate::{ProtoError, Result};

/// Compresses `chunk` as a raw LZ4 block when beneficial, otherwise returns `CompressType::None`.
pub fn compress_chunk(chunk: &[u8]) -> (CompressType, Vec<u8>) {
    if chunk.is_empty() {
        return (CompressType::None, Vec::new());
    }
    let compressed = lz4_flex::block::compress(chunk);
    if compressed.is_empty() || compressed.len() > chunk.len() {
        (CompressType::None, chunk.to_vec())
    } else {
        (CompressType::Lz4, compressed)
    }
}

/// Decompresses a chunk according to `compress_type` (`0` = None, `1` = raw LZ4 block).
pub fn decompress_chunk(
    compress_type: CompressType,
    data: &[u8],
    uncompress_size: usize,
) -> Result<Vec<u8>> {
    match compress_type {
        CompressType::None => Ok(data.to_vec()),
        CompressType::Lz4 => {
            if uncompress_size > MAX_SIZE_IOBUF {
                return Err(ProtoError::SizeLimitExceeded);
            }
            let out = lz4_flex::block::decompress(data, uncompress_size)
                .map_err(|e| ProtoError::Lz4Error(e.to_string()))?;
            if out.len() != uncompress_size {
                return Err(ProtoError::Lz4Error(format!(
                    "expected {uncompress_size} bytes, got {}",
                    out.len()
                )));
            }
            Ok(out)
        }
        other => Err(ProtoError::Unsupported(format!(
            "compress type {:?}",
            other
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_roundtrip_and_incompressible_fallback() {
        let compressible = vec![b'A'; 4096];
        let (ct, enc) = compress_chunk(&compressible);
        assert_eq!(ct, CompressType::Lz4);
        assert!(enc.len() < compressible.len());
        assert_eq!(
            decompress_chunk(ct, &enc, compressible.len()).unwrap(),
            compressible
        );

        let tiny = b"ab";
        let (ct2, enc2) = compress_chunk(tiny);
        assert_eq!(ct2, CompressType::None);
        assert_eq!(decompress_chunk(ct2, &enc2, tiny.len()).unwrap(), tiny);
    }
}

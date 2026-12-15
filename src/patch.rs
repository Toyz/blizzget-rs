use anyhow::{Context, Result, bail};
use flate2::read::ZlibDecoder;
use md5::{Digest, Md5};
use std::collections::HashMap;
use std::io::Read;

use crate::blte::decode_blte;
use crate::encoding::Key16;

/// Decode bsdiff's custom sign-magnitude 64-bit little-endian integer.
fn read_bsdiff_i64(b: &[u8]) -> i64 {
    let raw = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let mag = (raw & 0x7FFF_FFFF_FFFF_FFFF) as i64;
    if (raw & 0x8000_0000_0000_0000) != 0 {
        -mag
    } else {
        mag
    }
}

fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let mut dec = ZlibDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .context("ZBSDIFF1 zlib decompression failed")?;
    Ok(out)
}

/// Apply a Blizzard `ZBSDIFF1` binary delta patch to `old_data`, returning the patched output bytes.
/// If `patch_blob` is BLTE-wrapped, it is decoded transparently first.
pub fn apply_zbsdiff1(old_data: &[u8], patch_blob: &[u8]) -> Result<Vec<u8>> {
    let decoded_storage;
    let patch = if patch_blob.len() >= 4 && &patch_blob[0..4] == b"BLTE" {
        decoded_storage = decode_blte(patch_blob).context("failed to decode BLTE-wrapped patch")?;
        decoded_storage.as_slice()
    } else {
        patch_blob
    };

    if patch.len() < 32 {
        bail!("patch blob too small ({} bytes)", patch.len());
    }
    if &patch[0..8] != b"ZBSDIFF1" {
        bail!(
            "unsupported patch magic {:?} (expected ZBSDIFF1)",
            String::from_utf8_lossy(&patch[0..8])
        );
    }

    let ctrl_len = read_bsdiff_i64(&patch[8..16]);
    let diff_len = read_bsdiff_i64(&patch[16..24]);
    let new_size = read_bsdiff_i64(&patch[24..32]);

    if ctrl_len < 0 || diff_len < 0 || new_size < 0 {
        bail!("invalid negative ZBSDIFF1 header values");
    }

    let ctrl_start = 32usize;
    let ctrl_end = ctrl_start
        .checked_add(ctrl_len as usize)
        .context("ZBSDIFF1 ctrl offset overflow")?;
    let diff_end = ctrl_end
        .checked_add(diff_len as usize)
        .context("ZBSDIFF1 diff offset overflow")?;
    if diff_end > patch.len() {
        bail!(
            "truncated ZBSDIFF1 patch (need at least {diff_end} bytes, got {})",
            patch.len()
        );
    }

    let ctrl_bytes = zlib_decompress(&patch[ctrl_start..ctrl_end])
        .context("failed to decompress ZBSDIFF1 control block")?;
    let diff_bytes = zlib_decompress(&patch[ctrl_end..diff_end])
        .context("failed to decompress ZBSDIFF1 diff block")?;
    let extra_bytes = zlib_decompress(&patch[diff_end..])
        .context("failed to decompress ZBSDIFF1 extra block")?;

    let new_len = new_size as usize;
    let mut out = vec![0u8; new_len];

    let mut ctrl_pos = 0usize;
    let mut diff_pos = 0usize;
    let mut extra_pos = 0usize;
    let mut old_pos: i64 = 0;
    let mut new_pos = 0usize;

    while new_pos < new_len {
        if ctrl_pos + 24 > ctrl_bytes.len() {
            bail!("ZBSDIFF1 control stream ended prematurely");
        }
        let add_len = read_bsdiff_i64(&ctrl_bytes[ctrl_pos..ctrl_pos + 8]);
        let copy_len = read_bsdiff_i64(&ctrl_bytes[ctrl_pos + 8..ctrl_pos + 16]);
        let seek_delta = read_bsdiff_i64(&ctrl_bytes[ctrl_pos + 16..ctrl_pos + 24]);
        ctrl_pos += 24;

        if add_len < 0 || copy_len < 0 {
            bail!("negative add/copy length in ZBSDIFF1 control tuple");
        }

        let add = add_len as usize;
        if new_pos + add > new_len || diff_pos + add > diff_bytes.len() {
            bail!("ZBSDIFF1 diff copy out of bounds");
        }
        for i in 0..add {
            let old_idx = old_pos + i as i64;
            let old_byte = if old_idx >= 0 && (old_idx as usize) < old_data.len() {
                old_data[old_idx as usize]
            } else {
                0
            };
            out[new_pos + i] = old_byte.wrapping_add(diff_bytes[diff_pos + i]);
        }
        new_pos += add;
        diff_pos += add;
        old_pos += add_len;

        let copy = copy_len as usize;
        if new_pos + copy > new_len || extra_pos + copy > extra_bytes.len() {
            bail!("ZBSDIFF1 extra copy out of bounds");
        }
        out[new_pos..new_pos + copy].copy_from_slice(&extra_bytes[extra_pos..extra_pos + copy]);
        new_pos += copy;
        extra_pos += copy;
        old_pos += seek_delta;
    }

    Ok(out)
}

#[derive(Debug, Clone)]
pub struct PatchCandidate {
    pub source_ckey: Key16,
    #[allow(dead_code)]
    pub source_decoded_size: u64,
    pub patch_ekey: Key16,
    pub patch_size: u32,
}

#[derive(Debug)]
pub struct PatchManifest {
    pub version: u8,
    /// Maps `target_ckey -> list of candidate deltas from older source_ckeys`.
    pub entries: HashMap<Key16, Vec<PatchCandidate>>,
}

fn read_u40_be(b: &[u8]) -> u64 {
    ((b[0] as u64) << 32)
        | ((b[1] as u64) << 24)
        | ((b[2] as u64) << 16)
        | ((b[3] as u64) << 8)
        | (b[4] as u64)
}

impl PatchManifest {
    /// Parse a Blizzard `PA` (v1/v2) Patch Manifest. Transparently decodes BLTE if wrapped.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let decoded_storage;
        let data = if raw.len() >= 4 && &raw[0..4] == b"BLTE" {
            decoded_storage = decode_blte(raw).context("failed to decode BLTE-wrapped PA manifest")?;
            decoded_storage.as_slice()
        } else {
            raw
        };

        if data.len() < 10 || &data[0..2] != b"PA" {
            bail!("invalid PA patch manifest magic");
        }

        let version = data[2];
        if version != 1 && version != 2 {
            bail!("unsupported PA manifest version: {version}");
        }
        let file_key_size = data[3] as usize;
        let _old_key_size = data[4] as usize;
        let patch_key_size = data[5] as usize;
        if file_key_size != 16 || patch_key_size != 16 {
            bail!("unsupported PA key sizes: file={file_key_size}, patch={patch_key_size}");
        }
        let block_size_bits = data[6];
        let block_size = 1usize << block_size_bits;
        let block_count = u16::from_be_bytes([data[7], data[8]]) as usize;
        let flags = data[9];

        let mut pos = 10;
        if (flags & 2) != 0 {
            // Extended header (PA2): enc_ckey[16] + enc_ekey[16] + dec_sz[4] + enc_sz[4] + espec_len[1] + espec
            if pos + 41 > data.len() {
                bail!("truncated PA extended header");
            }
            pos += 40;
            let espec_len = data[pos] as usize;
            pos += 1 + espec_len;
        }

        let block_table_entry_size = file_key_size + 16 + 4;
        if pos + block_count * block_table_entry_size > data.len() {
            bail!("truncated PA block table");
        }

        let mut blocks = Vec::with_capacity(block_count);
        for _ in 0..block_count {
            let mut md5 = [0u8; 16];
            md5.copy_from_slice(&data[pos + file_key_size..pos + file_key_size + 16]);
            let offset = u32::from_be_bytes([
                data[pos + file_key_size + 16],
                data[pos + file_key_size + 17],
                data[pos + file_key_size + 18],
                data[pos + file_key_size + 19],
            ]) as usize;
            blocks.push((offset, md5));
            pos += block_table_entry_size;
        }

        let mut entries: HashMap<Key16, Vec<PatchCandidate>> = HashMap::new();
        for (idx, &(offset, expected_md5)) in blocks.iter().enumerate() {
            if offset >= data.len() {
                bail!("PA block {idx} offset out of bounds");
            }
            let end = blocks
                .get(idx + 1)
                .map(|&(next_off, _)| next_off.min(data.len()))
                .unwrap_or_else(|| (offset + block_size).min(data.len()));
            let block = &data[offset..end];

            let actual_md5: [u8; 16] = Md5::digest(block).into();
            if actual_md5 != expected_md5 {
                bail!("PA block {idx} MD5 mismatch");
            }

            let mut p = 0;
            while p < block.len() {
                let num_patches = block[p] as usize;
                p += 1;
                if num_patches == 0 {
                    break;
                }
                if p + 21 > block.len() {
                    break;
                }
                let mut target_ckey = [0u8; 16];
                target_ckey.copy_from_slice(&block[p..p + 16]);
                p += 16;
                let _target_dec_size = read_u40_be(&block[p..p + 5]);
                p += 5;

                let mut candidates = Vec::with_capacity(num_patches);
                for _ in 0..num_patches {
                    // src_ckey[16] + src_dec_size[5] + patch_ekey[16] + patch_size[4] + patch_idx[1] = 42 bytes
                    if p + 42 > block.len() {
                        break;
                    }
                    let mut source_ckey = [0u8; 16];
                    source_ckey.copy_from_slice(&block[p..p + 16]);
                    p += 16;
                    let source_decoded_size = read_u40_be(&block[p..p + 5]);
                    p += 5;
                    let mut patch_ekey = [0u8; 16];
                    patch_ekey.copy_from_slice(&block[p..p + 16]);
                    p += 16;
                    let patch_size = u32::from_be_bytes([
                        block[p],
                        block[p + 1],
                        block[p + 2],
                        block[p + 3],
                    ]);
                    p += 4;
                    let _patch_idx = block[p];
                    p += 1;

                    candidates.push(PatchCandidate {
                        source_ckey,
                        source_decoded_size,
                        patch_ekey,
                        patch_size,
                    });
                }

                entries.entry(target_ckey).or_default().extend(candidates);
            }
        }

        Ok(Self { version, entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    fn write_bsdiff_i64(val: i64) -> [u8; 8] {
        let mut mag = val.unsigned_abs();
        if val < 0 {
            mag |= 0x8000_0000_0000_0000;
        }
        mag.to_le_bytes()
    }

    fn zcompress(data: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn zbsdiff1_roundtrip_with_diff_extra_and_negative_seek() {
        let old = b"Hello, Overwatch v1! Shared suffix here.";
        let expected = b"Hello, Overwatch v2!! INSERTED Shared suffix here.";

        // Tuple 1: diff first 19 bytes ("Hello, Overwatch v1" -> "Hello, Overwatch v2"),
        //          extra 11 bytes ("!! INSERTED"),
        //          seek +1 (skip original '!')
        let mut diff = vec![0u8; 19];
        diff[18] = b'2'.wrapping_sub(b'1');
        let extra = b"!! INSERTED".to_vec();

        // Tuple 2: diff remaining 20 bytes (" Shared suffix here."), extra 0, seek 0
        diff.extend_from_slice(&[0u8; 20]);

        let mut ctrl = Vec::new();
        ctrl.extend_from_slice(&write_bsdiff_i64(19));
        ctrl.extend_from_slice(&write_bsdiff_i64(11));
        ctrl.extend_from_slice(&write_bsdiff_i64(1));
        ctrl.extend_from_slice(&write_bsdiff_i64(20));
        ctrl.extend_from_slice(&write_bsdiff_i64(0));
        ctrl.extend_from_slice(&write_bsdiff_i64(0));

        let c_ctrl = zcompress(&ctrl);
        let c_diff = zcompress(&diff);
        let c_extra = zcompress(&extra);

        let mut patch = Vec::new();
        patch.extend_from_slice(b"ZBSDIFF1");
        patch.extend_from_slice(&write_bsdiff_i64(c_ctrl.len() as i64));
        patch.extend_from_slice(&write_bsdiff_i64(c_diff.len() as i64));
        patch.extend_from_slice(&write_bsdiff_i64(expected.len() as i64));
        patch.extend_from_slice(&c_ctrl);
        patch.extend_from_slice(&c_diff);
        patch.extend_from_slice(&c_extra);

        let patched = apply_zbsdiff1(old, &patch).unwrap();
        assert_eq!(patched, expected);
    }

    #[test]
    fn blte_encode_decode_roundtrip() {
        let payload: Vec<u8> = (0..600_000).map(|i| (i % 251) as u8).collect();
        let encoded = crate::blte::encode_blte(&payload).unwrap();
        let decoded = decode_blte(&encoded).unwrap();
        assert_eq!(decoded, payload);
    }
}

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use md5::{Digest, Md5};
use std::io::{Read, Write};

use crate::keyring::{Keyring, arc4_xor, salsa20_xor};

#[derive(Debug, Clone)]
pub struct ChunkInfo {
    pub comp_size: usize,
    pub decomp_size: usize,
    pub checksum: [u8; 16],
}

/// Decode a BLTE-encoded buffer into raw bytes (without decryption keys).
pub fn decode_blte(data: &[u8]) -> Result<Vec<u8>> {
    decode_blte_with_keyring(data, None)
}

/// Decode a BLTE-encoded buffer into raw bytes, optionally decrypting `E` chunks using `keyring`.
pub fn decode_blte_with_keyring(data: &[u8], keyring: Option<&Keyring>) -> Result<Vec<u8>> {
    if data.len() < 8 || &data[0..4] != b"BLTE" {
        bail!("invalid BLTE magic");
    }

    let header_size = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;

    if header_size == 0 {
        let mut out = Vec::new();
        decode_chunk(&data[8..], 0, None, keyring, &mut out)?;
        return Ok(out);
    }

    if data.len() < header_size || header_size < 12 {
        bail!(
            "truncated BLTE header (header_size={header_size}, len={})",
            data.len()
        );
    }

    let flags = data[8];
    if flags != 0x0F {
        bail!("unsupported BLTE header flags: 0x{flags:02x}");
    }

    let chunk_count = ((data[9] as usize) << 16) | ((data[10] as usize) << 8) | (data[11] as usize);
    let expected_header_len = 12 + chunk_count * 24;
    if header_size < expected_header_len {
        bail!(
            "BLTE header too small for {chunk_count} chunks (header_size={header_size}, need={expected_header_len})"
        );
    }

    let mut chunks = Vec::with_capacity(chunk_count);
    let mut total_decomp = 0usize;
    let mut off = 12;
    for _ in 0..chunk_count {
        let comp_size =
            u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        let decomp_size =
            u32::from_be_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]])
                as usize;
        let mut checksum = [0u8; 16];
        checksum.copy_from_slice(&data[off + 8..off + 24]);
        total_decomp = total_decomp.saturating_add(decomp_size);
        chunks.push(ChunkInfo {
            comp_size,
            decomp_size,
            checksum,
        });
        off += 24;
    }

    let mut out = Vec::with_capacity(total_decomp);
    let mut pos = header_size;
    for (idx, chunk) in chunks.iter().enumerate() {
        let end = pos
            .checked_add(chunk.comp_size)
            .context("BLTE chunk offset overflow")?;
        if end > data.len() {
            bail!(
                "truncated BLTE chunk {idx}: need bytes {pos}..{end}, total len {}",
                data.len()
            );
        }
        let slice = &data[pos..end];
        pos = end;

        if chunk.checksum != [0u8; 16] {
            let actual: [u8; 16] = Md5::digest(slice).into();
            if actual != chunk.checksum {
                bail!(
                    "BLTE chunk {idx} MD5 mismatch (expected {}, got {})",
                    hex::encode(chunk.checksum),
                    hex::encode(actual)
                );
            }
        }

        decode_chunk(slice, idx, Some(chunk.decomp_size), keyring, &mut out)
            .with_context(|| format!("failed to decode BLTE chunk {idx}"))?;
    }

    Ok(out)
}

fn decode_chunk(
    chunk: &[u8],
    chunk_idx: usize,
    expected_len: Option<usize>,
    keyring: Option<&Keyring>,
    out: &mut Vec<u8>,
) -> Result<()> {
    if chunk.is_empty() {
        bail!("empty BLTE chunk");
    }

    match chunk[0] {
        b'N' => {
            let payload = &chunk[1..];
            if let Some(exp) = expected_len
                && payload.len() != exp
            {
                bail!(
                    "raw BLTE chunk size mismatch (expected {exp}, got {})",
                    payload.len()
                );
            }
            out.extend_from_slice(payload);
            Ok(())
        }
        b'Z' => {
            let start_len = out.len();
            let mut decoder = ZlibDecoder::new(&chunk[1..]);
            decoder
                .read_to_end(out)
                .context("zlib decompression failed")?;
            if let Some(exp) = expected_len
                && out.len() - start_len != exp
            {
                bail!(
                    "zlib BLTE chunk size mismatch (expected {exp}, got {})",
                    out.len() - start_len
                );
            }
            Ok(())
        }
        b'F' => {
            let nested = decode_blte_with_keyring(&chunk[1..], keyring)?;
            out.extend_from_slice(&nested);
            Ok(())
        }
        b'E' => {
            if chunk.len() < 2 {
                bail!("truncated encrypted BLTE chunk");
            }
            let key_name_len = chunk[1] as usize;
            if key_name_len != 8 || chunk.len() < 2 + key_name_len + 1 {
                bail!("unsupported encrypted BLTE key_name_len={key_name_len}");
            }
            let key_name = u64::from_le_bytes(chunk[2..10].try_into().unwrap());
            let iv_len = chunk[10] as usize;
            if (iv_len != 4 && iv_len != 8) || chunk.len() < 11 + iv_len + 1 {
                bail!("unsupported encrypted BLTE iv_len={iv_len}");
            }
            let mut iv = [0u8; 8];
            iv[..iv_len].copy_from_slice(&chunk[11..11 + iv_len]);
            let enc_type = chunk[11 + iv_len];
            let ciphertext = &chunk[12 + iv_len..];

            let key = keyring.and_then(|kr| kr.get(key_name)).ok_or_else(|| {
                anyhow::anyhow!(
                    "encrypted BLTE chunk (missing key {key_name:016X}; pass --keyring <file>)"
                )
            })?;

            // XOR 32-bit little-endian chunk index into first 4 bytes of IV
            let idx_bytes = (chunk_idx as u32).to_le_bytes();
            for i in 0..4 {
                iv[i] ^= idx_bytes[i];
            }

            let decrypted = match enc_type {
                b'S' => salsa20_xor(key, &iv, ciphertext),
                b'A' => arc4_xor(key, ciphertext),
                other => bail!("unsupported BLTE encryption type 0x{other:02x}"),
            };

            decode_chunk(&decrypted, chunk_idx, expected_len, keyring, out)
        }
        mode => bail!(
            "unsupported BLTE compression mode: 0x{mode:02x} ({})",
            mode as char
        ),
    }
}

/// Encode raw bytes into a standard 256 KiB zlib-chunked BLTE blob.
pub fn encode_blte(raw: &[u8]) -> Result<Vec<u8>> {
    const CHUNK_SIZE: usize = 256 * 1024;

    if raw.is_empty() {
        return Ok(b"BLTE\0\0\0\0N".to_vec());
    }

    let chunks: Vec<&[u8]> = raw.chunks(CHUNK_SIZE).collect();
    if chunks.len() > 0x00FF_FFFF {
        bail!("file too large for BLTE chunk count ({})", chunks.len());
    }

    let mut encoded_chunks: Vec<(Vec<u8>, u32, [u8; 16])> = Vec::with_capacity(chunks.len());
    for slice in chunks {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(slice)?;
        let compressed = z.finish()?;

        let mut chunk_buf = Vec::with_capacity(1 + compressed.len());
        if compressed.len() < slice.len() {
            chunk_buf.push(b'Z');
            chunk_buf.extend_from_slice(&compressed);
        } else {
            chunk_buf.push(b'N');
            chunk_buf.extend_from_slice(slice);
        }
        let checksum: [u8; 16] = Md5::digest(&chunk_buf).into();
        encoded_chunks.push((chunk_buf, slice.len() as u32, checksum));
    }

    let header_size = (12 + encoded_chunks.len() * 24) as u32;
    let total_payload: usize = encoded_chunks.iter().map(|(c, _, _)| c.len()).sum();
    let mut out = Vec::with_capacity(header_size as usize + total_payload);
    out.extend_from_slice(b"BLTE");
    out.extend_from_slice(&header_size.to_be_bytes());
    out.push(0x0F);
    let n = encoded_chunks.len();
    out.push(((n >> 16) & 0xFF) as u8);
    out.push(((n >> 8) & 0xFF) as u8);
    out.push((n & 0xFF) as u8);

    for (c, ulen, hash) in &encoded_chunks {
        out.extend_from_slice(&(c.len() as u32).to_be_bytes());
        out.extend_from_slice(&ulen.to_be_bytes());
        out.extend_from_slice(hash);
    }
    for (c, _, _) in encoded_chunks {
        out.extend_from_slice(&c);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    #[test]
    fn decodes_single_chunk_raw_and_zlib() {
        let mut raw = b"BLTE\0\0\0\0Nhello world".to_vec();
        assert_eq!(decode_blte(&raw).unwrap(), b"hello world");

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"compressed payload").unwrap();
        let z = enc.finish().unwrap();

        raw.clear();
        raw.extend_from_slice(b"BLTE\0\0\0\0Z");
        raw.extend_from_slice(&z);
        assert_eq!(decode_blte(&raw).unwrap(), b"compressed payload");
    }

    #[test]
    fn decodes_multi_chunk_with_md5() {
        let mut c1 = vec![b'N'];
        c1.extend_from_slice(b"part1-");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"part2").unwrap();
        let mut c2 = vec![b'Z'];
        c2.extend_from_slice(&enc.finish().unwrap());

        let header_size: u32 = 12 + 2 * 24;
        let mut buf = Vec::new();
        buf.extend_from_slice(b"BLTE");
        buf.extend_from_slice(&header_size.to_be_bytes());
        buf.push(0x0F);
        buf.extend_from_slice(&[0, 0, 2]); // 2 chunks

        for (c, ulen) in [(&c1, 6u32), (&c2, 5u32)] {
            buf.extend_from_slice(&(c.len() as u32).to_be_bytes());
            buf.extend_from_slice(&ulen.to_be_bytes());
            let hash: [u8; 16] = Md5::digest(c).into();
            buf.extend_from_slice(&hash);
        }
        buf.extend_from_slice(&c1);
        buf.extend_from_slice(&c2);

        assert_eq!(decode_blte(&buf).unwrap(), b"part1-part2");
    }

    #[test]
    fn decodes_salsa20_encrypted_blte_chunk_with_chunk_index_iv() {
        let key_name: u64 = 0xE6DE529515D5322E;
        let key = [
            0x1D, 0x58, 0x84, 0x6A, 0x1C, 0x87, 0x1B, 0xA0, 0x8C, 0x2E, 0xCD, 0x7B, 0x32, 0xFA,
            0xCA, 0x41,
        ];
        let mut kr = Keyring::default();
        kr.insert(key_name, key);

        // Chunk 0: plain raw chunk ("prefix-")
        let mut c0 = vec![b'N'];
        c0.extend_from_slice(b"prefix-");

        // Chunk 1: Salsa20-encrypted zlib chunk ("secret payload") with chunk_idx=1 mixed into IV
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"secret payload").unwrap();
        let mut inner = vec![b'Z'];
        inner.extend_from_slice(&enc.finish().unwrap());

        let raw_iv4 = [0x11u8, 0x22, 0x33, 0x44];
        let mut mixed_iv = [0x11u8, 0x22, 0x33, 0x44, 0, 0, 0, 0];
        mixed_iv[0] ^= 1; // chunk_idx = 1 (little-endian)
        let ciphertext = salsa20_xor(&key, &mixed_iv, &inner);

        let mut c1 = vec![b'E', 8];
        c1.extend_from_slice(&key_name.to_le_bytes());
        c1.push(4);
        c1.extend_from_slice(&raw_iv4);
        c1.push(b'S');
        c1.extend_from_slice(&ciphertext);

        let header_size: u32 = 12 + 2 * 24;
        let mut buf = Vec::new();
        buf.extend_from_slice(b"BLTE");
        buf.extend_from_slice(&header_size.to_be_bytes());
        buf.push(0x0F);
        buf.extend_from_slice(&[0, 0, 2]);
        for (c, ulen) in [(&c0, 7u32), (&c1, 14u32)] {
            buf.extend_from_slice(&(c.len() as u32).to_be_bytes());
            buf.extend_from_slice(&ulen.to_be_bytes());
            let hash: [u8; 16] = Md5::digest(c).into();
            buf.extend_from_slice(&hash);
        }
        buf.extend_from_slice(&c0);
        buf.extend_from_slice(&c1);

        // Without keyring -> clear error citing key name
        let err = decode_blte(&buf).unwrap_err().to_string();
        assert!(format!("{err:#}").contains("chunk 1"));

        // With keyring -> full decrypted output
        let decoded = decode_blte_with_keyring(&buf, Some(&kr)).unwrap();
        assert_eq!(decoded, b"prefix-secret payload");
    }
}

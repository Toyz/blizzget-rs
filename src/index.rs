use anyhow::{Result, bail};
use std::collections::HashMap;

use crate::encoding::Key16;

#[derive(Debug, Clone, Copy)]
pub struct ArchiveLocation {
    /// Index into CDN config's `archives` list, or `None` if loose file (`file-index`).
    pub archive_idx: Option<usize>,
    pub offset: u64,
    pub size: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct IndexFooter {
    pub version: u8,
    pub page_size: usize,
    pub offset_bytes: usize,
    pub size_bytes: usize,
    pub ekey_length: usize,
    pub footer_hash_bytes: usize,
    pub element_count: u32,
}

impl IndexFooter {
    pub fn parse(data: &[u8]) -> Result<Self> {
        // Modern TACT index footer (for 8-byte hashes, last 20 bytes after toc_hash):
        // [version: u8][unk: 2][page_size_kb: u8][offset_bytes: u8][size_bytes: u8]
        // [ekey_length: u8][footer_hash_bytes: u8][element_count: u32 LE][footer_hash: footer_hash_bytes]
        if data.len() < 28 {
            bail!("index file too small ({} bytes)", data.len());
        }

        // Standard footer_hash_bytes is 8; try 8 first, then scan plausible values (4..=16).
        for fhb in [8usize, 16, 4] {
            let meta_len = 12 + fhb; // 8 header bytes + 4 element_count + fhb footer_hash
            if data.len() < meta_len + fhb {
                continue;
            }
            let base = data.len() - meta_len;
            let version = data[base];
            let page_size_kb = data[base + 3] as usize;
            let offset_bytes = data[base + 4] as usize;
            let size_bytes = data[base + 5] as usize;
            let ekey_length = data[base + 6] as usize;
            let footer_hash_bytes = data[base + 7] as usize;
            let element_count = u32::from_le_bytes([
                data[base + 8],
                data[base + 9],
                data[base + 10],
                data[base + 11],
            ]);

            if version == 1
                && footer_hash_bytes == fhb
                && (1..=64).contains(&page_size_kb)
                && (ekey_length == 16 || ekey_length == 9)
                && size_bytes == 4
                && matches!(offset_bytes, 0 | 4 | 6)
            {
                return Ok(Self {
                    version,
                    page_size: page_size_kb * 1024,
                    offset_bytes,
                    size_bytes,
                    ekey_length,
                    footer_hash_bytes,
                    element_count,
                });
            }
        }

        bail!("unrecognized CDN index footer format");
    }
}

/// Parse a single CDN `.index` file (either single-archive, `archive-group`, or `file-index`)
/// and insert its entries into `map`.
pub fn parse_cdn_index(
    data: &[u8],
    default_archive_idx: Option<usize>,
    map: &mut HashMap<Key16, ArchiveLocation>,
) -> Result<usize> {
    let footer = IndexFooter::parse(data)?;
    let entry_size = footer.ekey_length + footer.size_bytes + footer.offset_bytes;
    let entries_per_page = footer.page_size / entry_size;
    let total_entries = footer.element_count as usize;
    let page_count = total_entries.div_ceil(entries_per_page);

    if page_count * footer.page_size > data.len() {
        bail!(
            "CDN index truncated: need {} bytes for {} pages, got {}",
            page_count * footer.page_size,
            page_count,
            data.len()
        );
    }

    let mut inserted = 0usize;
    for page_idx in 0..page_count {
        let page = &data[page_idx * footer.page_size..(page_idx + 1) * footer.page_size];
        let mut p = 0;
        while p + entry_size <= page.len() && inserted < total_entries {
            let key_slice = &page[p..p + footer.ekey_length];
            if key_slice.iter().all(|&b| b == 0) {
                break;
            }
            let mut key = [0u8; 16];
            key[..footer.ekey_length].copy_from_slice(key_slice);
            p += footer.ekey_length;

            let size = u32::from_be_bytes([page[p], page[p + 1], page[p + 2], page[p + 3]]);
            p += 4;

            let (archive_idx, offset) = match footer.offset_bytes {
                0 => (None, 0),
                4 => {
                    let off =
                        u32::from_be_bytes([page[p], page[p + 1], page[p + 2], page[p + 3]]) as u64;
                    p += 4;
                    (default_archive_idx, off)
                }
                6 => {
                    let a_idx = u16::from_be_bytes([page[p], page[p + 1]]) as usize;
                    let off =
                        u32::from_be_bytes([page[p + 2], page[p + 3], page[p + 4], page[p + 5]])
                            as u64;
                    p += 6;
                    (Some(a_idx), off)
                }
                other => bail!("unsupported offset_bytes in CDN index: {other}"),
            };

            map.insert(
                key,
                ArchiveLocation {
                    archive_idx,
                    offset,
                    size,
                },
            );
            inserted += 1;
        }
    }

    Ok(inserted)
}

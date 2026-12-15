use anyhow::{Result, bail};
use std::collections::{BTreeMap, HashSet};

use crate::encoding::Key16;

#[derive(Debug, Clone)]
pub struct Tag {
    pub name: String,
    pub tag_type: u16,
    pub mask: Vec<u8>,
}

impl Tag {
    pub fn has_entry(&self, index: usize) -> bool {
        let byte_idx = index / 8;
        let bit = 7 - (index & 7);
        self.mask
            .get(byte_idx)
            .map(|&b| (b & (1 << bit)) != 0)
            .unwrap_or(false)
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DownloadEntry {
    pub ekey: Key16,
    pub file_size: u64,
    pub priority: i8,
}

#[derive(Debug, Clone)]
pub struct DownloadManifest {
    pub version: u8,
    pub entries: Vec<DownloadEntry>,
    pub tags: Vec<Tag>,
}

#[derive(Debug, Clone)]
pub struct InstallEntry {
    pub path: String,
    pub ckey: Key16,
    pub file_size: u32,
}

#[derive(Debug, Clone)]
pub struct InstallManifest {
    pub version: u8,
    pub entries: Vec<InstallEntry>,
    pub tags: Vec<Tag>,
}

fn read_cstr(data: &[u8], pos: &mut usize) -> Result<String> {
    let start = *pos;
    let nul = data[start..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow::anyhow!("unterminated string in manifest"))?;
    let s = String::from_utf8_lossy(&data[start..start + nul]).into_owned();
    *pos = start + nul + 1;
    Ok(s)
}

fn read_u40_be(b: &[u8]) -> u64 {
    ((b[0] as u64) << 32)
        | ((b[1] as u64) << 24)
        | ((b[2] as u64) << 16)
        | ((b[3] as u64) << 8)
        | (b[4] as u64)
}

fn read_tags(
    data: &[u8],
    pos: &mut usize,
    num_tags: usize,
    num_entries: usize,
) -> Result<Vec<Tag>> {
    let mask_size = num_entries.div_ceil(8);
    let mut tags = Vec::with_capacity(num_tags);
    for _ in 0..num_tags {
        let name = read_cstr(data, pos)?;
        if *pos + 2 + mask_size > data.len() {
            bail!("truncated tag '{name}' in manifest");
        }
        let tag_type = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
        *pos += 2;
        let mask = data[*pos..*pos + mask_size].to_vec();
        *pos += mask_size;
        tags.push(Tag {
            name,
            tag_type,
            mask,
        });
    }
    Ok(tags)
}

impl DownloadManifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 11 || &data[0..2] != b"DL" {
            bail!("invalid download manifest magic");
        }
        let version = data[2];
        let ekey_len = data[3] as usize;
        if ekey_len != 16 {
            bail!("unsupported download manifest ekey length: {ekey_len}");
        }
        let has_checksum = data[4] != 0;
        let num_entries = u32::from_be_bytes([data[5], data[6], data[7], data[8]]) as usize;
        let num_tags = u16::from_be_bytes([data[9], data[10]]) as usize;

        let mut pos = 11;
        let mut flag_bytes = 0usize;
        if version >= 2 {
            if pos >= data.len() {
                bail!("truncated DL v2 header");
            }
            flag_bytes = data[pos] as usize;
            pos += 1;
            if version >= 3 {
                if pos + 4 > data.len() {
                    bail!("truncated DL v3 header");
                }
                pos += 4; // base_priority + reserved[3]
            }
        }

        let entry_size = ekey_len + 5 + 1 + if has_checksum { 4 } else { 0 } + flag_bytes;
        if pos + num_entries * entry_size > data.len() {
            bail!("truncated download manifest entries");
        }

        let mut entries = Vec::with_capacity(num_entries);
        for _ in 0..num_entries {
            let mut ekey = [0u8; 16];
            ekey.copy_from_slice(&data[pos..pos + 16]);
            let file_size = read_u40_be(&data[pos + 16..pos + 21]);
            let priority = data[pos + 21] as i8;
            pos += entry_size;
            entries.push(DownloadEntry {
                ekey,
                file_size,
                priority,
            });
        }

        let tags = read_tags(data, &mut pos, num_tags, num_entries)?;
        Ok(Self {
            version,
            entries,
            tags,
        })
    }
}

impl InstallManifest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 10 || &data[0..2] != b"IN" {
            bail!("invalid install manifest magic");
        }
        let version = data[2];
        let hash_size = data[3] as usize;
        if hash_size != 16 {
            bail!("unsupported install manifest hash size: {hash_size}");
        }
        let num_tags = u16::from_be_bytes([data[4], data[5]]) as usize;
        let num_entries = u32::from_be_bytes([data[6], data[7], data[8], data[9]]) as usize;

        let mut pos = 10;
        let tags = read_tags(data, &mut pos, num_tags, num_entries)?;

        let mut entries = Vec::with_capacity(num_entries);
        for _ in 0..num_entries {
            let raw_path = read_cstr(data, &mut pos)?;
            if pos + 20 > data.len() {
                bail!("truncated install entry '{raw_path}'");
            }
            let mut ckey = [0u8; 16];
            ckey.copy_from_slice(&data[pos..pos + 16]);
            pos += 16;
            let file_size =
                u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            let path = raw_path.replace('\\', "/");
            entries.push(InstallEntry {
                path,
                ckey,
                file_size,
            });
        }

        Ok(Self {
            version,
            entries,
            tags,
        })
    }
}

/// Evaluate which entry indices match the selected tag filter.
/// - If `selected_tags` is empty, all entries match.
/// - Otherwise, tags are grouped by `tag_type`: an entry matches if, for every tag_type
///   present in `selected_tags`, it matches AT LEAST ONE selected tag of that type (standard TACT logic).
pub fn evaluate_tag_filter(
    tags: &[Tag],
    num_entries: usize,
    selected_tags: &[String],
) -> Vec<bool> {
    if selected_tags.is_empty() {
        return vec![true; num_entries];
    }

    let wanted: HashSet<String> = selected_tags
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if wanted.is_empty() {
        return vec![true; num_entries];
    }

    let mut by_type: BTreeMap<u16, Vec<&Tag>> = BTreeMap::new();
    for tag in tags {
        if wanted.contains(&tag.name.to_ascii_lowercase()) {
            by_type.entry(tag.tag_type).or_default().push(tag);
        }
    }

    if by_type.is_empty() {
        return vec![true; num_entries];
    }

    (0..num_entries)
        .map(|idx| {
            by_type
                .values()
                .all(|group| group.iter().any(|t| t.has_entry(idx)))
        })
        .collect()
}

pub fn group_tags_by_type(tags: &[Tag]) -> BTreeMap<u16, Vec<String>> {
    let mut grouped: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    for t in tags {
        grouped.entry(t.tag_type).or_default().push(t.name.clone());
    }
    grouped
}

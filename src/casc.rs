use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::blte::decode_blte_with_keyring;
use crate::encoding::{EncodingTable, Key16};
use crate::keyring::Keyring;
use crate::ngdp::{parse_bpsv, parse_kv_config};

const MAX_DATA_FILE_SIZE: u64 = 0x4000_0000; // 1 GiB per data.NNN segment

/// Bob Jenkins lookup3 `hashlittle` (exact match for CASC .idx checksums).
pub fn hashlittle(data: &[u8], initval: u32) -> u32 {
    let mut a: u32 = 0xdead_beefu32
        .wrapping_add(data.len() as u32)
        .wrapping_add(initval);
    let mut b = a;
    let mut c = a;

    let mut i = 0;
    let mut len = data.len();

    while len > 12 {
        a = a.wrapping_add(u32::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
        ]));
        b = b.wrapping_add(u32::from_le_bytes([
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]));
        c = c.wrapping_add(u32::from_le_bytes([
            data[i + 8],
            data[i + 9],
            data[i + 10],
            data[i + 11],
        ]));

        a = a.wrapping_sub(c);
        a ^= c.rotate_left(4);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a);
        b ^= a.rotate_left(6);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b);
        c ^= b.rotate_left(8);
        b = b.wrapping_add(a);
        a = a.wrapping_sub(c);
        a ^= c.rotate_left(16);
        c = c.wrapping_add(b);
        b = b.wrapping_sub(a);
        b ^= a.rotate_left(19);
        a = a.wrapping_add(c);
        c = c.wrapping_sub(b);
        c ^= b.rotate_left(4);
        b = b.wrapping_add(a);

        len -= 12;
        i += 12;
    }

    let rem = &data[i..];
    if !rem.is_empty() {
        let mut tail = [0u8; 12];
        tail[..rem.len()].copy_from_slice(rem);
        a = a.wrapping_add(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        b = b.wrapping_add(u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]));
        c = c.wrapping_add(u32::from_le_bytes([tail[8], tail[9], tail[10], tail[11]]));

        c ^= b;
        c = c.wrapping_sub(b.rotate_left(14));
        a ^= c;
        a = a.wrapping_sub(c.rotate_left(11));
        b ^= a;
        b = b.wrapping_sub(a.rotate_left(25));
        c ^= b;
        c = c.wrapping_sub(b.rotate_left(16));
        a ^= c;
        a = a.wrapping_sub(c.rotate_left(4));
        b ^= a;
        b = b.wrapping_sub(a.rotate_left(14));
        c ^= b;
        c = c.wrapping_sub(b.rotate_left(24));
    }

    c
}

/// Compute the CASC bucket index (0..16) for a 9-byte EKey prefix.
pub fn casc_bucket(key: &Key16) -> usize {
    let mut x = 0u8;
    for &b in &key[..9] {
        x ^= b;
    }
    ((x & 0x0F) ^ (x >> 4)) as usize
}

#[derive(Clone)]
struct LocalIndexEntry {
    key: [u8; 9],
    archive_idx: u16,
    offset: u32,
    size: u32,
}

pub struct CascWriter {
    casc_root: PathBuf,
    data_file: Option<File>,
    data_idx: u16,
    data_offset: u64,
    buckets: [Vec<LocalIndexEntry>; 16],
}

impl CascWriter {
    pub fn new(output_dir: &Path, data_dir: &str) -> Result<Self> {
        let casc_root = output_dir.join(data_dir);
        fs::create_dir_all(casc_root.join("config"))?;
        fs::create_dir_all(casc_root.join("data"))?;
        fs::create_dir_all(casc_root.join("indices"))?;

        Ok(Self {
            casc_root,
            data_file: None,
            data_idx: 0,
            data_offset: 0,
            buckets: std::array::from_fn(|_| Vec::new()),
        })
    }

    pub fn write_config(&self, hash: &str, bytes: &[u8]) -> Result<()> {
        if hash.len() < 4 {
            return Ok(());
        }
        let dir = self
            .casc_root
            .join("config")
            .join(&hash[0..2])
            .join(&hash[2..4]);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(hash), bytes)?;
        Ok(())
    }

    pub fn write_cdn_index(&self, hash: &str, bytes: &[u8]) -> Result<()> {
        let path = self.casc_root.join("indices").join(format!("{hash}.index"));
        fs::write(path, bytes)?;
        Ok(())
    }

    /// Append a BLTE-encoded blob to `data.NNN` and record its entry in the corresponding `.idx` bucket.
    pub fn add_blte_blob(&mut self, ekey: &Key16, blte_bytes: &[u8]) -> Result<()> {
        let entry_size = 30u64 + blte_bytes.len() as u64;
        if self.data_file.is_none() || self.data_offset + entry_size > MAX_DATA_FILE_SIZE {
            let file_idx = if self.data_file.is_some() {
                self.data_idx + 1
            } else {
                0
            };
            let path = self
                .casc_root
                .join("data")
                .join(format!("data.{file_idx:03}"));
            let f = File::create(&path)
                .with_context(|| format!("failed to create CASC data file {}", path.display()))?;
            self.data_file = Some(f);
            self.data_idx = file_idx;
            self.data_offset = 0;
        }

        let offset = self.data_offset as u32;
        let f = self.data_file.as_mut().unwrap();

        // 30-byte CASC local record header:
        // reversed 16-byte EKey, u32 LE total size (30 + blob), u16 flags(0), u32 checksumA(0), u32 checksumB(0)
        let mut header = [0u8; 30];
        for i in 0..16 {
            header[i] = ekey[15 - i];
        }
        let total_size = (30 + blte_bytes.len()) as u32;
        header[16..20].copy_from_slice(&total_size.to_le_bytes());

        f.write_all(&header)?;
        f.write_all(blte_bytes)?;
        self.data_offset += entry_size;

        let mut key9 = [0u8; 9];
        key9.copy_from_slice(&ekey[..9]);
        let bucket = casc_bucket(ekey);
        self.buckets[bucket].push(LocalIndexEntry {
            key: key9,
            archive_idx: self.data_idx,
            offset,
            size: total_size,
        });

        Ok(())
    }

    /// Flush all 16 CASC `.idx` files (`0000000001.idx` .. `0f00000001.idx`).
    pub fn finish(&mut self) -> Result<()> {
        if let Some(f) = self.data_file.as_mut() {
            f.flush()?;
        }

        for (bucket_idx, entries) in self.buckets.iter_mut().enumerate() {
            entries.sort_by_key(|a| a.key);

            // IndexHeader (16 bytes):
            // version: u16 LE (7), keyIndex: u8, extraBytes: u8 (0),
            // sizeBytes: u8 (4), offsBytes: u8 (5), keyBytes: u8 (9), segmentBits: u8 (30),
            // maxOffset: u64 BE (0x4000_0000)
            let mut hdr = [0u8; 16];
            hdr[0..2].copy_from_slice(&7u16.to_le_bytes());
            hdr[2] = bucket_idx as u8;
            hdr[3] = 0;
            hdr[4] = 4;
            hdr[5] = 5;
            hdr[6] = 9;
            hdr[7] = 30;
            hdr[8..16].copy_from_slice(&MAX_DATA_FILE_SIZE.to_be_bytes());

            let hdr_hash = hashlittle(&hdr, 0);

            let mut entries_buf = Vec::with_capacity(entries.len() * 18);
            let mut block_hash = 0u32;
            for e in entries.iter() {
                let mut rec = [0u8; 18];
                rec[0..9].copy_from_slice(&e.key);
                // 5-byte encoded position: top 10 bits = archive_idx, bottom 30 bits = offset (BE)
                let combined: u64 =
                    ((e.archive_idx as u64) << 30) | (e.offset as u64 & 0x3FFF_FFFF);
                let pos_bytes = combined.to_be_bytes();
                rec[9..14].copy_from_slice(&pos_bytes[3..8]);
                rec[14..18].copy_from_slice(&e.size.to_le_bytes());
                block_hash = hashlittle(&rec, block_hash);
                entries_buf.extend_from_slice(&rec);
            }

            let idx_path = self
                .casc_root
                .join("data")
                .join(format!("{bucket_idx:02x}00000001.idx"));
            let mut f = File::create(&idx_path)?;
            f.write_all(&16u32.to_le_bytes())?;
            f.write_all(&hdr_hash.to_le_bytes())?;
            f.write_all(&hdr)?;
            f.write_all(&[0u8; 8])?; // padding
            f.write_all(&(entries_buf.len() as u32).to_le_bytes())?;
            f.write_all(&block_hash.to_le_bytes())?;
            f.write_all(&entries_buf)?;
            f.flush()?;
        }

        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn write_build_info(
    output_dir: &Path,
    branch: &str,
    build_key: &str,
    cdn_key: &str,
    install_key: &str,
    install_size: u64,
    cdn_path: &str,
    cdn_hosts: &[String],
    tags: &str,
    version: &str,
    keyring: &str,
    product: &str,
) -> Result<()> {
    let header = "Branch!STRING:0|Active!DEC:1|Build Key!HEX:16|CDN Key!HEX:16|Install Key!HEX:16|IM Size!DEC:4|CDN Path!STRING:0|CDN Hosts!STRING:0|CDN Servers!STRING:0|Tags!STRING:0|Armadillo!STRING:0|Last Activated!STRING:0|Version!STRING:0|KeyRing!HEX:16|Product!STRING:0";
    let hosts_str = cdn_hosts.join(" ");
    let servers_str = cdn_hosts
        .iter()
        .map(|h| format!("http://{h}/?maxhosts=4"))
        .collect::<Vec<_>>()
        .join(" ");
    let row = format!(
        "{branch}|1|{build_key}|{cdn_key}|{install_key}|{install_size}|{cdn_path}|{hosts_str}|{servers_str}|{tags}|||{version}|{keyring}|{product}"
    );
    fs::write(output_dir.join(".build.info"), format!("{header}\n{row}\n"))?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct LocalBlobLoc {
    archive_idx: u16,
    offset: u64,
    size: u32,
}

/// Read-only view of an existing local CASC installation (for reusing unchanged blobs and reading base files for delta patching).
pub struct LocalCascReader {
    casc_root: PathBuf,
    data_dir: PathBuf,
    ekey9_map: HashMap<[u8; 9], LocalBlobLoc>,
    old_encoding: Option<EncodingTable>,
}

impl LocalCascReader {
    /// Attempt to open an existing local CASC store under `base_dir` (checks `preferred_data_dir`, `data/casc`, and `Data`).
    pub fn open(
        base_dir: &Path,
        preferred_data_dir: &str,
        keyring: Option<&Keyring>,
    ) -> Result<Option<Self>> {
        let candidates = [
            base_dir.join(preferred_data_dir),
            base_dir.join("data/casc"),
            base_dir.join("Data"),
        ];

        let casc_root = match candidates.into_iter().find(|p| p.join("data").is_dir()) {
            Some(p) => p,
            None => return Ok(None),
        };
        let data_dir = casc_root.join("data");

        // For each bucket (00..0f), pick the highest-numbered `.idx` file.
        let mut latest_idx: HashMap<u8, (u32, PathBuf)> = HashMap::new();
        for entry in fs::read_dir(&data_dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if !name.ends_with(".idx") || name.len() != 14 {
                continue;
            }
            let Ok(bucket) = u8::from_str_radix(&name[0..2], 16) else {
                continue;
            };
            let Ok(ver) = u32::from_str_radix(&name[2..10], 16) else {
                continue;
            };
            let replace = latest_idx
                .get(&bucket)
                .map(|(cur_ver, _)| ver > *cur_ver)
                .unwrap_or(true);
            if replace {
                latest_idx.insert(bucket, (ver, entry.path()));
            }
        }

        let mut ekey9_map = HashMap::new();
        for (_bucket, (_ver, path)) in latest_idx {
            let bytes = fs::read(&path)?;
            if bytes.len() < 40 {
                continue;
            }
            let hdr_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
            if hdr_len < 16 || 8 + hdr_len + 16 > bytes.len() {
                continue;
            }
            let hdr = &bytes[8..8 + hdr_len];
            let size_bytes = hdr[4] as usize;
            let offs_bytes = hdr[5] as usize;
            let key_bytes = hdr[6] as usize;
            let seg_bits = hdr[7] as u32;
            if size_bytes != 4
                || offs_bytes != 5
                || key_bytes != 9
                || seg_bits == 0
                || seg_bits >= 40
            {
                continue;
            }

            // Entry block starts at 8 + hdr_len + 8 (padding), preceded by (block_size: u32 LE, block_hash: u32 LE)
            let block_hdr_pos = (8 + hdr_len + 7) & !7; // 8-byte aligned; matches 8+16+8 = 32
            let mut pos = block_hdr_pos;
            // Skip zero padding if present (standard CASC has 8 bytes of padding after the 24-byte header+prefix)
            if pos == 24 {
                pos = 32;
            }
            if pos + 8 > bytes.len() {
                continue;
            }
            let block_size =
                u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                    as usize;
            pos += 8;
            let end = (pos + block_size).min(bytes.len());
            let entry_len = key_bytes + offs_bytes + size_bytes; // 18
            let off_mask = (1u64 << seg_bits) - 1;

            while pos + entry_len <= end {
                let mut key9 = [0u8; 9];
                key9.copy_from_slice(&bytes[pos..pos + 9]);
                let combined = ((bytes[pos + 9] as u64) << 32)
                    | ((bytes[pos + 10] as u64) << 24)
                    | ((bytes[pos + 11] as u64) << 16)
                    | ((bytes[pos + 12] as u64) << 8)
                    | (bytes[pos + 13] as u64);
                let archive_idx = (combined >> seg_bits) as u16;
                let offset = combined & off_mask;
                let size = u32::from_le_bytes([
                    bytes[pos + 14],
                    bytes[pos + 15],
                    bytes[pos + 16],
                    bytes[pos + 17],
                ]);
                if size > 30 {
                    ekey9_map.insert(
                        key9,
                        LocalBlobLoc {
                            archive_idx,
                            offset,
                            size,
                        },
                    );
                }
                pos += entry_len;
            }
        }

        let mut reader = Self {
            casc_root: casc_root.clone(),
            data_dir,
            ekey9_map,
            old_encoding: None,
        };

        // Try loading the old encoding table via `.build.info` -> `config/XX/YY/<BuildKey>`
        if let Ok(info_text) = fs::read_to_string(base_dir.join(".build.info")) {
            let rows = parse_bpsv(&info_text);
            if let Some(build_key) = rows
                .iter()
                .find(|r| r.get("Active").map(|v| v == "1").unwrap_or(false))
                .or_else(|| rows.first())
                .and_then(|r| r.get("Build Key"))
                && build_key.len() >= 4
            {
                let bc_path = casc_root
                    .join("config")
                    .join(&build_key[0..2])
                    .join(&build_key[2..4])
                    .join(build_key);
                if let Ok(bc_text) = fs::read_to_string(bc_path) {
                    let bc = parse_kv_config(&bc_text);
                    if let Some(enc_val) = bc.get("encoding") {
                        let enc_ekey_hex = enc_val
                            .split_whitespace()
                            .nth(1)
                            .or_else(|| enc_val.split_whitespace().next())
                            .unwrap_or("");
                        if let Ok(ek_bytes) = hex::decode(enc_ekey_hex)
                            && ek_bytes.len() == 16
                        {
                            let mut ek = [0u8; 16];
                            ek.copy_from_slice(&ek_bytes);
                            if let Ok(Some(enc_blte)) = reader.read_blte_by_ekey(&ek)
                                && let Ok(enc_dec) = decode_blte_with_keyring(&enc_blte, keyring)
                                && let Ok(table) = EncodingTable::parse(&enc_dec)
                            {
                                reader.old_encoding = Some(table);
                            }
                        }
                    }
                }
            }
        }

        Ok(Some(reader))
    }

    pub fn entry_count(&self) -> usize {
        self.ekey9_map.len()
    }

    pub fn has_old_encoding(&self) -> bool {
        self.old_encoding.is_some()
    }

    pub fn read_cached_cdn_index(&self, hash: &str) -> Option<Vec<u8>> {
        fs::read(self.casc_root.join("indices").join(format!("{hash}.index"))).ok()
    }

    /// Read raw BLTE blob from local `data.NNN` (stripping the 30-byte CASC local record header).
    pub fn read_blte_by_ekey(&self, ekey: &Key16) -> Result<Option<Vec<u8>>> {
        let mut key9 = [0u8; 9];
        key9.copy_from_slice(&ekey[..9]);
        let Some(&loc) = self.ekey9_map.get(&key9) else {
            return Ok(None);
        };

        let path = self.data_dir.join(format!("data.{:03}", loc.archive_idx));
        let mut f = File::open(&path)
            .with_context(|| format!("failed to open local CASC segment {}", path.display()))?;
        f.seek(SeekFrom::Start(loc.offset))?;

        let mut hdr = [0u8; 30];
        f.read_exact(&mut hdr)?;
        // Verify full 16-byte reversed EKey matches so 9-byte collisions can never silently return wrong data.
        for i in 0..16 {
            if hdr[i] != ekey[15 - i] {
                return Ok(None);
            }
        }

        let payload_len = (loc.size - 30) as usize;
        let mut buf = vec![0u8; payload_len];
        f.read_exact(&mut buf)?;
        Ok(Some(buf))
    }

    /// Read and BLTE-decode an old file by its Content Key (CKey) using the old build's encoding table.
    pub fn read_decoded_by_ckey(
        &self,
        ckey: &Key16,
        keyring: Option<&Keyring>,
    ) -> Result<Option<Vec<u8>>> {
        let Some(enc) = &self.old_encoding else {
            return Ok(None);
        };
        let Some(entry) = enc.get_ckey(ckey) else {
            return Ok(None);
        };
        for ek in &entry.ekeys {
            if let Some(blte) = self.read_blte_by_ekey(ek)? {
                return Ok(Some(decode_blte_with_keyring(&blte, keyring)?));
            }
        }
        Ok(None)
    }

    pub fn has_ckey(&self, ckey: &Key16) -> bool {
        self.old_encoding
            .as_ref()
            .and_then(|enc| enc.get_ckey(ckey))
            .map(|entry| {
                entry.ekeys.iter().any(|ek| {
                    let mut k9 = [0u8; 9];
                    k9.copy_from_slice(&ek[..9]);
                    self.ekey9_map.contains_key(&k9)
                })
            })
            .unwrap_or(false)
    }
}

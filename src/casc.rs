use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::encoding::Key16;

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
        a = a.wrapping_add(u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]));
        b = b.wrapping_add(u32::from_le_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]));
        c = c.wrapping_add(u32::from_le_bytes([data[i + 8], data[i + 9], data[i + 10], data[i + 11]]));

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
        let dir = self.casc_root.join("config").join(&hash[0..2]).join(&hash[2..4]);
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
            let path = self.casc_root.join("data").join(format!("data.{file_idx:03}"));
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
            entries.sort_by(|a, b| a.key.cmp(&b.key));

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
                let combined: u64 = ((e.archive_idx as u64) << 30) | (e.offset as u64 & 0x3FFF_FFFF);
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

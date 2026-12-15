use anyhow::{Result, bail};
use md5::{Digest, Md5};
use std::collections::HashMap;

pub type Key16 = [u8; 16];

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CKeyEntry {
    pub file_size: u64,
    pub ekeys: Vec<Key16>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct EKeyEntry {
    pub espec_index: u32,
    pub encoded_size: u64,
}

#[derive(Debug)]
pub struct EncodingTable {
    pub especs: Vec<String>,
    pub ckey_map: HashMap<Key16, CKeyEntry>,
    pub ekey_map: HashMap<Key16, EKeyEntry>,
}

fn read_u40_be(b: &[u8]) -> u64 {
    ((b[0] as u64) << 32)
        | ((b[1] as u64) << 24)
        | ((b[2] as u64) << 16)
        | ((b[3] as u64) << 8)
        | (b[4] as u64)
}

impl EncodingTable {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 22 || &data[0..2] != b"EN" {
            bail!("invalid encoding file magic");
        }
        let version = data[2];
        if version != 1 {
            bail!("unsupported encoding file version: {version}");
        }
        let ckey_size = data[3] as usize;
        let ekey_size = data[4] as usize;
        if ckey_size != 16 || ekey_size != 16 {
            bail!("unsupported encoding hash sizes: ckey={ckey_size}, ekey={ekey_size}");
        }

        let ckey_page_size = (u16::from_be_bytes([data[5], data[6]]) as usize) * 1024;
        let ekey_page_size = (u16::from_be_bytes([data[7], data[8]]) as usize) * 1024;
        let ckey_page_count = u32::from_be_bytes([data[9], data[10], data[11], data[12]]) as usize;
        let ekey_page_count = u32::from_be_bytes([data[13], data[14], data[15], data[16]]) as usize;
        let _unk = data[17];
        let espec_size = u32::from_be_bytes([data[18], data[19], data[20], data[21]]) as usize;

        let mut pos = 22;
        if pos + espec_size > data.len() {
            bail!("truncated encoding ESpec block");
        }
        let espec_bytes = &data[pos..pos + espec_size];
        let especs: Vec<String> = espec_bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        pos += espec_size;

        // CKey index table (each entry: ckey_size first_key + 16-byte page MD5)
        let ckey_index_size = ckey_page_count * (ckey_size + 16);
        let ckey_pages_size = ckey_page_count * ckey_page_size;
        if pos + ckey_index_size + ckey_pages_size > data.len() {
            bail!("truncated encoding CKey section");
        }
        let ckey_index = &data[pos..pos + ckey_index_size];
        pos += ckey_index_size;
        let ckey_pages = &data[pos..pos + ckey_pages_size];
        pos += ckey_pages_size;

        let mut ckey_map = HashMap::new();
        for i in 0..ckey_page_count {
            let expected_md5 = &ckey_index[i * 32 + 16..i * 32 + 32];
            let page = &ckey_pages[i * ckey_page_size..(i + 1) * ckey_page_size];
            let actual_md5: [u8; 16] = Md5::digest(page).into();
            if actual_md5 != expected_md5 {
                bail!("encoding CKey page {i} MD5 mismatch");
            }

            let mut p = 0;
            while p + 6 + ckey_size <= page.len() {
                let key_count = page[p] as usize;
                if key_count == 0 {
                    break;
                }
                let file_size = read_u40_be(&page[p + 1..p + 6]);
                let mut ckey = [0u8; 16];
                ckey.copy_from_slice(&page[p + 6..p + 22]);
                p += 22;
                let mut ekeys = Vec::with_capacity(key_count);
                for _ in 0..key_count {
                    if p + 16 > page.len() {
                        break;
                    }
                    let mut ekey = [0u8; 16];
                    ekey.copy_from_slice(&page[p..p + 16]);
                    ekeys.push(ekey);
                    p += 16;
                }
                ckey_map.insert(ckey, CKeyEntry { file_size, ekeys });
            }
        }

        // EKey index table (each entry: ekey_size first_key + 16-byte page MD5)
        let ekey_index_size = ekey_page_count * (ekey_size + 16);
        let ekey_pages_size = ekey_page_count * ekey_page_size;
        if pos + ekey_index_size + ekey_pages_size > data.len() {
            bail!("truncated encoding EKey section");
        }
        let ekey_index = &data[pos..pos + ekey_index_size];
        pos += ekey_index_size;
        let ekey_pages = &data[pos..pos + ekey_pages_size];

        let mut ekey_map = HashMap::new();
        for i in 0..ekey_page_count {
            let expected_md5 = &ekey_index[i * 32 + 16..i * 32 + 32];
            let page = &ekey_pages[i * ekey_page_size..(i + 1) * ekey_page_size];
            let actual_md5: [u8; 16] = Md5::digest(page).into();
            if actual_md5 != expected_md5 {
                bail!("encoding EKey page {i} MD5 mismatch");
            }

            let mut p = 0;
            while p + 25 <= page.len() {
                let mut ekey = [0u8; 16];
                ekey.copy_from_slice(&page[p..p + 16]);
                let espec_index =
                    u32::from_be_bytes([page[p + 16], page[p + 17], page[p + 18], page[p + 19]]);
                let encoded_size = read_u40_be(&page[p + 20..p + 25]);
                if espec_index == u32::MAX || ekey == [0u8; 16] {
                    break;
                }
                ekey_map.insert(
                    ekey,
                    EKeyEntry {
                        espec_index,
                        encoded_size,
                    },
                );
                p += 25;
            }
        }

        Ok(Self {
            especs,
            ckey_map,
            ekey_map,
        })
    }

    pub fn get_ckey(&self, ckey: &Key16) -> Option<&CKeyEntry> {
        self.ckey_map.get(ckey)
    }

    pub fn get_ekey(&self, ekey: &Key16) -> Option<&EKeyEntry> {
        self.ekey_map.get(ekey)
    }
}

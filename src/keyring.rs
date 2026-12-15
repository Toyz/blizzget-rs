use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// In-memory TACT encryption keyring mapping 64-bit key names to 16-byte Salsa20 keys.
#[derive(Debug, Default, Clone)]
pub struct Keyring {
    keys: HashMap<u64, [u8; 16]>,
}

impl Keyring {
    /// Load keys from a text file supporting `key_name:hex_key`, `key_name hex_key`,
    /// `key_name,hex_key`, and `key_name=hex_key` lines (ignoring `#`/`//` comments and blank lines).
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read keyring file {}", path.display()))?;
        Self::from_str(&text)
    }

    pub fn from_str(text: &str) -> Result<Self> {
        let mut keys = HashMap::new();
        for (line_no, raw_line) in text.lines().enumerate() {
            let line = raw_line
                .split('#')
                .next()
                .unwrap_or("")
                .split("//")
                .next()
                .unwrap_or("")
                .trim();
            if line.is_empty() {
                continue;
            }

            let parts: Vec<&str> = line
                .split(|c: char| c == ':' || c == ',' || c == '=' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .collect();

            if parts.len() < 2 {
                // wow.tools tactkeys exports terminate with a lone "0" line
                if parts.len() == 1 && parts[0] == "0" {
                    break;
                }
                continue;
            }

            let name_str = parts[0]
                .strip_prefix("key-")
                .or_else(|| parts[0].strip_prefix("KEY-"))
                .or_else(|| parts[0].strip_prefix("0x"))
                .or_else(|| parts[0].strip_prefix("0X"))
                .unwrap_or(parts[0]);
            let key_str = parts[1]
                .strip_prefix("0x")
                .or_else(|| parts[1].strip_prefix("0X"))
                .unwrap_or(parts[1]);

            let key_name = u64::from_str_radix(name_str, 16).with_context(|| {
                format!("invalid key_name '{}' on line {}", parts[0], line_no + 1)
            })?;
            if key_name == 0 {
                continue;
            }

            let key_bytes = hex::decode(key_str).with_context(|| {
                format!("invalid hex key '{}' on line {}", parts[1], line_no + 1)
            })?;
            if key_bytes.len() != 16 {
                bail!(
                    "expected 16-byte (32 hex char) key on line {}, got {} bytes",
                    line_no + 1,
                    key_bytes.len()
                );
            }
            let mut key = [0u8; 16];
            key.copy_from_slice(&key_bytes);
            keys.insert(key_name, key);
        }

        Ok(Self { keys })
    }

    #[cfg(test)]
    pub fn insert(&mut self, key_name: u64, key: [u8; 16]) {
        self.keys.insert(key_name, key);
    }

    pub fn merge_from_str(&mut self, text: &str) -> Result<usize> {
        let parsed = Self::from_str(text)?;
        let count = parsed.keys.len();
        self.keys.extend(parsed.keys);
        Ok(count)
    }

    pub fn merge_from_file(&mut self, path: &Path) -> Result<usize> {
        let parsed = Self::from_file(path)?;
        let count = parsed.keys.len();
        self.keys.extend(parsed.keys);
        Ok(count)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Look up a 16-byte key by canonical `u64` key name, falling back to byte-swapped order
    /// in case the keyfile listed raw little-endian bytes.
    pub fn get(&self, key_name: u64) -> Option<&[u8; 16]> {
        self.keys
            .get(&key_name)
            .or_else(|| self.keys.get(&key_name.swap_bytes()))
    }
}

/// Standard 20-round Salsa20 stream cipher (16-byte key, 8-byte IV), matching Blizzard BLTE/CascLib.
pub fn salsa20_xor(key: &[u8; 16], iv: &[u8; 8], input: &[u8]) -> Vec<u8> {
    const CONST16: &[u8; 16] = b"expand 16-byte k";

    let mut state = [0u32; 16];
    state[0] = u32::from_le_bytes(CONST16[0..4].try_into().unwrap());
    state[1] = u32::from_le_bytes(key[0..4].try_into().unwrap());
    state[2] = u32::from_le_bytes(key[4..8].try_into().unwrap());
    state[3] = u32::from_le_bytes(key[8..12].try_into().unwrap());
    state[4] = u32::from_le_bytes(key[12..16].try_into().unwrap());
    state[5] = u32::from_le_bytes(CONST16[4..8].try_into().unwrap());
    state[6] = u32::from_le_bytes(iv[0..4].try_into().unwrap());
    state[7] = u32::from_le_bytes(iv[4..8].try_into().unwrap());
    state[8] = 0;
    state[9] = 0;
    state[10] = u32::from_le_bytes(CONST16[8..12].try_into().unwrap());
    state[11] = state[1];
    state[12] = state[2];
    state[13] = state[3];
    state[14] = state[4];
    state[15] = u32::from_le_bytes(CONST16[12..16].try_into().unwrap());

    let mut out = Vec::with_capacity(input.len());
    for chunk in input.chunks(64) {
        let mut x = state;
        for _ in 0..10 {
            // Column round
            x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
            x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
            x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
            x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);

            x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
            x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
            x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
            x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);

            x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
            x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
            x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
            x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);

            x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
            x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
            x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
            x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);

            // Row round
            x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
            x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
            x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
            x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);

            x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
            x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
            x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
            x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);

            x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
            x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
            x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
            x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);

            x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
            x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
            x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
            x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
        }

        let mut keystream = [0u8; 64];
        for i in 0..16 {
            let word = x[i].wrapping_add(state[i]).to_le_bytes();
            keystream[i * 4..i * 4 + 4].copy_from_slice(&word);
        }

        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }

        state[8] = state[8].wrapping_add(1);
        if state[8] == 0 {
            state[9] = state[9].wrapping_add(1);
        }
    }

    out
}

/// Legacy ARC4 (RC4) stream cipher for BLTE `'A'` encrypted chunks.
pub fn arc4_xor(key: &[u8], input: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }

    let mut out = Vec::with_capacity(input.len());
    let mut i: u8 = 0;
    let mut j: u8 = 0;
    for &b in input {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        let k = s[s[i as usize].wrapping_add(s[j as usize]) as usize];
        out.push(b ^ k);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_keyfile_formats() {
        let sample = "\
# comment
key-1b3e4e1ecfb25877 = 3de60d37c664723595f27c5cdbf08bfa
E6DE529515D5322E:1D58846A1C871BA08C2ECD7B32FACA41
0xE6F58B08B45D7A12 18F34DA5A691F6AAF1F9A705B656E01F // trailing comment
E7357F7B88B8338D,9BAC5D219CE71984CBD6BE98E72AB83C
0
";
        let kr = Keyring::from_str(sample).unwrap();
        assert_eq!(kr.len(), 4);
        assert_eq!(
            kr.get(0x1b3e4e1ecfb25877).unwrap()[0..4],
            [0x3d, 0xe6, 0x0d, 0x37]
        );
        assert_eq!(
            kr.get(0xE6DE529515D5322E).unwrap()[0..4],
            [0x1D, 0x58, 0x84, 0x6A]
        );
        assert_eq!(
            kr.get(0xE6F58B08B45D7A12).unwrap()[0..4],
            [0x18, 0xF3, 0x4D, 0xA5]
        );
        assert_eq!(
            kr.get(0xE7357F7B88B8338D).unwrap()[0..4],
            [0x9B, 0xAC, 0x5D, 0x21]
        );
    }

    #[test]
    fn salsa20_is_symmetric_across_multi_block_payload() {
        let key = [
            0x1D, 0x58, 0x84, 0x6A, 0x1C, 0x87, 0x1B, 0xA0, 0x8C, 0x2E, 0xCD, 0x7B, 0x32, 0xFA,
            0xCA, 0x41,
        ];
        let iv = [1, 2, 3, 4, 0, 0, 0, 0];
        let msg: Vec<u8> = (0..300).map(|i| (i * 7 % 256) as u8).collect();
        let ct = salsa20_xor(&key, &iv, &msg);
        assert_ne!(ct, msg);
        let pt = salsa20_xor(&key, &iv, &ct);
        assert_eq!(pt, msg);
    }
}

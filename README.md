# blizzget-rs

A modern Rust CLI rework of [d07RiV/blizzget](https://github.com/d07RiV/blizzget) for inspecting and downloading Blizzard NGDP/TACT builds directly from Blizzard's CDN—no Battle.net Agent, no Wine, no Win32 GUI.

## What it does

- Resolves live builds from Blizzard's patch servers (`versions` / `cdns`) by TACT product code (`-p`) or directly from a `ProductConfig` JSON file (`-c`)
- Supports pinning historical builds via `--build-config` and `--cdn-config`
- Decodes modern BLTE (`N`/`Z`/`F` chunks, Salsa20 `'S'` & ARC4 `'A'` `E`-chunk decryption, 24-bit multi-chunk headers, chunk MD5 verification), Encoding v1 (40-bit sizes), footer-driven CDN `.index` / `archive-group` / `file-index`, and Download (`DL` v1–v3) + Install (`IN` v1) manifests
- Automatically fetches Blizzard's CDN `KeyRing` config from `versions` (or `--keyring-hash`), and merges any additional keys from `--keyring <file>`
- Targeted pulls via `--filter` (glob patterns like `*.exe`, `data/config/**`, or `re:<regex>`) alongside `--tags`
- Concurrent async downloads with HTTP `Range` requests, host failover, retries, and progress bars
- Differential patching via `--from <existing-dir>`: reuses unchanged local CASC/extracted files (0 network traffic) and applies Blizzard `PA` manifest + `patch-archives` `ZBSDIFF1` binary deltas before falling back to full CDN fetches
- Outputs extracted install files (with CKey MD5 verification), a local 16-bucket CASC archive (`data.NNN`, `.idx`, `config/`, `indices/`, `.build.info`), or both

## Build

Requires a recent Rust toolchain (`cargo`).

```bash
cargo build --release
```

Binary lands at `target/release/blizzget`.

## Usage

### Inspect a product or ProductConfig file

```bash
# By TACT product code
blizzget info -p pro
blizzget info -p wow --region eu

# From a local ProductConfig JSON file (auto-reads product code & data_dir)
blizzget info -c ./566e30f4021fdc3a375afc908d1f56cb --list-files --filter "data/config/**"
```

### Download a build

```bash
# Download & extract everything (both install files + local CASC storage)
blizzget download -p prott -o ./prott

# Filter by tags (check available tags with `blizzget info` first so you don't pull every locale)
blizzget download -p pro -o ./ow --tags Windows,x86_64,enUS --mode both -j 16

# Extract only specific files/subtrees via glob or regex (--filter)
blizzget download -p pro -o ./ow-bins --mode extract --filter "*.exe,*.dll"
blizzget download -p prott -o ./cfg-only --mode extract --filter "re:^data/config/.*\\.bin$"

# Decrypt older/known encrypted BLTE chunks with a TACT keyfile (`key_name:hex_key`, whitespace, or CSV)
blizzget download -p pro --keyring ./tactkeys.txt --mode extract -o ./ow-decrypted

# Pin a specific historical build
blizzget download -p pro --build-config <hash> --cdn-config <hash> -o ./old-ow

# Differentially update from an existing install (reuses unchanged blobs + applies ZBSDIFF1 deltas)
blizzget download -p pro --from ./old-ow -o ./new-ow --tags Windows,x86_64,enUS
```

## Caveats

- **Encrypted (`E`) BLTE chunks:** Automatically loads keys from the build's CDN `KeyRing` config (`config/XX/YY/<KeyRing>`), and supports merging extra keys via `--keyring <file>` (accepts `key-<hex> = <hex>`, `key_name:hex_key`, space-separated `wow.tools`/`TACTKeys`, or CSV). Both Salsa20 (`'S'`) and legacy ARC4 (`'A'`) chunks are supported; chunks whose keys aren't available are skipped in `--mode extract` (logging the missing key name) while `--mode casc` still stores the raw BLTE blobs.
- **Not a replacement for Battle.net for playing:** Mainly meant for datamining, archiving, and build inspection.

## License

[MIT](LICENSE)

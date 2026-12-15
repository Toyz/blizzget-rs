# blizzget-rs

A modern Rust CLI rework of [d07RiV/blizzget](https://github.com/d07RiV/blizzget) for inspecting and downloading Blizzard NGDP/TACT builds directly from Blizzard's CDN—no Battle.net Agent, no Wine, no Win32 GUI.

## What it does

- Resolves live builds from Blizzard's patch servers (`versions` / `cdns`) by TACT product code (`-p`) or directly from a `ProductConfig` JSON file (`-c`)
- Supports pinning historical builds via `--build-config` and `--cdn-config`
- Decodes modern BLTE (`N`/`Z`/`F` chunks, 24-bit multi-chunk headers, chunk MD5 verification), Encoding v1 (40-bit sizes), footer-driven CDN `.index` / `archive-group` / `file-index`, and Download (`DL` v1–v3) + Install (`IN` v1) manifests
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
blizzget info -c ./566e30f4021fdc3a375afc908d1f56cb --list-files
```

### Download a build

```bash
# Download & extract everything (both install files + local CASC storage)
blizzget download -p prott -o ./prott

# Filter by tags (check available tags with `blizzget info` first so you don't pull every locale)
blizzget download -p pro -o ./ow --tags Windows,x86_64,enUS --mode both -j 16

# Extract Install manifest files only (no CASC archive)
blizzget download -c ./566e30f4021fdc3a375afc908d1f56cb -o ./out --mode extract

# Pin a specific historical build
blizzget download -p pro --build-config <hash> --cdn-config <hash> -o ./old-ow

# Differentially update from an existing install (reuses unchanged blobs + applies ZBSDIFF1 deltas)
blizzget download -p pro --from ./old-ow -o ./new-ow --tags Windows,x86_64,enUS
```

## Caveats

- **Encrypted (`E`) BLTE chunks:** Not decrypted yet (no TACT keyfile / Salsa20 support yet). In `--mode casc` the raw BLTE blobs are still stored; in `--mode extract` encrypted files are skipped with the missing key name logged.
- **Not a replacement for Battle.net for playing:** Mainly meant for datamining, archiving, and build inspection.

## License

[MIT](LICENSE)

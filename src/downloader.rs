use anyhow::{Context, Result, bail};
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use md5::{Digest, Md5};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use crate::blte::{decode_blte_with_keyring, encode_blte};
use crate::casc::{CascWriter, LocalCascReader, write_build_info};
use crate::encoding::{EncodingTable, Key16};
use crate::filter::PathFilter;
use crate::index::{ArchiveLocation, parse_cdn_index};
use crate::keyring::Keyring;
use crate::manifest::{DownloadManifest, InstallManifest, evaluate_tag_filter, group_tags_by_type};
use crate::ngdp::{KvConfig, NgdpClient, ProductConfigInfo, VersionRow};
use crate::patch::{PatchManifest, apply_zbsdiff1};

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum OutputMode {
    /// Extract files listed in the Install manifest
    Extract,
    /// Build a local CASC storage archive (data.NNN + .idx + config + .build.info)
    Casc,
    /// Both extract Install manifest files and write local CASC storage
    Both,
}

#[derive(Debug, Clone)]
pub struct ResolveOptions {
    pub product: Option<String>,
    pub product_config: Option<PathBuf>,
    pub region: String,
    pub build_config: Option<String>,
    pub cdn_config: Option<String>,
    pub keyring: Option<PathBuf>,
    pub keyring_hash: Option<String>,
}

pub struct ResolvedBuild {
    pub product: String,
    pub product_info: Option<ProductConfigInfo>,
    pub region: String,
    pub version_row: VersionRow,
    pub client: NgdpClient,
    pub keyring: Option<Arc<Keyring>>,
    pub keyring_hash: String,
    pub keyring_raw: Option<Vec<u8>>,
    pub build_config_hash: String,
    pub build_config_raw: Vec<u8>,
    pub build_config: KvConfig,
    pub cdn_config_hash: String,
    pub cdn_config_raw: Vec<u8>,
    pub cdn_config: KvConfig,
    pub encoding_ekey: Key16,
    pub encoding_raw: Vec<u8>,
    pub encoding: EncodingTable,
    pub download_ekey: Option<Key16>,
    pub download_raw: Option<Vec<u8>>,
    pub download_manifest: Option<DownloadManifest>,
    pub install_ekey: Option<Key16>,
    pub install_raw: Option<Vec<u8>>,
    pub install_manifest: Option<InstallManifest>,
}

fn parse_key16(hex_str: &str) -> Result<Key16> {
    let bytes =
        hex::decode(hex_str.trim()).with_context(|| format!("invalid hex key '{hex_str}'"))?;
    if bytes.len() != 16 {
        bail!(
            "expected 16-byte key, got {} bytes for '{hex_str}'",
            bytes.len()
        );
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn first_token(val: &str) -> &str {
    val.split_whitespace().next().unwrap_or("")
}

fn second_token(val: &str) -> Option<&str> {
    val.split_whitespace().nth(1)
}

pub async fn resolve_build(opts: &ResolveOptions) -> Result<ResolvedBuild> {
    let product_info = match &opts.product_config {
        Some(path) => Some(ProductConfigInfo::from_file(path)?),
        None => None,
    };

    let product = opts
        .product
        .clone()
        .or_else(|| product_info.as_ref().map(|p| p.product.clone()))
        .context("specify either --product <code > or --product-config <file>")?;

    let http = NgdpClient::build_http()?;
    let versions = NgdpClient::fetch_versions(&http, &product, &opts.region).await?;
    let cdns = NgdpClient::fetch_cdns(&http, &product, &opts.region).await?;

    let version_row = versions
        .iter()
        .find(|v| v.region.eq_ignore_ascii_case(&opts.region))
        .or_else(|| versions.first())
        .cloned()
        .context("no matching region in versions table")?;

    let cdn_row = cdns
        .iter()
        .find(|c| c.region.eq_ignore_ascii_case(&version_row.region))
        .or_else(|| cdns.first())
        .cloned()
        .context("no matching region in cdns table")?;

    let client = NgdpClient::new(http, product.clone(), version_row.region.clone(), &cdn_row);

    // Build combined Keyring from CDN KeyRing config (if present) + optional user `--keyring` file.
    let keyring_hash = opts
        .keyring_hash
        .clone()
        .unwrap_or_else(|| version_row.keyring.clone());
    let mut combined_keyring = Keyring::default();
    let mut keyring_raw: Option<Vec<u8>> = None;
    if !keyring_hash.is_empty() {
        match client.fetch_bytes("config", &keyring_hash, "").await {
            Ok(raw) => {
                let text = String::from_utf8_lossy(&raw);
                match combined_keyring.merge_from_str(&text) {
                    Ok(n) => {
                        eprintln!("Loaded {n} keys from CDN KeyRing ({keyring_hash})");
                        keyring_raw = Some(raw);
                    }
                    Err(e) => eprintln!("Warning: failed to parse CDN KeyRing {keyring_hash}: {e}"),
                }
            }
            Err(e) => eprintln!("Warning: failed to fetch CDN KeyRing {keyring_hash}: {e}"),
        }
    }
    if let Some(path) = &opts.keyring {
        let n = combined_keyring.merge_from_file(path)?;
        eprintln!("Loaded {n} TACT keys from {}", path.display());
    }
    let keyring = if combined_keyring.is_empty() {
        None
    } else {
        Some(Arc::new(combined_keyring))
    };

    let build_config_hash = opts
        .build_config
        .clone()
        .unwrap_or_else(|| version_row.build_config.clone());
    let cdn_config_hash = opts
        .cdn_config
        .clone()
        .unwrap_or_else(|| version_row.cdn_config.clone());

    let (build_config_raw, build_config) = client
        .fetch_config(&build_config_hash)
        .await
        .with_context(|| format!("failed to fetch build config {build_config_hash}"))?;

    let (cdn_config_raw, cdn_config) = client
        .fetch_config(&cdn_config_hash)
        .await
        .with_context(|| format!("failed to fetch CDN config {cdn_config_hash}"))?;

    // Fetch and decode Encoding table
    let enc_val = build_config
        .get("encoding")
        .context("build config missing 'encoding' key")?;
    let enc_ekey_hex = second_token(enc_val)
        .or_else(|| Some(first_token(enc_val)))
        .context("invalid 'encoding' field in build config")?;
    let encoding_ekey = parse_key16(enc_ekey_hex)?;
    let encoding_raw = client
        .fetch_bytes("data", enc_ekey_hex, "")
        .await
        .with_context(|| format!("failed to fetch encoding file {enc_ekey_hex}"))?;
    let encoding_decoded = decode_blte_with_keyring(&encoding_raw, keyring.as_deref())
        .context("failed to decode encoding BLTE")?;
    let encoding =
        EncodingTable::parse(&encoding_decoded).context("failed to parse encoding table")?;

    // Fetch and decode Download manifest if present
    let mut download_ekey = None;
    let mut download_raw = None;
    let mut download_manifest = None;
    if let Some(dl_val) = build_config.get("download") {
        let ekey_hex = if let Some(ek) = second_token(dl_val) {
            ek.to_string()
        } else {
            let ck = parse_key16(first_token(dl_val))?;
            let entry = encoding
                .get_ckey(&ck)
                .context("download CKey not found in encoding table")?;
            hex::encode(entry.ekeys[0])
        };
        let ek = parse_key16(&ekey_hex)?;
        let raw = client
            .fetch_bytes("data", &ekey_hex, "")
            .await
            .with_context(|| format!("failed to fetch download manifest {ekey_hex}"))?;
        let decoded = decode_blte_with_keyring(&raw, keyring.as_deref())
            .context("failed to decode download manifest BLTE")?;
        let parsed =
            DownloadManifest::parse(&decoded).context("failed to parse download manifest")?;
        download_ekey = Some(ek);
        download_raw = Some(raw);
        download_manifest = Some(parsed);
    }

    // Fetch and decode Install manifest if present
    let mut install_ekey = None;
    let mut install_raw = None;
    let mut install_manifest = None;
    if let Some(in_val) = build_config.get("install") {
        let ekey_hex = if let Some(ek) = second_token(in_val) {
            ek.to_string()
        } else {
            let ck = parse_key16(first_token(in_val))?;
            let entry = encoding
                .get_ckey(&ck)
                .context("install CKey not found in encoding table")?;
            hex::encode(entry.ekeys[0])
        };
        let ek = parse_key16(&ekey_hex)?;
        let raw = client
            .fetch_bytes("data", &ekey_hex, "")
            .await
            .with_context(|| format!("failed to fetch install manifest {ekey_hex}"))?;
        let decoded = decode_blte_with_keyring(&raw, keyring.as_deref())
            .context("failed to decode install manifest BLTE")?;
        let parsed =
            InstallManifest::parse(&decoded).context("failed to parse install manifest")?;
        install_ekey = Some(ek);
        install_raw = Some(raw);
        install_manifest = Some(parsed);
    }

    Ok(ResolvedBuild {
        product,
        product_info,
        region: version_row.region.clone(),
        version_row,
        client,
        keyring,
        keyring_hash,
        keyring_raw,
        build_config_hash,
        build_config_raw,
        build_config,
        cdn_config_hash,
        cdn_config_raw,
        cdn_config,
        encoding_ekey,
        encoding_raw,
        encoding,
        download_ekey,
        download_raw,
        download_manifest,
        install_ekey,
        install_raw,
        install_manifest,
    })
}

pub fn print_build_info(b: &ResolvedBuild, list_files: bool, filter: &PathFilter) {
    println!("Product:          {}", b.product);
    if let Some(pi) = &b.product_info {
        if let Some(name) = &pi.display_name {
            println!("Display Name:     {name}");
        }
        println!("Data Dir:         {}", pi.data_dir);
        if let Some(sub) = &pi.subfolder {
            println!("Subfolder:        {sub}");
        }
        if !pi.supported_locales.is_empty() {
            println!("Locales:          {}", pi.supported_locales.join(", "));
        }
    }
    println!("Region:           {}", b.region);
    println!(
        "Version:          {} (BuildId {})",
        b.version_row.versions_name, b.version_row.build_id
    );
    if let Some(name) = b.build_config.get("build-name") {
        println!("Build Name:       {name}");
    }
    if let Some(ph) = b.build_config.get("feature-placeholder") {
        println!("Placeholder:      {ph}");
    }
    println!("BuildConfig:      {}", b.build_config_hash);
    println!("CDNConfig:        {}", b.cdn_config_hash);
    if let Some(patch_hash) = b.build_config.get("patch") {
        println!("PatchManifest:    {patch_hash}");
    }
    println!("ProductConfig:    {}", b.version_row.product_config);
    println!(
        "KeyRing:          {}{}",
        if b.keyring_hash.is_empty() {
            "(none)"
        } else {
            &b.keyring_hash
        },
        b.keyring
            .as_ref()
            .map(|kr| format!(" ({} keys loaded)", kr.len()))
            .unwrap_or_default()
    );
    println!(
        "CDN Path:         {} ({})",
        b.client.cdn_path,
        b.client.hosts.join(", ")
    );
    println!(
        "Encoding Table:   {} CKeys, {} EKeys, {} ESpecs",
        b.encoding.ckey_map.len(),
        b.encoding.ekey_map.len(),
        b.encoding.especs.len()
    );

    if let Some(dl) = &b.download_manifest {
        let total: u64 = dl.entries.iter().map(|e| e.file_size).sum();
        println!(
            "Download Manifest (v{}): {} entries ({:.2} MiB)",
            dl.version,
            dl.entries.len(),
            total as f64 / (1024.0 * 1024.0)
        );
        for (tt, names) in group_tags_by_type(&dl.tags) {
            println!("  DL Tag Type {tt}: {}", names.join(", "));
        }
    }

    if let Some(inst) = &b.install_manifest {
        let total: u64 = inst.entries.iter().map(|e| e.file_size as u64).sum();
        println!(
            "Install Manifest  (v{}): {} entries ({:.2} MiB)",
            inst.version,
            inst.entries.len(),
            total as f64 / (1024.0 * 1024.0)
        );
        for (tt, names) in group_tags_by_type(&inst.tags) {
            println!("  IN Tag Type {tt}: {}", names.join(", "));
        }
        if !filter.is_empty() {
            let matched: Vec<_> = inst
                .entries
                .iter()
                .filter(|e| filter.matches(&e.path))
                .collect();
            let matched_bytes: u64 = matched.iter().map(|e| e.file_size as u64).sum();
            println!(
                "  Filter Matched:   {} entries ({:.2} MiB)",
                matched.len(),
                matched_bytes as f64 / (1024.0 * 1024.0)
            );
        }
        if list_files {
            println!("\nInstall Files:");
            for e in inst.entries.iter().filter(|e| filter.matches(&e.path)) {
                println!(
                    "  {:>10}  {}  ({})",
                    e.file_size,
                    e.path,
                    hex::encode(e.ckey)
                );
            }
        }
    }
}

async fn load_cdn_indices(
    b: &ResolvedBuild,
    concurrency: usize,
    save_indices_to: Option<&CascWriter>,
    local_casc: Option<&LocalCascReader>,
) -> Result<(Vec<String>, HashMap<Key16, ArchiveLocation>)> {
    let archives: Vec<String> = b
        .cdn_config
        .get("archives")
        .map(|s| s.split_whitespace().map(|x| x.to_string()).collect())
        .unwrap_or_default();

    let mut index_map: HashMap<Key16, ArchiveLocation> = HashMap::new();

    // Fast path: try `archive-group` (a single combined index for all archives).
    let mut loaded_group = false;
    if let Some(group_hash) = b.cdn_config.get("archive-group").map(|s| first_token(s))
        && !group_hash.is_empty()
    {
        let group_bytes = local_casc.and_then(|lc| lc.read_cached_cdn_index(group_hash));
        let fetched = match group_bytes {
            Some(bytes) => Ok(bytes),
            None => b.client.fetch_bytes("data", group_hash, ".index").await,
        };
        if let Ok(bytes) = fetched {
            match parse_cdn_index(&bytes, None, &mut index_map) {
                Ok(count) => {
                    eprintln!("Loaded archive-group index ({group_hash}): {count} entries");
                    if let Some(cw) = save_indices_to {
                        let _ = cw.write_cdn_index(group_hash, &bytes);
                    }
                    loaded_group = true;
                }
                Err(e) => {
                    eprintln!(
                        "archive-group index parse failed ({e}), falling back to per-archive indices..."
                    );
                }
            }
        }
    }

    if !loaded_group && !archives.is_empty() {
        let mut to_fetch = Vec::new();
        let mut total_entries = 0usize;
        let mut cached_count = 0usize;

        for (idx, hash) in archives.iter().enumerate() {
            if let Some(bytes) = local_casc.and_then(|lc| lc.read_cached_cdn_index(hash)) {
                if let Some(cw) = save_indices_to {
                    let _ = cw.write_cdn_index(hash, &bytes);
                }
                if let Ok(n) = parse_cdn_index(&bytes, Some(idx), &mut index_map) {
                    total_entries += n;
                    cached_count += 1;
                    continue;
                }
            }
            to_fetch.push((idx, hash.clone()));
        }

        if !to_fetch.is_empty() {
            let pb = ProgressBar::new(to_fetch.len() as u64);
            pb.set_style(
                ProgressStyle::with_template("{msg} [{bar:40.cyan/blue}] {pos}/{len} ({eta})")?
                    .progress_chars("=> "),
            );
            pb.set_message("Loading CDN indices");

            let client = b.client.clone();
            let results: Vec<(usize, String, Result<Vec<u8>>)> = stream::iter(to_fetch)
                .map(|(i, h)| {
                    let c = client.clone();
                    let pb = pb.clone();
                    async move {
                        let res = c.fetch_bytes("data", &h, ".index").await;
                        pb.inc(1);
                        (i, h, res)
                    }
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;
            pb.finish_and_clear();

            for (idx, hash, res) in results {
                if let Ok(bytes) = res {
                    if let Some(cw) = save_indices_to {
                        let _ = cw.write_cdn_index(&hash, &bytes);
                    }
                    if let Ok(n) = parse_cdn_index(&bytes, Some(idx), &mut index_map) {
                        total_entries += n;
                    }
                }
            }
        }
        eprintln!(
            "Loaded {} archive indices ({cached_count} cached locally, {total_entries} indexed entries)",
            archives.len()
        );
    }

    // Optional file-index for loose files
    if let Some(fi_hash) = b.cdn_config.get("file-index").map(|s| first_token(s))
        && !fi_hash.is_empty()
    {
        let fetched = match local_casc.and_then(|lc| lc.read_cached_cdn_index(fi_hash)) {
            Some(bytes) => Ok(bytes),
            None => b.client.fetch_bytes("data", fi_hash, ".index").await,
        };
        if let Ok(bytes) = fetched {
            if let Some(cw) = save_indices_to {
                let _ = cw.write_cdn_index(fi_hash, &bytes);
            }
            if let Ok(n) = parse_cdn_index(&bytes, None, &mut index_map) {
                eprintln!("Loaded file-index ({fi_hash}): {n} loose entries");
            }
        }
    }

    Ok((archives, index_map))
}

async fn load_patch_indices(
    b: &ResolvedBuild,
    concurrency: usize,
) -> Result<(Vec<String>, HashMap<Key16, ArchiveLocation>)> {
    let archives: Vec<String> = b
        .cdn_config
        .get("patch-archives")
        .map(|s| s.split_whitespace().map(|x| x.to_string()).collect())
        .unwrap_or_default();

    let mut index_map: HashMap<Key16, ArchiveLocation> = HashMap::new();

    let mut loaded_group = false;
    if let Some(group_hash) = b
        .cdn_config
        .get("patch-archive-group")
        .map(|s| first_token(s))
        && !group_hash.is_empty()
        && let Ok(bytes) = b.client.fetch_bytes("patch", group_hash, ".index").await
        && let Ok(count) = parse_cdn_index(&bytes, None, &mut index_map)
    {
        eprintln!("Loaded patch-archive-group index ({group_hash}): {count} entries");
        loaded_group = true;
    }

    if !loaded_group && !archives.is_empty() {
        let pb = ProgressBar::new(archives.len() as u64);
        pb.set_style(
            ProgressStyle::with_template("{msg} [{bar:40.magenta/blue}] {pos}/{len} ({eta})")?
                .progress_chars("=> "),
        );
        pb.set_message("Loading patch indices");

        let client = b.client.clone();
        let results: Vec<(usize, Result<Vec<u8>>)> =
            stream::iter(archives.iter().enumerate().map(|(i, h)| (i, h.clone())))
                .map(|(i, h)| {
                    let c = client.clone();
                    let pb = pb.clone();
                    async move {
                        let res = c.fetch_bytes("patch", &h, ".index").await;
                        pb.inc(1);
                        (i, res)
                    }
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;
        pb.finish_and_clear();

        let mut total_entries = 0usize;
        for (idx, res) in results {
            if let Ok(bytes) = res
                && let Ok(n) = parse_cdn_index(&bytes, Some(idx), &mut index_map)
            {
                total_entries += n;
            }
        }
        eprintln!(
            "Loaded {} patch archive indices ({total_entries} indexed entries)",
            archives.len()
        );
    }

    if let Some(pfi_hash) = b.cdn_config.get("patch-file-index").map(|s| first_token(s))
        && !pfi_hash.is_empty()
        && let Ok(bytes) = b.client.fetch_bytes("patch", pfi_hash, ".index").await
        && let Ok(n) = parse_cdn_index(&bytes, None, &mut index_map)
    {
        eprintln!("Loaded patch-file-index ({pfi_hash}): {n} loose entries");
    }

    Ok((archives, index_map))
}

async fn fetch_ekey_blte(
    client: &NgdpClient,
    archives: &[String],
    index_map: &HashMap<Key16, ArchiveLocation>,
    ekey: &Key16,
) -> Result<Vec<u8>> {
    if let Some(loc) = index_map.get(ekey)
        && let Some(a_idx) = loc.archive_idx
        && let Some(archive_hash) = archives.get(a_idx)
    {
        return client.fetch_range(archive_hash, loc.offset, loc.size).await;
    }

    // Loose unarchived data file on CDN
    let hash_hex = hex::encode(ekey);
    client.fetch_bytes("data", &hash_hex, "").await
}

async fn fetch_patch_blob(
    client: &NgdpClient,
    patch_archives: &[String],
    patch_index_map: &HashMap<Key16, ArchiveLocation>,
    patch_ekey: &Key16,
) -> Result<Vec<u8>> {
    if let Some(loc) = patch_index_map.get(patch_ekey)
        && let Some(a_idx) = loc.archive_idx
        && let Some(archive_hash) = patch_archives.get(a_idx)
    {
        return client
            .fetch_range_kind("patch", archive_hash, loc.offset, loc.size)
            .await;
    }

    let hash_hex = hex::encode(patch_ekey);
    client.fetch_bytes("patch", &hash_hex, "").await
}

struct PatchContext {
    from_dir: PathBuf,
    local_casc: Option<LocalCascReader>,
    manifest: Option<PatchManifest>,
    patch_archives: Vec<String>,
    patch_index_map: HashMap<Key16, ArchiveLocation>,
    ekey_to_ckey: HashMap<Key16, Key16>,
}

#[derive(Debug, Clone, Copy)]
enum AcquireOrigin {
    LocalReuse,
    DeltaPatched { saved_bytes: u64 },
    FullDownload,
}

#[derive(Default)]
struct PatchStats {
    reused: usize,
    reused_bytes: u64,
    delta_patched: usize,
    delta_saved_bytes: u64,
    full_downloads: usize,
}

impl PatchStats {
    fn record(&mut self, origin: AcquireOrigin, logical_size: u64) {
        match origin {
            AcquireOrigin::LocalReuse => {
                self.reused += 1;
                self.reused_bytes += logical_size;
            }
            AcquireOrigin::DeltaPatched { saved_bytes } => {
                self.delta_patched += 1;
                self.delta_saved_bytes += saved_bytes;
            }
            AcquireOrigin::FullDownload => {
                self.full_downloads += 1;
            }
        }
    }

    fn print_summary(&self) {
        eprintln!(
            "Differential stats: {} reused locally ({:.2} MiB skipped), {} delta-patched ({:.2} MiB saved), {} full CDN downloads",
            self.reused,
            self.reused_bytes as f64 / (1024.0 * 1024.0),
            self.delta_patched,
            self.delta_saved_bytes as f64 / (1024.0 * 1024.0),
            self.full_downloads,
        );
    }
}

/// Try applying a ZBSDIFF1 delta from `PatchContext` to reconstruct `target_ckey`.
/// Returns `Some((patched_decoded_bytes, patch_download_size))` if successful and MD5-verified.
async fn try_delta_patch(
    client: &NgdpClient,
    ctx: &PatchContext,
    keyring: Option<&Keyring>,
    target_ckey: &Key16,
    local_extracted_fallback: Option<(&Key16, &[u8])>,
) -> Option<(Vec<u8>, u64)> {
    let manifest = ctx.manifest.as_ref()?;
    let candidates = manifest.entries.get(target_ckey)?;

    // Prefer the smallest delta whose source_ckey is available locally.
    let mut matching: Vec<_> = candidates
        .iter()
        .filter(|c| {
            let in_casc = ctx
                .local_casc
                .as_ref()
                .map(|r| r.has_ckey(&c.source_ckey))
                .unwrap_or(false);
            let in_extracted = local_extracted_fallback
                .map(|(md5, _)| *md5 == c.source_ckey)
                .unwrap_or(false);
            in_casc || in_extracted
        })
        .collect();
    matching.sort_by_key(|c| c.patch_size);

    for cand in matching {
        let old_decoded = if let Some((md5, bytes)) = local_extracted_fallback
            && *md5 == cand.source_ckey
        {
            bytes.to_vec()
        } else if let Some(reader) = &ctx.local_casc
            && let Ok(Some(bytes)) = reader.read_decoded_by_ckey(&cand.source_ckey, keyring)
        {
            bytes
        } else {
            continue;
        };

        let Ok(patch_blob) = fetch_patch_blob(
            client,
            &ctx.patch_archives,
            &ctx.patch_index_map,
            &cand.patch_ekey,
        )
        .await
        else {
            continue;
        };

        let Ok(patched) = apply_zbsdiff1(&old_decoded, &patch_blob) else {
            continue;
        };

        let actual_md5: [u8; 16] = Md5::digest(&patched).into();
        if actual_md5 == *target_ckey {
            return Some((patched, patch_blob.len() as u64));
        }
    }

    None
}

pub struct DownloadOptions {
    pub output_dir: PathBuf,
    pub mode: OutputMode,
    pub tags: Vec<String>,
    pub filter: PathFilter,
    pub concurrency: usize,
    pub verify_md5: bool,
    pub data_dir_override: Option<String>,
    pub patch_from: Option<PathBuf>,
}

pub async fn download_build(b: &ResolvedBuild, opts: &DownloadOptions) -> Result<()> {
    if let Some(from_dir) = &opts.patch_from {
        let from_canon = fs::canonicalize(from_dir)
            .with_context(|| format!("--from directory not found: {}", from_dir.display()))?;
        fs::create_dir_all(&opts.output_dir).with_context(|| {
            format!(
                "failed to create output directory {}",
                opts.output_dir.display()
            )
        })?;
        let out_canon = fs::canonicalize(&opts.output_dir)?;
        if from_canon == out_canon {
            bail!(
                "--from and --output must be different directories so the source install is preserved"
            );
        }
    } else {
        fs::create_dir_all(&opts.output_dir).with_context(|| {
            format!(
                "failed to create output directory {}",
                opts.output_dir.display()
            )
        })?;
    }

    let do_extract = matches!(opts.mode, OutputMode::Extract | OutputMode::Both);
    let do_casc = matches!(opts.mode, OutputMode::Casc | OutputMode::Both);

    let data_dir = opts
        .data_dir_override
        .clone()
        .or_else(|| b.product_info.as_ref().map(|p| p.data_dir.clone()))
        .unwrap_or_else(|| "Data".to_string());

    // Initialize differential patch context if `--from` was specified
    let patch_ctx: Option<Arc<PatchContext>> = if let Some(from_dir) = &opts.patch_from {
        let local_casc = LocalCascReader::open(from_dir, &data_dir, b.keyring.as_deref())?;
        if let Some(lc) = &local_casc {
            eprintln!(
                "Loaded local CASC from {}: {} indexed blobs (old encoding: {})",
                from_dir.display(),
                lc.entry_count(),
                if lc.has_old_encoding() { "yes" } else { "no" }
            );
        } else {
            eprintln!(
                "No CASC store found under {}; will reuse/patch matching extracted files",
                from_dir.display()
            );
        }

        let mut manifest = None;
        let mut patch_archives = Vec::new();
        let mut patch_index_map = HashMap::new();
        if let Some(patch_hash) = b.build_config.get("patch").map(|s| first_token(s))
            && !patch_hash.is_empty()
        {
            match b.client.fetch_bytes("patch", patch_hash, "").await {
                Ok(raw_pa) => match PatchManifest::parse(&raw_pa) {
                    Ok(pa) => {
                        eprintln!(
                            "Loaded PA v{} patch manifest ({patch_hash}): {} patchable targets",
                            pa.version,
                            pa.entries.len()
                        );
                        manifest = Some(pa);
                        let (pa_arch, pa_idx) = load_patch_indices(b, opts.concurrency).await?;
                        patch_archives = pa_arch;
                        patch_index_map = pa_idx;
                    }
                    Err(e) => eprintln!("Warning: failed to parse PA manifest {patch_hash}: {e}"),
                },
                Err(e) => eprintln!("Warning: failed to fetch PA manifest {patch_hash}: {e}"),
            }
        } else {
            eprintln!(
                "Target build has no PA patch manifest; will reuse unchanged local blobs and fetch new files."
            );
        }

        let mut ekey_to_ckey = HashMap::with_capacity(b.encoding.ckey_map.len());
        for (ckey, entry) in &b.encoding.ckey_map {
            for ek in &entry.ekeys {
                ekey_to_ckey.insert(*ek, *ckey);
            }
        }

        Some(Arc::new(PatchContext {
            from_dir: from_dir.clone(),
            local_casc,
            manifest,
            patch_archives,
            patch_index_map,
            ekey_to_ckey,
        }))
    } else {
        None
    };

    let mut patch_stats = PatchStats::default();

    let mut casc_writer = if do_casc {
        let mut cw = CascWriter::new(&opts.output_dir, &data_dir)?;
        cw.write_config(&b.cdn_config_hash, &b.cdn_config_raw)?;
        cw.write_config(&b.build_config_hash, &b.build_config_raw)?;
        if let Some(raw_kr) = &b.keyring_raw {
            cw.write_config(&b.keyring_hash, raw_kr)?;
        }
        cw.add_blte_blob(&b.encoding_ekey, &b.encoding_raw)?;
        if let (Some(ek), Some(raw)) = (&b.download_ekey, &b.download_raw) {
            cw.add_blte_blob(ek, raw)?;
        }
        if let (Some(ek), Some(raw)) = (&b.install_ekey, &b.install_raw) {
            cw.add_blte_blob(ek, raw)?;
        }
        Some(cw)
    } else {
        None
    };

    let local_casc_ref = patch_ctx.as_ref().and_then(|c| c.local_casc.as_ref());
    let (archives, index_map) =
        load_cdn_indices(b, opts.concurrency, casc_writer.as_ref(), local_casc_ref).await?;
    let archives = Arc::new(archives);
    let index_map = Arc::new(index_map);

    // Track which EKeys we already fetched during CASC download so we don't fetch twice if needed.
    let mut written_casc_ekeys: HashSet<Key16> = HashSet::new();
    if do_casc {
        written_casc_ekeys.insert(b.encoding_ekey);
        if let Some(ek) = b.download_ekey {
            written_casc_ekeys.insert(ek);
        }
        if let Some(ek) = b.install_ekey {
            written_casc_ekeys.insert(ek);
        }
    }

    // 1. Extract Install Manifest files
    if do_extract {
        if let Some(inst) = &b.install_manifest {
            let mask = evaluate_tag_filter(&inst.tags, inst.entries.len(), &opts.tags);
            let selected: Vec<_> = inst
                .entries
                .iter()
                .enumerate()
                .filter(|(i, e)| mask[*i] && opts.filter.matches(&e.path))
                .map(|(_, e)| e.clone())
                .collect();

            let total_bytes: u64 = selected.iter().map(|e| e.file_size as u64).sum();
            eprintln!(
                "Extracting {} install files ({:.2} MiB) to {}...",
                selected.len(),
                total_bytes as f64 / (1024.0 * 1024.0),
                opts.output_dir.display()
            );

            let pb = ProgressBar::new(total_bytes);
            pb.set_style(
                ProgressStyle::with_template(
                    "Extracting [{bar:40.green/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
                )?
                .progress_chars("=> "),
            );

            // Resolve CKey -> EKey ahead of time
            let mut work = Vec::with_capacity(selected.len());
            for entry in selected {
                let enc = b.encoding.get_ckey(&entry.ckey).with_context(|| {
                    format!(
                        "install file '{}' (CKey {}) missing from encoding table",
                        entry.path,
                        hex::encode(entry.ckey)
                    )
                })?;
                work.push((entry, enc.ekeys[0]));
            }

            let client = b.client.clone();
            let output_dir = opts.output_dir.clone();
            let verify_md5 = opts.verify_md5;
            let keep_blte_for_casc = do_casc;

            let mut results = stream::iter(work)
                .map(|(entry, ekey)| {
                    let client = client.clone();
                    let archives = archives.clone();
                    let index_map = index_map.clone();
                    let output_dir = output_dir.clone();
                    let patch_ctx = patch_ctx.clone();
                    let keyring = b.keyring.clone();
                    let pb = pb.clone();
                    async move {
                        let rel = entry.path.trim_start_matches('/');
                        let dest = output_dir.join(rel);
                        if !dest.starts_with(&output_dir) {
                            bail!("unsafe install path '{}'", entry.path);
                        }

                        let mut decoded_opt: Option<Vec<u8>> = None;
                        let mut blte_opt: Option<Vec<u8>> = None;
                        let mut origin = AcquireOrigin::FullDownload;

                        if let Some(ctx) = &patch_ctx {
                            // 1. Reuse exact unchanged EKey from local CASC
                            if let Some(reader) = &ctx.local_casc
                                && let Ok(Some(local_blte)) = reader.read_blte_by_ekey(&ekey)
                                && let Ok(dec) =
                                    decode_blte_with_keyring(&local_blte, keyring.as_deref())
                            {
                                decoded_opt = Some(dec);
                                if keep_blte_for_casc {
                                    blte_opt = Some(local_blte);
                                }
                                origin = AcquireOrigin::LocalReuse;
                            }

                            // 2. Check existing extracted file at `<from_dir>/<rel>`
                            let mut local_extracted: Option<(Key16, Vec<u8>)> = None;
                            if decoded_opt.is_none() {
                                let src_path = ctx.from_dir.join(rel);
                                if let Ok(existing) = fs::read(&src_path) {
                                    let existing_md5: Key16 = Md5::digest(&existing).into();
                                    if existing_md5 == entry.ckey {
                                        decoded_opt = Some(existing);
                                        origin = AcquireOrigin::LocalReuse;
                                    } else {
                                        local_extracted = Some((existing_md5, existing));
                                    }
                                }
                            }

                            // 3. Try ZBSDIFF1 differential patch via PA manifest
                            if decoded_opt.is_none() {
                                let fallback_ref =
                                    local_extracted.as_ref().map(|(m, b)| (m, b.as_slice()));
                                if let Some((patched, patch_dl_size)) = try_delta_patch(
                                    &client,
                                    ctx,
                                    keyring.as_deref(),
                                    &entry.ckey,
                                    fallback_ref,
                                )
                                .await
                                {
                                    let saved =
                                        (entry.file_size as u64).saturating_sub(patch_dl_size);
                                    decoded_opt = Some(patched);
                                    origin = AcquireOrigin::DeltaPatched { saved_bytes: saved };
                                }
                            }
                        }

                        // 4. Fallback to full CDN download
                        let decoded = match decoded_opt {
                            Some(d) => d,
                            None => {
                                let blte = fetch_ekey_blte(&client, &archives, &index_map, &ekey)
                                    .await
                                    .with_context(|| {
                                        format!("fetch failed for '{}'", entry.path)
                                    })?;
                                let d = decode_blte_with_keyring(&blte, keyring.as_deref())
                                    .with_context(|| {
                                        format!("BLTE decode failed for '{}'", entry.path)
                                    })?;
                                if keep_blte_for_casc {
                                    blte_opt = Some(blte);
                                }
                                d
                            }
                        };

                        if verify_md5 {
                            let actual: [u8; 16] = Md5::digest(&decoded).into();
                            if actual != entry.ckey {
                                bail!(
                                    "MD5 mismatch for '{}': expected {}, got {}",
                                    entry.path,
                                    hex::encode(entry.ckey),
                                    hex::encode(actual)
                                );
                            }
                        }

                        if keep_blte_for_casc && blte_opt.is_none() {
                            blte_opt = Some(encode_blte(&decoded)?);
                        }

                        if let Some(parent) = dest.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&dest, &decoded)?;
                        pb.inc(entry.file_size as u64);

                        Ok::<(Key16, Option<Vec<u8>>, AcquireOrigin, u64), anyhow::Error>((
                            ekey,
                            blte_opt,
                            origin,
                            entry.file_size as u64,
                        ))
                    }
                })
                .buffer_unordered(opts.concurrency);

            let mut extracted_ok = 0usize;
            let mut extracted_err = 0usize;
            while let Some(res) = results.next().await {
                match res {
                    Ok((ekey, maybe_blte, origin, logical_size)) => {
                        extracted_ok += 1;
                        patch_stats.record(origin, logical_size);
                        if let (Some(cw), Some(blte)) = (casc_writer.as_mut(), maybe_blte)
                            && written_casc_ekeys.insert(ekey)
                        {
                            cw.add_blte_blob(&ekey, &blte)?;
                        }
                    }
                    Err(e) => {
                        extracted_err += 1;
                        pb.println(format!("ERROR: {e:#}"));
                    }
                }
            }
            pb.finish_with_message("done");
            eprintln!("Extracted {extracted_ok} files ({extracted_err} failed).");
        } else {
            eprintln!("Build has no install manifest; skipping file extraction.");
        }
    }

    // 2. Download remaining Download Manifest EKeys into CASC storage
    if let Some(cw) = casc_writer.as_mut() {
        if let Some(dl) = &b.download_manifest {
            let mask = evaluate_tag_filter(&dl.tags, dl.entries.len(), &opts.tags);
            let pending: Vec<_> = dl
                .entries
                .iter()
                .enumerate()
                .filter(|(i, e)| mask[*i] && !written_casc_ekeys.contains(&e.ekey))
                .map(|(_, e)| e.clone())
                .collect();

            if !pending.is_empty() {
                let total_bytes: u64 = pending.iter().map(|e| e.file_size).sum();
                eprintln!(
                    "Downloading {} remaining CASC objects ({:.2} MiB)...",
                    pending.len(),
                    total_bytes as f64 / (1024.0 * 1024.0)
                );

                let pb = ProgressBar::new(total_bytes);
                pb.set_style(
                    ProgressStyle::with_template(
                        "CASC       [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
                    )?
                    .progress_chars("=> "),
                );

                let client = b.client.clone();
                let mut results = stream::iter(pending)
                    .map(|entry| {
                        let client = client.clone();
                        let archives = archives.clone();
                        let index_map = index_map.clone();
                        let patch_ctx = patch_ctx.clone();
                        let keyring = b.keyring.clone();
                        let pb = pb.clone();
                        async move {
                            let mut blte_opt: Option<Vec<u8>> = None;
                            let mut origin = AcquireOrigin::FullDownload;

                            if let Some(ctx) = &patch_ctx {
                                // 1. Reuse exact unchanged EKey locally
                                if let Some(reader) = &ctx.local_casc
                                    && let Ok(Some(local_blte)) =
                                        reader.read_blte_by_ekey(&entry.ekey)
                                {
                                    blte_opt = Some(local_blte);
                                    origin = AcquireOrigin::LocalReuse;
                                }

                                // 2. Try ZBSDIFF1 delta via target CKey
                                if blte_opt.is_none()
                                    && let Some(target_ckey) = ctx.ekey_to_ckey.get(&entry.ekey)
                                    && let Some((patched, patch_dl_size)) = try_delta_patch(
                                        &client,
                                        ctx,
                                        keyring.as_deref(),
                                        target_ckey,
                                        None,
                                    )
                                    .await
                                    && let Ok(reencoded) = encode_blte(&patched)
                                {
                                    let saved = entry.file_size.saturating_sub(patch_dl_size);
                                    blte_opt = Some(reencoded);
                                    origin = AcquireOrigin::DeltaPatched { saved_bytes: saved };
                                }
                            }

                            let blte = match blte_opt {
                                Some(b) => b,
                                None => {
                                    fetch_ekey_blte(&client, &archives, &index_map, &entry.ekey)
                                        .await?
                                }
                            };
                            pb.inc(entry.file_size);
                            Ok::<(Key16, Vec<u8>, AcquireOrigin, u64), anyhow::Error>((
                                entry.ekey,
                                blte,
                                origin,
                                entry.file_size,
                            ))
                        }
                    })
                    .buffer_unordered(opts.concurrency);

                let mut casc_ok = 0usize;
                let mut casc_err = 0usize;
                while let Some(res) = results.next().await {
                    match res {
                        Ok((ekey, blte, origin, logical_size)) => {
                            patch_stats.record(origin, logical_size);
                            if written_casc_ekeys.insert(ekey) {
                                cw.add_blte_blob(&ekey, &blte)?;
                            }
                            casc_ok += 1;
                        }
                        Err(e) => {
                            casc_err += 1;
                            pb.println(format!("CASC ERROR: {e:#}"));
                        }
                    }
                }
                pb.finish_with_message("done");
                eprintln!("Stored {casc_ok} additional CASC objects ({casc_err} failed).");
            }
        }

        cw.finish()?;

        // Write .build.info
        let install_key = b.install_ekey.map(hex::encode).unwrap_or_default();
        let install_size = b
            .install_ekey
            .and_then(|ek| b.encoding.get_ekey(&ek))
            .map(|e| e.encoded_size)
            .unwrap_or(0);
        write_build_info(
            &opts.output_dir,
            &b.region,
            &b.build_config_hash,
            &b.cdn_config_hash,
            &install_key,
            install_size,
            &b.client.cdn_path,
            &b.client.hosts,
            &opts.tags.join(":"),
            &b.version_row.versions_name,
            &b.keyring_hash,
            &b.product,
        )?;
        eprintln!(
            "Wrote CASC storage to {} and .build.info",
            opts.output_dir.join(&data_dir).display()
        );
    }

    if patch_ctx.is_some() {
        patch_stats.print_summary();
    }

    Ok(())
}

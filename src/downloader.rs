use anyhow::{Context, Result, bail};
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use md5::{Digest, Md5};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use crate::blte::decode_blte;
use crate::casc::{CascWriter, write_build_info};
use crate::encoding::{EncodingTable, Key16};
use crate::index::{ArchiveLocation, parse_cdn_index};
use crate::manifest::{
    DownloadManifest, InstallManifest, evaluate_tag_filter, group_tags_by_type,
};
use crate::ngdp::{KvConfig, NgdpClient, ProductConfigInfo, VersionRow};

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
}

pub struct ResolvedBuild {
    pub product: String,
    pub product_info: Option<ProductConfigInfo>,
    pub region: String,
    pub version_row: VersionRow,
    pub client: NgdpClient,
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
    let bytes = hex::decode(hex_str.trim())
        .with_context(|| format!("invalid hex key '{hex_str}'"))?;
    if bytes.len() != 16 {
        bail!("expected 16-byte key, got {} bytes for '{hex_str}'", bytes.len());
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
    let encoding_decoded = decode_blte(&encoding_raw).context("failed to decode encoding BLTE")?;
    let encoding = EncodingTable::parse(&encoding_decoded).context("failed to parse encoding table")?;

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
        let decoded = decode_blte(&raw).context("failed to decode download manifest BLTE")?;
        let parsed = DownloadManifest::parse(&decoded).context("failed to parse download manifest")?;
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
        let decoded = decode_blte(&raw).context("failed to decode install manifest BLTE")?;
        let parsed = InstallManifest::parse(&decoded).context("failed to parse install manifest")?;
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

pub fn print_build_info(b: &ResolvedBuild, list_files: bool) {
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
    println!("Version:          {} (BuildId {})", b.version_row.versions_name, b.version_row.build_id);
    if let Some(name) = b.build_config.get("build-name") {
        println!("Build Name:       {name}");
    }
    if let Some(ph) = b.build_config.get("feature-placeholder") {
        println!("Placeholder:      {ph}");
    }
    println!("BuildConfig:      {}", b.build_config_hash);
    println!("CDNConfig:        {}", b.cdn_config_hash);
    println!("ProductConfig:    {}", b.version_row.product_config);
    println!(
        "KeyRing:          {}",
        if b.version_row.keyring.is_empty() {
            "(none)"
        } else {
            &b.version_row.keyring
        }
    );
    println!("CDN Path:         {} ({})", b.client.cdn_path, b.client.hosts.join(", "));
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
        if list_files {
            println!("\nInstall Files:");
            for e in &inst.entries {
                println!("  {:>10}  {}  ({})", e.file_size, e.path, hex::encode(e.ckey));
            }
        }
    }
}

async fn load_cdn_indices(
    b: &ResolvedBuild,
    concurrency: usize,
    save_indices_to: Option<&CascWriter>,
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
        match b.client.fetch_bytes("data", group_hash, ".index").await {
            Ok(bytes) => {
                match parse_cdn_index(&bytes, None, &mut index_map) {
                    Ok(count) => {
                        eprintln!("Loaded archive-group index ({group_hash}): {count} entries");
                        if let Some(cw) = save_indices_to {
                            let _ = cw.write_cdn_index(group_hash, &bytes);
                        }
                        loaded_group = true;
                    }
                    Err(e) => {
                        eprintln!("archive-group index parse failed ({e}), falling back to per-archive indices...");
                    }
                }
            }
            Err(_) => {
                // Not all CDNs serve archive-group; fall back to individual archive indices.
            }
        }
    }

    if !loaded_group && !archives.is_empty() {
        let pb = ProgressBar::new(archives.len() as u64);
        pb.set_style(
            ProgressStyle::with_template(
                "{msg} [{bar:40.cyan/blue}] {pos}/{len} ({eta})",
            )?
            .progress_chars("=> "),
        );
        pb.set_message("Loading CDN indices");

        let client = b.client.clone();
        let results: Vec<(usize, String, Result<Vec<u8>>)> = stream::iter(
            archives.iter().enumerate().map(|(i, h)| (i, h.clone())),
        )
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

        let mut total_entries = 0usize;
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
        eprintln!(
            "Loaded {} archive indices ({total_entries} indexed entries)",
            archives.len()
        );
    }

    // Optional file-index for loose files
    if let Some(fi_hash) = b.cdn_config.get("file-index").map(|s| first_token(s))
        && !fi_hash.is_empty()
        && let Ok(bytes) = b.client.fetch_bytes("data", fi_hash, ".index").await
    {
        if let Some(cw) = save_indices_to {
            let _ = cw.write_cdn_index(fi_hash, &bytes);
        }
        if let Ok(n) = parse_cdn_index(&bytes, None, &mut index_map) {
            eprintln!("Loaded file-index ({fi_hash}): {n} loose entries");
        }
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

pub struct DownloadOptions {
    pub output_dir: PathBuf,
    pub mode: OutputMode,
    pub tags: Vec<String>,
    pub concurrency: usize,
    pub verify_md5: bool,
    pub data_dir_override: Option<String>,
}

pub async fn download_build(b: &ResolvedBuild, opts: &DownloadOptions) -> Result<()> {
    fs::create_dir_all(&opts.output_dir)
        .with_context(|| format!("failed to create output directory {}", opts.output_dir.display()))?;

    let do_extract = matches!(opts.mode, OutputMode::Extract | OutputMode::Both);
    let do_casc = matches!(opts.mode, OutputMode::Casc | OutputMode::Both);

    let data_dir = opts
        .data_dir_override
        .clone()
        .or_else(|| b.product_info.as_ref().map(|p| p.data_dir.clone()))
        .unwrap_or_else(|| "Data".to_string());

    let mut casc_writer = if do_casc {
        let mut cw = CascWriter::new(&opts.output_dir, &data_dir)?;
        cw.write_config(&b.cdn_config_hash, &b.cdn_config_raw)?;
        cw.write_config(&b.build_config_hash, &b.build_config_raw)?;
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

    let (archives, index_map) =
        load_cdn_indices(b, opts.concurrency, casc_writer.as_ref()).await?;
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
                .filter(|(i, _)| mask[*i])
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
                    let pb = pb.clone();
                    async move {
                        let blte = fetch_ekey_blte(&client, &archives, &index_map, &ekey)
                            .await
                            .with_context(|| format!("fetch failed for '{}'", entry.path))?;
                        let decoded = decode_blte(&blte)
                            .with_context(|| format!("BLTE decode failed for '{}'", entry.path))?;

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

                        // Prevent path traversal outside output_dir
                        let rel = entry.path.trim_start_matches('/');
                        let dest = output_dir.join(rel);
                        if !dest.starts_with(&output_dir) {
                            bail!("unsafe install path '{}'", entry.path);
                        }
                        if let Some(parent) = dest.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&dest, &decoded)?;
                        pb.inc(entry.file_size as u64);

                        Ok::<(Key16, Option<Vec<u8>>), anyhow::Error>((
                            ekey,
                            if keep_blte_for_casc { Some(blte) } else { None },
                        ))
                    }
                })
                .buffer_unordered(opts.concurrency);

            let mut extracted_ok = 0usize;
            let mut extracted_err = 0usize;
            while let Some(res) = results.next().await {
                match res {
                    Ok((ekey, maybe_blte)) => {
                        extracted_ok += 1;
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
                        let pb = pb.clone();
                        async move {
                            let blte =
                                fetch_ekey_blte(&client, &archives, &index_map, &entry.ekey).await?;
                            pb.inc(entry.file_size);
                            Ok::<(Key16, Vec<u8>), anyhow::Error>((entry.ekey, blte))
                        }
                    })
                    .buffer_unordered(opts.concurrency);

                let mut casc_ok = 0usize;
                let mut casc_err = 0usize;
                while let Some(res) = results.next().await {
                    match res {
                        Ok((ekey, blte)) => {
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
        let install_key = b
            .install_ekey
            .map(hex::encode)
            .unwrap_or_default();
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
            &b.version_row.keyring,
            &b.product,
        )?;
        eprintln!(
            "Wrote CASC storage to {} and .build.info",
            opts.output_dir.join(&data_dir).display()
        );
    }

    Ok(())
}

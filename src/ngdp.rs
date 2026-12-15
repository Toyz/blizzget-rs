use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ProductConfigInfo {
    pub product: String,
    pub display_name: Option<String>,
    pub data_dir: String,
    pub subfolder: Option<String>,
    pub supported_locales: Vec<String>,
}

impl ProductConfigInfo {
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read product config {}", path.display()))?;
        Self::from_json_str(&text)
    }

    pub fn from_json_str(text: &str) -> Result<Self> {
        let v: Value = serde_json::from_str(text).context("invalid ProductConfig JSON")?;
        let all_cfg = v
            .pointer("/all/config")
            .context("missing /all/config in ProductConfig JSON")?;

        let product = all_cfg
            .get("product")
            .and_then(|x| x.as_str())
            .context("missing /all/config/product in ProductConfig JSON")?
            .to_string();

        let data_dir = all_cfg
            .get("data_dir")
            .and_then(|x| x.as_str())
            .unwrap_or("Data")
            .trim_end_matches('/')
            .to_string();

        let subfolder = all_cfg
            .get("shared_container_default_subfolder")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());

        let supported_locales = all_cfg
            .get("supported_locales")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let display_name = v
            .pointer("/enus/config/install")
            .and_then(|x| x.as_array())
            .and_then(|arr| {
                arr.iter().find_map(|item| {
                    item.pointer("/add_remove_programs_key/display_name")
                        .and_then(|s| s.as_str())
                        .map(|s| s.to_string())
                })
            })
            .or_else(|| {
                all_cfg
                    .pointer("/form/game_dir/dirname")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
            });

        Ok(Self {
            product,
            display_name,
            data_dir,
            subfolder,
            supported_locales,
        })
    }
}

#[derive(Debug, Clone)]
pub struct VersionRow {
    pub region: String,
    pub build_config: String,
    pub cdn_config: String,
    pub keyring: String,
    pub build_id: u32,
    pub versions_name: String,
    pub product_config: String,
}

#[derive(Debug, Clone)]
pub struct CdnRow {
    pub region: String,
    pub path: String,
    pub hosts: Vec<String>,
    pub config_path: String,
}

pub type KvConfig = HashMap<String, String>;

pub fn parse_kv_config(text: &str) -> KvConfig {
    let mut map = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(" = ") {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

pub fn parse_bpsv(text: &str) -> Vec<HashMap<String, String>> {
    let mut headers: Vec<String> = Vec::new();
    let mut rows = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("##") {
            continue;
        }
        if headers.is_empty() {
            headers = trimmed
                .split('|')
                .map(|col| col.split('!').next().unwrap_or(col).to_string())
                .collect();
            continue;
        }
        let values: Vec<&str> = trimmed.split('|').collect();
        let mut row = HashMap::new();
        for (i, h) in headers.iter().enumerate() {
            if let Some(&val) = values.get(i) {
                row.insert(h.clone(), val.to_string());
            }
        }
        rows.push(row);
    }

    rows
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct NgdpClient {
    http: Client,
    pub product: String,
    pub region: String,
    pub cdn_path: String,
    pub config_path: String,
    pub hosts: Vec<String>,
}

impl NgdpClient {
    pub fn build_http() -> Result<Client> {
        Client::builder()
            .user_agent("blizzget-rs/0.1")
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(32)
            .build()
            .context("failed to initialize HTTP client")
    }

    pub async fn fetch_patch_table(
        http: &Client,
        product: &str,
        region: &str,
        table: &str,
    ) -> Result<String> {
        let urls = [
            format!("http://{region}.patch.battle.net:1119/{product}/{table}"),
            format!("http://us.patch.battle.net:1119/{product}/{table}"),
            format!("https://{region}.version.battle.net/v2/products/{product}/{table}"),
        ];
        let mut last_err = None;
        for url in &urls {
            match http.get(url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let body = resp.text().await?;
                    if !body.contains("No matched data") && body.contains('|') {
                        return Ok(body);
                    }
                    last_err = Some(anyhow::anyhow!("unexpected response from {url}: {body}"));
                }
                Ok(resp) => {
                    last_err = Some(anyhow::anyhow!("HTTP {} from {url}", resp.status()));
                }
                Err(e) => {
                    last_err = Some(anyhow::anyhow!("{url}: {e}"));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to fetch {table} for {product}")))
    }

    pub async fn fetch_versions(
        http: &Client,
        product: &str,
        region: &str,
    ) -> Result<Vec<VersionRow>> {
        let body = Self::fetch_patch_table(http, product, region, "versions").await?;
        let mut out = Vec::new();
        for row in parse_bpsv(&body) {
            let reg = row.get("Region").cloned().unwrap_or_default();
            if reg.is_empty() {
                continue;
            }
            out.push(VersionRow {
                region: reg,
                build_config: row.get("BuildConfig").cloned().unwrap_or_default(),
                cdn_config: row.get("CDNConfig").cloned().unwrap_or_default(),
                keyring: row.get("KeyRing").cloned().unwrap_or_default(),
                build_id: row.get("BuildId").and_then(|s| s.parse().ok()).unwrap_or(0),
                versions_name: row.get("VersionsName").cloned().unwrap_or_default(),
                product_config: row.get("ProductConfig").cloned().unwrap_or_default(),
            });
        }
        if out.is_empty() {
            bail!("no version rows returned for product '{product}'");
        }
        Ok(out)
    }

    pub async fn fetch_cdns(http: &Client, product: &str, region: &str) -> Result<Vec<CdnRow>> {
        let body = Self::fetch_patch_table(http, product, region, "cdns").await?;
        let mut out = Vec::new();
        for row in parse_bpsv(&body) {
            let reg = row.get("Name").cloned().unwrap_or_default();
            if reg.is_empty() {
                continue;
            }
            let hosts: Vec<String> = row
                .get("Hosts")
                .map(|h| h.split_whitespace().map(|s| s.to_string()).collect())
                .unwrap_or_default();
            out.push(CdnRow {
                region: reg,
                path: row.get("Path").cloned().unwrap_or_default(),
                hosts,
                config_path: row
                    .get("ConfigPath")
                    .cloned()
                    .unwrap_or_else(|| "tpr/configs/data".to_string()),
            });
        }
        if out.is_empty() {
            bail!("no CDN rows returned for product '{product}'");
        }
        Ok(out)
    }

    pub fn new(http: Client, product: String, region: String, cdn: &CdnRow) -> Self {
        // Put us.cdn.blizzard.com / regional cdn hosts before level3 if present, keeping all as fallbacks.
        let mut hosts = cdn.hosts.clone();
        hosts.sort_by_key(|h| if h.contains("cdn.blizzard.com") { 0 } else { 1 });
        Self {
            http,
            product,
            region,
            cdn_path: cdn.path.clone(),
            config_path: cdn.config_path.clone(),
            hosts,
        }
    }

    fn build_url(&self, host: &str, kind: &str, hash: &str, suffix: &str) -> String {
        format!(
            "http://{host}/{}/{kind}/{}/{}/{hash}{suffix}",
            self.cdn_path,
            &hash[0..2],
            &hash[2..4]
        )
    }

    pub async fn fetch_bytes(&self, kind: &str, hash: &str, suffix: &str) -> Result<Vec<u8>> {
        if hash.len() < 4 {
            bail!("invalid hash '{hash}'");
        }
        let mut last_err = None;
        for attempt in 0..3 {
            for host in &self.hosts {
                let url = self.build_url(host, kind, hash, suffix);
                match self.http.get(&url).send().await {
                    Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                        Ok(bytes) => return Ok(bytes.to_vec()),
                        Err(e) => {
                            last_err = Some(anyhow::anyhow!("{url} body read failed: {e}"));
                        }
                    },
                    Ok(resp) => {
                        last_err = Some(anyhow::anyhow!("HTTP {} for {url}", resp.status()));
                    }
                    Err(e) => {
                        last_err = Some(anyhow::anyhow!("{url}: {e}"));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(250 * (attempt + 1))).await;
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to fetch {kind}/{hash}{suffix}")))
    }

    pub async fn fetch_range(&self, hash: &str, offset: u64, size: u32) -> Result<Vec<u8>> {
        self.fetch_range_kind("data", hash, offset, size).await
    }

    pub async fn fetch_range_kind(
        &self,
        kind: &str,
        hash: &str,
        offset: u64,
        size: u32,
    ) -> Result<Vec<u8>> {
        if hash.len() < 4 || size == 0 {
            bail!("invalid range request: kind={kind} hash={hash} offset={offset} size={size}");
        }
        let end = offset + (size as u64) - 1;
        let range_hdr = format!("bytes={offset}-{end}");
        let mut last_err = None;

        for attempt in 0..3 {
            for host in &self.hosts {
                let url = self.build_url(host, kind, hash, "");
                match self
                    .http
                    .get(&url)
                    .header(reqwest::header::RANGE, &range_hdr)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status() == reqwest::StatusCode::PARTIAL_CONTENT => {
                        match resp.bytes().await {
                            Ok(bytes) if bytes.len() == size as usize => {
                                return Ok(bytes.to_vec());
                            }
                            Ok(bytes) => {
                                last_err = Some(anyhow::anyhow!(
                                    "short range response from {url}: expected {size}, got {}",
                                    bytes.len()
                                ));
                            }
                            Err(e) => {
                                last_err =
                                    Some(anyhow::anyhow!("{url} range body read failed: {e}"));
                            }
                        }
                    }
                    Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                        Ok(bytes) => {
                            let start = offset as usize;
                            let finish = start + size as usize;
                            if finish <= bytes.len() {
                                return Ok(bytes[start..finish].to_vec());
                            }
                            last_err = Some(anyhow::anyhow!(
                                "200 OK body shorter than requested range from {url}"
                            ));
                        }
                        Err(e) => {
                            last_err = Some(anyhow::anyhow!("{url} body read failed: {e}"));
                        }
                    },
                    Ok(resp) => {
                        last_err = Some(anyhow::anyhow!(
                            "HTTP {} for {url} ({range_hdr})",
                            resp.status()
                        ));
                    }
                    Err(e) => {
                        last_err = Some(anyhow::anyhow!("{url}: {e}"));
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(250 * (attempt + 1))).await;
        }

        Err(last_err
            .unwrap_or_else(|| anyhow::anyhow!("failed range fetch {kind}/{hash} {range_hdr}")))
    }

    pub async fn fetch_config(&self, hash: &str) -> Result<(Vec<u8>, KvConfig)> {
        let raw = self.fetch_bytes("config", hash, "").await?;
        let text = String::from_utf8_lossy(&raw);
        let parsed = parse_kv_config(&text);
        Ok((raw, parsed))
    }
}

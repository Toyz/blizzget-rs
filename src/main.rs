mod blte;
mod casc;
mod downloader;
mod encoding;
mod index;
mod manifest;
mod ngdp;
mod patch;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

use crate::downloader::{
    DownloadOptions, OutputMode, ResolveOptions, download_build, print_build_info, resolve_build,
};

#[derive(Parser, Debug)]
#[command(
    name = "blizzget",
    version,
    about = "Modern Rust CLI rework of blizzget — Blizzard NGDP/TACT/CASC build inspector and downloader"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Inspect a Blizzard product or ProductConfig file (versions, build config, tags, files)
    Info {
        /// TACT product code (e.g. prott, pro, prot, wow, s2)
        #[arg(short, long)]
        product: Option<String>,

        /// Path to a Blizzard ProductConfig JSON file (extracts product code & data_dir automatically)
        #[arg(short = 'c', long)]
        product_config: Option<PathBuf>,

        /// Region (us, eu, kr, tw, cn)
        #[arg(short, long, default_value = "us")]
        region: String,

        /// Override BuildConfig hash
        #[arg(long)]
        build_config: Option<String>,

        /// Override CDNConfig hash
        #[arg(long)]
        cdn_config: Option<String>,

        /// List all files in the Install manifest
        #[arg(short, long)]
        list_files: bool,
    },

    /// Download and/or extract a Blizzard NGDP build directly from CDN
    Download {
        /// TACT product code (e.g. prott, pro, prot, wow, s2)
        #[arg(short, long)]
        product: Option<String>,

        /// Path to a Blizzard ProductConfig JSON file (extracts product code & data_dir automatically)
        #[arg(short = 'c', long)]
        product_config: Option<PathBuf>,

        /// Region (us, eu, kr, tw, cn)
        #[arg(short, long, default_value = "us")]
        region: String,

        /// Output directory
        #[arg(short, long)]
        output: PathBuf,

        /// Output mode: extract (install files), casc (CASC storage), or both
        #[arg(short, long, value_enum, default_value_t = OutputMode::Both)]
        mode: OutputMode,

        /// Comma-separated tag filter (e.g. Windows,x86_64,enUS). Omit to download all tags.
        #[arg(short, long, value_delimiter = ',')]
        tags: Vec<String>,

        /// Maximum concurrent HTTP requests
        #[arg(short = 'j', long, default_value_t = 16)]
        concurrency: usize,

        /// Override BuildConfig hash
        #[arg(long)]
        build_config: Option<String>,

        /// Override CDNConfig hash
        #[arg(long)]
        cdn_config: Option<String>,

        /// Override CASC data directory relative to output (e.g. data/casc or Data)
        #[arg(long)]
        data_dir: Option<String>,

        /// Skip MD5 verification of extracted files against CKey
        #[arg(long)]
        no_verify: bool,

        /// Existing local install directory to reuse unchanged files and apply ZBSDIFF1 delta patches from
        #[arg(long)]
        from: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Info {
            product,
            product_config,
            region,
            build_config,
            cdn_config,
            list_files,
        } => {
            let opts = ResolveOptions {
                product,
                product_config,
                region,
                build_config,
                cdn_config,
            };
            let resolved = resolve_build(&opts).await?;
            print_build_info(&resolved, list_files);
        }
        Commands::Download {
            product,
            product_config,
            region,
            output,
            mode,
            tags,
            concurrency,
            build_config,
            cdn_config,
            data_dir,
            no_verify,
            from,
        } => {
            let resolve_opts = ResolveOptions {
                product,
                product_config,
                region,
                build_config,
                cdn_config,
            };
            let resolved = resolve_build(&resolve_opts).await?;
            print_build_info(&resolved, false);
            println!();
            let dl_opts = DownloadOptions {
                output_dir: output,
                mode,
                tags,
                concurrency: concurrency.max(1),
                verify_md5: !no_verify,
                data_dir_override: data_dir,
                patch_from: from,
            };
            download_build(&resolved, &dl_opts).await?;
        }
    }

    Ok(())
}

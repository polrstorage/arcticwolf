//! Read an NFSv3 file over TCP.
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use arcticwolf::client::Client;
use clap::{Parser, Subcommand};
use tokio::io::AsyncWriteExt;

#[derive(Parser)]
#[command(about)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a file beneath the export to standard output.
    Cat {
        /// MOUNTv3 TCP endpoint (host:port).
        #[arg(long)]
        mount_addr: String,
        /// NFSv3 TCP endpoint (host:port).
        #[arg(long)]
        nfs_addr: String,
        /// Export path, for example /data.
        #[arg(long)]
        export: String,
        /// File path relative to the export.
        path: String,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let Command::Cat {
        mount_addr,
        nfs_addr,
        export,
        path,
    } = Args::parse().command;
    let components = path.split('/');
    ensure!(
        components
            .clone()
            .all(|part| !matches!(part, "" | "." | "..")),
        "expected a relative file path within the export"
    );
    let mut client = Client::new(&mount_addr, &nfs_addr, Duration::from_secs(5))?;
    let mut handle = client
        .mount(&export)
        .await
        .with_context(|| format!("mount {export}"))?;
    for part in components {
        handle = client
            .lookup(&handle, part)
            .await
            .with_context(|| format!("lookup {part}"))?;
    }
    let mut out = tokio::io::stdout();
    client
        .copy_to(&handle, &mut out)
        .await
        .with_context(|| format!("read {path}"))?;
    out.flush().await?;
    Ok(())
}

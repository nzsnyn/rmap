use anyhow::Context;
use clap::Parser;
use rmap_cli::{run_scan, Args};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let run = run_scan(&args).await.context("scan failed")?;

    if !args.quiet {
        println!("{}", run.normal);
    }
    Ok(())
}

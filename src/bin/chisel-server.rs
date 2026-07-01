mod common;

use anyhow::Result;
use chisel_rs::crypto::write_chisel_key_file;
use chisel_rs::protocol::BUILD_VERSION;
use chisel_rs::runtime::{ServerConfig, run_server as run_async_server};
use clap::Parser;
use common::{PidFile, parse_duration, run_until_interrupt};
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "chisel-server",
    version = BUILD_VERSION,
    about = "Chisel server: WebSocket SSH tunnel endpoint"
)]
struct ServerArgs {
    #[arg(long)]
    host: Option<String>,
    #[arg(short = 'p', long)]
    port: Option<String>,
    #[arg(long)]
    key: Option<String>,
    #[arg(long)]
    keygen: Option<String>,
    #[arg(long)]
    keyfile: Option<String>,
    #[arg(long)]
    authfile: Option<String>,
    #[arg(long)]
    auth: Option<String>,
    #[arg(long, default_value = "25s", value_parser = parse_duration)]
    keepalive: Duration,
    #[arg(long, alias = "backend")]
    proxy: Option<String>,
    #[arg(long)]
    socks5: bool,
    #[arg(long)]
    reverse: bool,
    #[arg(long = "tls-key")]
    tls_key: Option<String>,
    #[arg(long = "tls-cert")]
    tls_cert: Option<String>,
    #[arg(long = "tls-domain")]
    tls_domains: Vec<String>,
    #[arg(long = "tls-ca")]
    tls_ca: Option<String>,
    #[arg(long)]
    pid: bool,
    #[arg(short = 'v')]
    verbose: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = ServerArgs::parse();
    if let Some(path) = args.keygen {
        let seed = args.key.or_else(env_any_key).unwrap_or_default();
        write_chisel_key_file(&path, &seed)?;
        return Ok(());
    }
    let _pid_file = PidFile::maybe_create(args.pid)?;
    let config = ServerConfig {
        host: args
            .host
            .or_else(|| std::env::var("HOST").ok())
            .unwrap_or_else(|| "0.0.0.0".to_string()),
        port: args
            .port
            .or_else(|| std::env::var("PORT").ok())
            .unwrap_or_else(|| "8080".to_string()),
        key_file: args.keyfile.or_else(env_any_key_file),
        key_seed: args.key.or_else(env_any_key),
        auth: args.auth.or_else(|| std::env::var("AUTH").ok()),
        auth_file: args.authfile.or_else(|| std::env::var("AUTH_FILE").ok()),
        proxy: args.proxy,
        tls_cert: args.tls_cert,
        tls_key: args.tls_key,
        tls_domains: args.tls_domains,
        tls_ca: args.tls_ca,
        keepalive: args.keepalive,
        reverse: args.reverse,
        socks5: args.socks5,
    };
    run_until_interrupt(run_async_server(config)).await
}

fn env_any_key() -> Option<String> {
    std::env::var("KEY")
        .ok()
        .or_else(|| std::env::var("CHISEL_KEY").ok())
}

fn env_any_key_file() -> Option<String> {
    std::env::var("KEY_FILE")
        .ok()
        .or_else(|| std::env::var("CHISEL_KEY_FILE").ok())
}

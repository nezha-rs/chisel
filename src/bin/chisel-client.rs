mod common;

use anyhow::Result;
use chisel_rs::protocol::BUILD_VERSION;
use chisel_rs::runtime::{ClientConfig, run_client as run_async_client};
use chisel_rs::settings::Remote;
use common::{PidFile, parse_duration, run_until_interrupt};
use std::time::Duration;

#[derive(Debug, Default)]
struct ClientArgs {
    fingerprint: Option<String>,
    auth: Option<String>,
    keepalive: Duration,
    max_retry_count: i32,
    max_retry_interval: Option<Duration>,
    proxy: Option<String>,
    headers: Vec<String>,
    hostname: Option<String>,
    sni: Option<String>,
    tls_ca: Option<String>,
    tls_skip_verify: bool,
    tls_key: Option<String>,
    tls_cert: Option<String>,
    pid: bool,
    verbose: bool,
    server: String,
    remotes: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = parse_args()?;
    if args.remotes.is_empty() {
        anyhow::bail!("A server and least one remote is required");
    }
    let _pid_file = PidFile::maybe_create(args.pid)?;
    let remotes = args
        .remotes
        .iter()
        .map(|r| {
            Remote::decode(r).map_err(|err| anyhow::anyhow!("Failed to decode remote '{r}': {err}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let config = client_config_from_args(args, remotes)?;
    run_until_interrupt(run_async_client(config)).await
}

fn parse_args() -> Result<ClientArgs> {
    let mut args = ClientArgs {
        keepalive: Duration::from_secs(25),
        max_retry_count: -1,
        ..ClientArgs::default()
    };
    let mut positionals = Vec::new();
    let mut raw = std::env::args().skip(1).peekable();
    while let Some(arg) = raw.next() {
        if arg == "--" {
            positionals.extend(raw);
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            positionals.push(arg);
            positionals.extend(raw);
            break;
        }
        let (name, inline_value) = split_option(&arg);
        match name {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("{BUILD_VERSION}");
                std::process::exit(0);
            }
            "-v" => args.verbose = true,
            "--tls-skip-verify" => args.tls_skip_verify = true,
            "--pid" => args.pid = true,
            "--fingerprint" => args.fingerprint = Some(option_value(name, inline_value, &mut raw)?),
            "--auth" => args.auth = Some(option_value(name, inline_value, &mut raw)?),
            "--keepalive" => {
                args.keepalive = parse_duration(&option_value(name, inline_value, &mut raw)?)
                    .map_err(|err| anyhow::anyhow!("invalid --keepalive: {err}"))?;
            }
            "--max-retry-count" => {
                args.max_retry_count = option_value(name, inline_value, &mut raw)?
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid --max-retry-count"))?;
            }
            "--max-retry-interval" => {
                args.max_retry_interval = Some(
                    parse_duration(&option_value(name, inline_value, &mut raw)?)
                        .map_err(|err| anyhow::anyhow!("invalid --max-retry-interval: {err}"))?,
                );
            }
            "--proxy" => args.proxy = Some(option_value(name, inline_value, &mut raw)?),
            "--header" => args
                .headers
                .push(option_value(name, inline_value, &mut raw)?),
            "--hostname" => args.hostname = Some(option_value(name, inline_value, &mut raw)?),
            "--sni" => args.sni = Some(option_value(name, inline_value, &mut raw)?),
            "--tls-ca" => args.tls_ca = Some(option_value(name, inline_value, &mut raw)?),
            "--tls-key" => args.tls_key = Some(option_value(name, inline_value, &mut raw)?),
            "--tls-cert" => args.tls_cert = Some(option_value(name, inline_value, &mut raw)?),
            _ => anyhow::bail!("unknown option '{name}'"),
        }
        if inline_value.is_some()
            && matches!(name, "-v" | "--tls-skip-verify" | "--pid" | "-h" | "--help")
        {
            anyhow::bail!("option '{name}' does not accept a value");
        }
    }
    let Some(server) = positionals.first().cloned() else {
        anyhow::bail!("A server and least one remote is required");
    };
    args.server = server;
    args.remotes = positionals.into_iter().skip(1).collect();
    Ok(args)
}

fn split_option(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (arg, None),
    }
}

fn option_value(
    name: &str,
    inline_value: Option<&str>,
    raw: &mut impl Iterator<Item = String>,
) -> Result<String> {
    if let Some(value) = inline_value {
        return Ok(value.to_string());
    }
    raw.next()
        .ok_or_else(|| anyhow::anyhow!("option '{name}' requires a value"))
}

fn print_help() {
    println!(
        "Chisel client: local and reverse TCP/UDP tunnels over HTTP/WebSocket SSH\n\n\
Usage: chisel-client [OPTIONS] <SERVER> [REMOTES]...\n\n\
Options:\n\
      --fingerprint <FINGERPRINT>\n\
      --auth <AUTH>\n\
      --keepalive <KEEPALIVE>                    [default: 25s]\n\
      --max-retry-count <MAX_RETRY_COUNT>        [default: -1]\n\
      --max-retry-interval <MAX_RETRY_INTERVAL>\n\
      --proxy <PROXY>\n\
      --header <HEADER>\n\
      --hostname <HOSTNAME>\n\
      --sni <SNI>\n\
      --tls-ca <TLS_CA>\n\
      --tls-skip-verify\n\
      --tls-key <TLS_KEY>\n\
      --tls-cert <TLS_CERT>\n\
      --pid\n\
  -v\n\
  -h, --help                                     Print help\n\
  -V, --version                                  Print version"
    );
}

fn client_config_from_args(args: ClientArgs, remotes: Vec<Remote>) -> Result<ClientConfig> {
    let hostname = args.hostname;
    let tls_server_name = args.sni.or_else(|| hostname.clone());
    let max_retry_interval = args
        .max_retry_interval
        .filter(|interval| *interval >= Duration::from_secs(1))
        .unwrap_or_else(|| Duration::from_secs(5 * 60));
    Ok(ClientConfig {
        server: args.server,
        remotes,
        auth: args.auth.or_else(|| std::env::var("AUTH").ok()),
        fingerprint: args.fingerprint,
        proxy: args.proxy,
        headers: client_headers(args.headers, hostname)?,
        tls_skip_verify: args.tls_skip_verify,
        tls_server_name,
        tls_ca: args.tls_ca,
        tls_cert: args.tls_cert,
        tls_key: args.tls_key,
        keepalive: args.keepalive,
        max_retry_count: args.max_retry_count,
        max_retry_interval,
    })
}

fn client_headers(headers: Vec<String>, hostname: Option<String>) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for header in headers {
        let Some((name, value)) = header.split_once(':') else {
            anyhow::bail!("invalid header '{header}', expected 'Name: Value'");
        };
        let name = name.trim();
        if name.is_empty() {
            anyhow::bail!("invalid header '{header}', empty name");
        }
        out.push((name.to_string(), value.trim_start().to_string()));
    }
    if let Some(hostname) = hostname {
        out.push(("Host".to_string(), hostname));
    }
    Ok(out)
}

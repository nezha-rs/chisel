use anyhow::Context;
use std::net::SocketAddr;
use tokio::net::{TcpStream, lookup_host};

pub fn filter_ipv4_addrs<I>(addrs: I, target: &str) -> anyhow::Result<Vec<SocketAddr>>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let addrs: Vec<_> = addrs.into_iter().filter(SocketAddr::is_ipv4).collect();
    if addrs.is_empty() {
        anyhow::bail!("IPv4-only mode: no IPv4 address found for {target}");
    }
    Ok(addrs)
}

pub async fn resolve_ipv4_addrs(target: &str) -> anyhow::Result<Vec<SocketAddr>> {
    let addrs = lookup_host(target)
        .await
        .with_context(|| format!("resolve {target}"))?;
    filter_ipv4_addrs(addrs, target)
}

pub async fn connect_tcp_ipv4(target: &str, action: &str) -> anyhow::Result<TcpStream> {
    let addrs = resolve_ipv4_addrs(target).await?;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(anyhow::Error::new(err)),
        }
    }
    Err(last_err
        .unwrap_or_else(|| {
            anyhow::anyhow!("IPv4-only mode: no reachable IPv4 address for {target}")
        })
        .context(format!("{action} {target}")))
}

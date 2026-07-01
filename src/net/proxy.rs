use anyhow::Context;
use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

const SOCKS_VERSION: u8 = 0x05;
const SOCKS_METHOD_NO_AUTH: u8 = 0x00;
const SOCKS_METHOD_USER_PASS: u8 = 0x02;
const SOCKS_CMD_CONNECT: u8 = 0x01;
const SOCKS_ATYP_IPV4: u8 = 0x01;

pub async fn connect_via_proxy(proxy: &str, target: &str) -> anyhow::Result<TcpStream> {
    let url = Url::parse(proxy).context("invalid proxy URL")?;
    if url.scheme().starts_with("socks") {
        connect_socks5(&url, target).await
    } else {
        connect_http_connect(&url, target).await
    }
}

async fn connect_http_connect(proxy: &Url, target: &str) -> anyhow::Result<TcpStream> {
    let proxy_addr = crate::net::ipv4::filter_ipv4_addrs(
        proxy.socket_addrs(|| default_port(proxy.scheme()))?,
        proxy.as_str(),
    )?
    .into_iter()
    .next()
    .ok_or_else(|| anyhow::anyhow!("proxy URL has no IPv4 socket address"))?;
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let host = proxy
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("proxy URL missing host"))?;
    let proxy_host = match proxy.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let connect_target = first_ipv4_target(target).await?;
    let mut request = format!(
        "CONNECT {connect_target} HTTP/1.1\r\nHost: {connect_target}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if !proxy.username().is_empty() {
        let pass = proxy.password().unwrap_or("");
        let credentials = format!("{}:{pass}", proxy.username());
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
        request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    let _ = proxy_host;
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;

    let response = read_http_head(&mut stream).await?;
    let status = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid proxy response"))?;
    if !(200..300).contains(&status) {
        anyhow::bail!("proxy CONNECT failed with status {status}");
    }
    Ok(stream)
}

async fn connect_socks5(proxy: &Url, target: &str) -> anyhow::Result<TcpStream> {
    if proxy.scheme() != "socks" && proxy.scheme() != "socks5h" {
        anyhow::bail!(
            "unsupported socks proxy type: {}:// (only socks5h:// or socks:// is supported)",
            proxy.scheme()
        );
    }
    let proxy_addr =
        crate::net::ipv4::filter_ipv4_addrs(proxy.socket_addrs(|| Some(1080))?, proxy.as_str())?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("proxy URL has no IPv4 socket address"))?;
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let has_auth = !proxy.username().is_empty();
    if has_auth {
        stream
            .write_all(&[
                SOCKS_VERSION,
                2,
                SOCKS_METHOD_NO_AUTH,
                SOCKS_METHOD_USER_PASS,
            ])
            .await?;
    } else {
        stream
            .write_all(&[SOCKS_VERSION, 1, SOCKS_METHOD_NO_AUTH])
            .await?;
    }
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method[0] != SOCKS_VERSION {
        anyhow::bail!("invalid SOCKS proxy version");
    }
    match method[1] {
        SOCKS_METHOD_NO_AUTH => {}
        SOCKS_METHOD_USER_PASS if has_auth => authenticate_socks5(&mut stream, proxy).await?,
        0xff => anyhow::bail!("SOCKS proxy rejected authentication methods"),
        method => anyhow::bail!("SOCKS proxy selected unsupported auth method {method}"),
    }

    let target_addr = first_ipv4_socket_addr(target).await?;
    let mut request = vec![SOCKS_VERSION, SOCKS_CMD_CONNECT, 0, SOCKS_ATYP_IPV4];
    request.extend_from_slice(&match target_addr {
        std::net::SocketAddr::V4(addr) => addr.ip().octets(),
        std::net::SocketAddr::V6(_) => unreachable!("IPv4-only helper returned IPv6 address"),
    });
    request.extend_from_slice(&target_addr.port().to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != SOCKS_VERSION {
        anyhow::bail!("invalid SOCKS proxy reply version");
    }
    if reply[1] != 0 {
        anyhow::bail!("SOCKS proxy CONNECT failed with code {}", reply[1]);
    }
    drain_socks_bind_addr(&mut stream, reply[3]).await?;
    Ok(stream)
}

async fn authenticate_socks5(stream: &mut TcpStream, proxy: &Url) -> anyhow::Result<()> {
    let user = proxy.username().as_bytes();
    let pass = proxy.password().unwrap_or("").as_bytes();
    if user.len() > u8::MAX as usize || pass.len() > u8::MAX as usize {
        anyhow::bail!("SOCKS username/password is too long");
    }
    let mut request = vec![1, user.len() as u8];
    request.extend_from_slice(user);
    request.push(pass.len() as u8);
    request.extend_from_slice(pass);
    stream.write_all(&request).await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply != [1, 0] {
        anyhow::bail!("SOCKS username/password authentication failed");
    }
    Ok(())
}

async fn drain_socks_bind_addr(stream: &mut TcpStream, atyp: u8) -> anyhow::Result<()> {
    match atyp {
        1 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        4 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        _ => anyhow::bail!("unsupported SOCKS bind address type"),
    }
    Ok(())
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "https" => Some(443),
        _ => Some(80),
    }
}

async fn first_ipv4_target(target: &str) -> anyhow::Result<String> {
    let addr = first_ipv4_socket_addr(target).await?;
    Ok(addr.to_string())
}

async fn first_ipv4_socket_addr(target: &str) -> anyhow::Result<std::net::SocketAddr> {
    crate::net::ipv4::resolve_ipv4_addrs(target)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("IPv4-only mode: no IPv4 address found for {target}"))
}

async fn read_http_head(stream: &mut TcpStream) -> anyhow::Result<String> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            anyhow::bail!("proxy closed before response completed");
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8(bytes)
                .map_err(|err| anyhow::anyhow!("invalid proxy response utf-8: {err}"));
        }
        if bytes.len() > 16 * 1024 {
            anyhow::bail!("proxy response header too large");
        }
    }
}

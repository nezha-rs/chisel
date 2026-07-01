#[cfg(any(
    all(feature = "client-udp", feature = "client-listen"),
    feature = "server"
))]
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xff;
const USER_PASS_AUTH_VERSION: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REP_SUCCEEDED: u8 = 0x00;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

pub enum SocksRequest {
    Connect(String),
    UdpAssociate,
}

#[cfg(any(
    all(feature = "client-udp", feature = "client-listen"),
    feature = "server"
))]
pub struct UdpDatagram {
    pub destination: String,
    pub payload: Vec<u8>,
}

pub async fn accept_connect<S>(stream: &mut S) -> anyhow::Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match accept_request(stream).await? {
        SocksRequest::Connect(destination) => {
            write_connect_reply(stream).await?;
            Ok(destination)
        }
        SocksRequest::UdpAssociate => {
            write_reply(stream, REP_COMMAND_NOT_SUPPORTED).await?;
            anyhow::bail!("SOCKS UDP ASSOCIATE is not valid for TCP connect handling")
        }
    }
}

pub async fn write_connect_reply<S>(stream: &mut S) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    write_reply(stream, REP_SUCCEEDED).await
}

pub async fn accept_request<S>(stream: &mut S) -> anyhow::Result<SocksRequest>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    negotiate_auth(stream, None).await?;
    read_request(stream).await
}

#[cfg(feature = "server")]
pub async fn accept_request_with_auth<S>(
    stream: &mut S,
    expected: Option<(&str, &str)>,
) -> anyhow::Result<SocksRequest>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    negotiate_auth(stream, expected).await?;
    read_request(stream).await
}

#[cfg(any(
    all(feature = "client-udp", feature = "client-listen"),
    feature = "server"
))]
pub async fn write_udp_associate_reply<S>(stream: &mut S, addr: SocketAddr) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    match addr {
        SocketAddr::V4(addr) => {
            let mut reply = vec![SOCKS_VERSION, REP_SUCCEEDED, 0, ATYP_IPV4];
            reply.extend_from_slice(&addr.ip().octets());
            reply.extend_from_slice(&addr.port().to_be_bytes());
            stream.write_all(&reply).await
        }
        SocketAddr::V6(addr) => {
            let mut reply = vec![SOCKS_VERSION, REP_SUCCEEDED, 0, ATYP_IPV6];
            reply.extend_from_slice(&addr.ip().octets());
            reply.extend_from_slice(&addr.port().to_be_bytes());
            stream.write_all(&reply).await
        }
    }
}

async fn negotiate_auth<S>(stream: &mut S, expected: Option<(&str, &str)>) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS_VERSION {
        anyhow::bail!("unsupported SOCKS version");
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if expected.is_some() {
        if methods.contains(&METHOD_USER_PASS) {
            stream.write_all(&[SOCKS_VERSION, METHOD_USER_PASS]).await?;
            return read_user_pass_auth(stream, expected).await;
        }
        stream
            .write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])
            .await?;
        anyhow::bail!("SOCKS client did not offer username/password auth")
    } else if methods.contains(&METHOD_NO_AUTH) {
        stream.write_all(&[SOCKS_VERSION, METHOD_NO_AUTH]).await?;
        Ok(())
    } else if methods.contains(&METHOD_USER_PASS) {
        stream.write_all(&[SOCKS_VERSION, METHOD_USER_PASS]).await?;
        read_user_pass_auth(stream, expected).await
    } else {
        stream
            .write_all(&[SOCKS_VERSION, METHOD_NO_ACCEPTABLE])
            .await?;
        anyhow::bail!("SOCKS client did not offer a supported auth method")
    }
}

async fn read_user_pass_auth<S>(
    stream: &mut S,
    expected: Option<(&str, &str)>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut version = [0u8; 1];
    stream.read_exact(&mut version).await?;
    if version[0] != USER_PASS_AUTH_VERSION {
        stream.write_all(&[USER_PASS_AUTH_VERSION, 0x01]).await?;
        anyhow::bail!("unsupported SOCKS username/password auth version");
    }

    let mut user_len = [0u8; 1];
    stream.read_exact(&mut user_len).await?;
    let mut user = vec![0u8; user_len[0] as usize];
    stream.read_exact(&mut user).await?;

    let mut pass_len = [0u8; 1];
    stream.read_exact(&mut pass_len).await?;
    let mut pass = vec![0u8; pass_len[0] as usize];
    stream.read_exact(&mut pass).await?;

    if let Some((expected_user, expected_pass)) = expected {
        let user = std::str::from_utf8(&user)
            .map_err(|err| anyhow::anyhow!("invalid SOCKS username utf-8: {err}"))?;
        let pass = std::str::from_utf8(&pass)
            .map_err(|err| anyhow::anyhow!("invalid SOCKS password utf-8: {err}"))?;
        if user != expected_user || pass != expected_pass {
            stream.write_all(&[USER_PASS_AUTH_VERSION, 0x01]).await?;
            anyhow::bail!("SOCKS username/password authentication failed");
        }
    }
    stream.write_all(&[USER_PASS_AUTH_VERSION, 0x00]).await?;
    Ok(())
}

async fn read_request<S>(stream: &mut S) -> anyhow::Result<SocksRequest>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS_VERSION {
        anyhow::bail!("unsupported SOCKS request version");
    }
    if header[2] != 0 {
        anyhow::bail!("invalid SOCKS reserved byte");
    }
    let host = match header[3] {
        ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            std::net::Ipv4Addr::from(addr).to_string()
        }
        ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            format!("[{}]", std::net::Ipv6Addr::from(addr))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|err| anyhow::anyhow!("invalid SOCKS domain: {err}"))?
        }
        _ => {
            write_reply(stream, REP_ADDRESS_TYPE_NOT_SUPPORTED).await?;
            anyhow::bail!("unsupported SOCKS address type");
        }
    };
    let port = stream.read_u16().await?;
    match header[1] {
        CMD_CONNECT => Ok(SocksRequest::Connect(format!("{host}:{port}"))),
        CMD_UDP_ASSOCIATE => Ok(SocksRequest::UdpAssociate),
        _ => {
            write_reply(stream, REP_COMMAND_NOT_SUPPORTED).await?;
            anyhow::bail!("unsupported SOCKS command");
        }
    }
}

async fn write_reply<S>(stream: &mut S, reply: u8) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&[SOCKS_VERSION, reply, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await
}

#[cfg(any(
    all(feature = "client-udp", feature = "client-listen"),
    feature = "server"
))]
pub fn decode_udp_datagram(bytes: &[u8]) -> anyhow::Result<UdpDatagram> {
    if bytes.len() < 4 {
        anyhow::bail!("SOCKS UDP packet too short");
    }
    if bytes[0] != 0 || bytes[1] != 0 {
        anyhow::bail!("SOCKS UDP reserved bytes are invalid");
    }
    if bytes[2] != 0 {
        anyhow::bail!("fragmented SOCKS UDP packets are not supported");
    }
    let mut idx = 4;
    let host = match bytes[3] {
        ATYP_IPV4 => {
            if bytes.len() < idx + 4 + 2 {
                anyhow::bail!("SOCKS UDP IPv4 packet too short");
            }
            let addr =
                std::net::Ipv4Addr::new(bytes[idx], bytes[idx + 1], bytes[idx + 2], bytes[idx + 3]);
            idx += 4;
            addr.to_string()
        }
        ATYP_IPV6 => {
            if bytes.len() < idx + 16 + 2 {
                anyhow::bail!("SOCKS UDP IPv6 packet too short");
            }
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&bytes[idx..idx + 16]);
            idx += 16;
            format!("[{}]", std::net::Ipv6Addr::from(addr))
        }
        ATYP_DOMAIN => {
            if bytes.len() < idx + 1 {
                anyhow::bail!("SOCKS UDP domain packet too short");
            }
            let len = bytes[idx] as usize;
            idx += 1;
            if bytes.len() < idx + len + 2 {
                anyhow::bail!("SOCKS UDP domain payload too short");
            }
            let host = String::from_utf8(bytes[idx..idx + len].to_vec())
                .map_err(|err| anyhow::anyhow!("invalid SOCKS UDP domain: {err}"))?;
            idx += len;
            host
        }
        _ => anyhow::bail!("unsupported SOCKS UDP address type"),
    };
    let port = u16::from_be_bytes([bytes[idx], bytes[idx + 1]]);
    idx += 2;
    Ok(UdpDatagram {
        destination: format!("{host}:{port}"),
        payload: bytes[idx..].to_vec(),
    })
}

#[cfg(any(
    all(feature = "client-udp", feature = "client-listen"),
    feature = "server"
))]
pub fn encode_udp_datagram(source: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    let (host, port) = split_host_port(source)?;
    let mut out = vec![0, 0, 0];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(ATYP_IPV4);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>() {
        out.push(ATYP_IPV6);
        out.extend_from_slice(&ip.octets());
    } else {
        if host.len() > u8::MAX as usize {
            anyhow::bail!("SOCKS UDP source host is too long");
        }
        out.push(ATYP_DOMAIN);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(any(
    all(feature = "client-udp", feature = "client-listen"),
    feature = "server"
))]
fn split_host_port(addr: &str) -> anyhow::Result<(&str, u16)> {
    let Some((host, port)) = addr.rsplit_once(':') else {
        anyhow::bail!("SOCKS UDP source missing port");
    };
    Ok((host.trim_matches(['[', ']']), port.parse()?))
}

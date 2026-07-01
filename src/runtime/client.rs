#[cfg(feature = "client-fingerprint")]
use crate::crypto::verify_fingerprint;
use crate::env::{chisel_env_duration, chisel_env_int};
use crate::net::ipv4::connect_tcp_ipv4;
#[cfg(feature = "client-proxy")]
use crate::net::proxy::connect_via_proxy;
use crate::net::ws_stream::{WebSocketIo, websocket_config_from_env};
#[cfg(any(feature = "client-listen", feature = "client-stdio"))]
use crate::protocol::channel_extra_for_destination;
use crate::protocol::destination_from_channel_extra;
use crate::protocol::{BUILD_VERSION, CONFIG_REQUEST, SSH_CHANNEL_TYPE, SSH_CLIENT_VERSION};
use crate::runtime::pipe::pipe_bidirectional;
use crate::runtime::socks;
use crate::settings::{Config as ChiselConfig, Remote, Remotes, parse_auth};
#[cfg(feature = "client-udp")]
use crate::udp_gob::{AsyncUdpPacketDecoder, AsyncUdpPacketEncoder, UdpPacket};
use anyhow::Context;
use http::Request;
use russh::client::{self, Handler};
use russh::{Channel, Limits, SshId};
use std::borrow::Cow;
#[cfg(feature = "client-udp")]
use std::collections::HashMap;
#[cfg(feature = "client-udp")]
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
#[cfg(feature = "client-udp")]
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
#[cfg(feature = "client-listen")]
use tokio::net::TcpListener;
use tokio::net::TcpStream;
#[cfg(feature = "client-udp")]
use tokio::net::UdpSocket;
#[cfg(feature = "client-tls")]
use tokio_rustls::TlsConnector;
#[cfg(feature = "client-tls")]
use tokio_rustls::client::TlsStream;
#[cfg(feature = "client-tls")]
use tokio_rustls::rustls;
use tokio_tungstenite::WebSocketStream;
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::{client::generate_key, derive_accept_key};
use tungstenite::protocol::Role;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server: String,
    pub remotes: Vec<Remote>,
    pub auth: Option<String>,
    pub fingerprint: Option<String>,
    pub proxy: Option<String>,
    pub headers: Vec<(String, String)>,
    pub tls_skip_verify: bool,
    pub tls_server_name: Option<String>,
    pub tls_ca: Option<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub keepalive: Duration,
    pub max_retry_count: i32,
    pub max_retry_interval: Duration,
}

type ClientSession = client::Handle<ChiselClient>;
type StartupSignal = tokio::sync::oneshot::Sender<Result<(), String>>;

#[derive(Clone)]
struct SessionState {
    inner: Arc<tokio::sync::watch::Sender<Option<Arc<ClientSession>>>>,
    current: Arc<tokio::sync::RwLock<Option<Arc<ClientSession>>>>,
}

impl SessionState {
    fn new() -> Self {
        let (sender, _) = tokio::sync::watch::channel(None);
        Self {
            inner: Arc::new(sender),
            current: Arc::new(tokio::sync::RwLock::new(None)),
        }
    }

    #[cfg(feature = "client-listen")]
    fn subscribe(&self) -> tokio::sync::watch::Receiver<Option<Arc<ClientSession>>> {
        self.inner.subscribe()
    }

    async fn set(&self, session: Option<Arc<ClientSession>>) {
        *self.current.write().await = session.clone();
        let _ = self.inner.send(session);
    }

    #[cfg(feature = "client-listen")]
    async fn current(&self) -> Option<Arc<ClientSession>> {
        self.current.read().await.clone()
    }
}

#[doc(hidden)]
pub struct ChiselClient {
    outbound: bool,
    reverse_socks: bool,
    #[cfg(feature = "client-fingerprint")]
    fingerprint: Option<String>,
}

impl Handler for ChiselClient {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        #[cfg(feature = "client-fingerprint")]
        if let Some(expected) = &self.fingerprint {
            use russh::keys::PublicKeyBase64;
            let blob = _server_public_key.public_key_bytes();
            if let Err(err) = verify_fingerprint(&blob, expected) {
                eprintln!("{err}");
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn should_accept_unknown_server_channel(
        &mut self,
        _id: russh::ChannelId,
        channel_type: &str,
    ) -> bool {
        self.outbound && channel_type == SSH_CHANNEL_TYPE
    }

    async fn server_channel_open_unknown_raw(
        &mut self,
        channel: Channel<russh::client::Msg>,
        channel_type: &str,
        extra_data: &[u8],
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if channel_type != SSH_CHANNEL_TYPE {
            return Ok(());
        }
        let destination = match destination_from_channel_extra(extra_data) {
            Ok(destination) => destination,
            Err(err) => {
                eprintln!("invalid reverse channel destination: {err}");
                return Ok(());
            }
        };
        if destination == "socks" && !self.reverse_socks {
            eprintln!("denied reverse socks channel, no reverse socks remote was configured");
            let _ = channel.close().await;
            return Ok(());
        }
        tokio::spawn(async move {
            if let Err(err) = handle_outbound_channel(channel, destination).await {
                eprintln!("reverse channel failed: {err}");
            }
        });
        Ok(())
    }
}

pub async fn run_client(config: ClientConfig) -> anyhow::Result<()> {
    validate_local_remotes(&config.remotes)?;
    let state = SessionState::new();
    let manager_config = config.clone();
    let manager_state = state.clone();
    let (startup_tx, startup_rx) = tokio::sync::oneshot::channel();
    let manager =
        tokio::spawn(
            async move { session_manager(manager_config, manager_state, startup_tx).await },
        );

    match startup_rx.await {
        Ok(Ok(())) => {
            #[cfg(not(feature = "client-listen"))]
            {
                std::future::pending::<()>().await;
                #[allow(unreachable_code)]
                Ok(())
            }
            #[cfg(feature = "client-listen")]
            {
                let result = bind_forward_remotes(state, config.remotes).await;
                manager.abort();
                result
            }
        }
        Ok(Err(err)) => {
            manager.abort();
            anyhow::bail!(err)
        }
        Err(_) => match manager.await {
            Ok(result) => result,
            Err(err) => Err(anyhow::Error::new(err)).context("session manager stopped"),
        },
    }
}

fn validate_local_remotes(remotes: &[Remote]) -> anyhow::Result<()> {
    #[cfg(not(feature = "client-listen"))]
    if remotes.iter().any(|r| !r.reverse) {
        anyhow::bail!("this chisel-client was built without local listening support");
    }
    #[cfg(not(feature = "client-reverse-tcp"))]
    if remotes.iter().any(|r| r.reverse && !r.socks) {
        anyhow::bail!("this chisel-client was built without reverse TCP forwarding support");
    }
    #[cfg(not(feature = "client-udp"))]
    if remotes.iter().any(|r| r.remote_proto == "udp") {
        anyhow::bail!("this chisel-client was built without UDP support");
    }
    #[cfg(not(feature = "client-stdio"))]
    if remotes.iter().any(|r| r.stdio) {
        anyhow::bail!("this chisel-client was built without stdio support");
    }
    #[cfg(feature = "client-listen")]
    {
        let stdio_count = remotes.iter().filter(|r| !r.reverse && r.stdio).count();
        if stdio_count > 1 {
            anyhow::bail!("only one stdio remote is supported");
        }
        for remote in remotes.iter().filter(|r| !r.reverse && !r.stdio) {
            if !remote.can_listen() {
                anyhow::bail!("Client cannot listen on {remote}");
            }
        }
    }
    Ok(())
}

async fn session_manager(
    config: ClientConfig,
    state: SessionState,
    startup: StartupSignal,
) -> anyhow::Result<()> {
    let mut startup = Some(startup);
    let mut ever_connected = false;
    let mut attempts = 0;
    let mut delay = initial_retry_delay(config.max_retry_interval);
    loop {
        match tokio::time::timeout(ssh_timeout(), connect_configured_session(&config)).await {
            Ok(Ok(session)) => {
                ever_connected = true;
                attempts = 0;
                delay = initial_retry_delay(config.max_retry_interval);
                let session = Arc::new(session);
                state.set(Some(session.clone())).await;
                signal_startup(&mut startup, Ok(()));
                wait_for_session_end(session, config.keepalive).await;
                state.set(None).await;
            }
            Ok(Err(err)) => {
                attempts += 1;
                if !ever_connected && retry_limit_reached(config.max_retry_count, attempts) {
                    let err = err.context("connect failed");
                    signal_startup(&mut startup, Err(format!("{err:#}")));
                    return Err(err);
                }
                state.set(None).await;
                tokio::time::sleep(delay).await;
                delay = next_retry_delay(delay, config.max_retry_interval);
            }
            Err(err) => {
                attempts += 1;
                if !ever_connected && retry_limit_reached(config.max_retry_count, attempts) {
                    let err = anyhow::Error::new(err).context("connect timed out");
                    signal_startup(&mut startup, Err(format!("{err:#}")));
                    return Err(err);
                }
                state.set(None).await;
                tokio::time::sleep(delay).await;
                delay = next_retry_delay(delay, config.max_retry_interval);
            }
        }
    }
}

fn signal_startup(startup: &mut Option<StartupSignal>, result: Result<(), String>) {
    if let Some(sender) = startup.take() {
        let _ = sender.send(result);
    }
}

async fn connect_configured_session(config: &ClientConfig) -> anyhow::Result<ClientSession> {
    let session = connect_ssh(config).await?;
    tokio::time::timeout(config_timeout(), send_config(&session, config))
        .await
        .context("config request timed out")??;
    Ok(session)
}

async fn wait_for_session_end(session: Arc<ClientSession>, keepalive: Duration) {
    if keepalive.is_zero() {
        std::future::pending::<()>().await;
        return;
    }
    let mut ticker = tokio::time::interval(keepalive);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        if !matches!(
            tokio::time::timeout(keepalive, session.send_ping()).await,
            Ok(Ok(()))
        ) {
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "keepalive timeout", "")
                .await;
            return;
        }
    }
}

fn retry_limit_reached(max_retry_count: i32, attempts: i32) -> bool {
    max_retry_count >= 0 && attempts > max_retry_count
}

fn initial_retry_delay(max: Duration) -> Duration {
    Duration::from_millis(100).min(max)
}

fn next_retry_delay(current: Duration, max: Duration) -> Duration {
    current.saturating_mul(2).min(max)
}

#[doc(hidden)]
pub async fn connect_ssh(config: &ClientConfig) -> anyhow::Result<client::Handle<ChiselClient>> {
    #[cfg(not(feature = "client-fingerprint"))]
    if config.fingerprint.is_some() {
        anyhow::bail!("this chisel-client was built without fingerprint verification support");
    }
    let url = websocket_url(&config.server)?;
    let request = websocket_request(&url, config)?;
    let target = websocket_target(&url)?;
    #[cfg(not(feature = "client-proxy"))]
    if config.proxy.is_some() {
        anyhow::bail!("this chisel-client was built without proxy support");
    }
    #[cfg(feature = "client-proxy")]
    let stream = if let Some(proxy) = &config.proxy {
        connect_via_proxy(proxy, &target).await?
    } else {
        connect_tcp_ipv4(&target, "connect server").await?
    };
    #[cfg(not(feature = "client-proxy"))]
    let stream = connect_tcp_ipv4(&target, "connect server").await?;
    configure_tcp_stream(&stream);
    let transport = client_transport_for_url(&url, config, stream).await?;
    let ws = tokio::time::timeout(ws_timeout(), chisel_ws_client_handshake(request, transport))
        .await
        .context("websocket handshake timed out")??;
    let io = WebSocketIo::new(ws);
    let ssh_config = client::Config {
        client_id: SshId::Standard(Cow::Borrowed(SSH_CLIENT_VERSION)),
        limits: ssh_limits(),
        window_size: ssh_window_size(),
        maximum_packet_size: ssh_max_packet_size(),
        channel_buffer_size: ssh_channel_buffer_size(),
        preferred: chisel_preferred(),
        nodelay: tcp_nodelay_enabled(),
        ..Default::default()
    };
    let outbound = config.remotes.iter().any(|r| r.reverse);
    let reverse_socks = config.remotes.iter().any(|r| r.reverse && r.socks);
    let mut session = client::connect_stream(
        Arc::new(ssh_config),
        io,
        ChiselClient {
            outbound,
            reverse_socks,
            #[cfg(feature = "client-fingerprint")]
            fingerprint: config.fingerprint.clone(),
        },
    )
    .await?;
    let (user, pass) = parse_auth(config.auth.as_deref().unwrap_or(""));
    let auth = session.authenticate_password(user, pass).await?;
    if !auth.success() {
        anyhow::bail!("Authentication failed");
    }
    Ok(session)
}

enum ClientTransport {
    Plain(TcpStream),
    #[cfg(feature = "client-tls")]
    Tls(Box<TlsStream<TcpStream>>),
}

async fn client_transport_for_url(
    url: &str,
    config: &ClientConfig,
    stream: TcpStream,
) -> anyhow::Result<ClientTransport> {
    if url.starts_with("wss://") {
        #[cfg(feature = "client-tls")]
        {
            let connector = tls_connector(config)?;
            let server_name = tls_server_name(url, config)?;
            let stream = connector.connect(server_name, stream).await?;
            return Ok(ClientTransport::Tls(Box::new(stream)));
        }
        #[cfg(not(feature = "client-tls"))]
        {
            let _ = config;
            let _ = stream;
            anyhow::bail!("this chisel-client was built without TLS support");
        }
    }
    let _ = config;
    Ok(ClientTransport::Plain(stream))
}

async fn chisel_ws_client_handshake<S>(
    request: Request<()>,
    mut stream: S,
) -> anyhow::Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let key = generate_key();
    let host = request
        .headers()
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| request.uri().authority().map(|a| a.as_str()))
        .ok_or_else(|| anyhow::anyhow!("websocket request missing Host"))?;
    let path = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let mut raw = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {key}\r\n"
    );
    for (name, value) in request.headers() {
        if matches!(
            name.as_str().to_ascii_lowercase().as_str(),
            "host" | "connection" | "upgrade" | "sec-websocket-version" | "sec-websocket-key"
        ) {
            continue;
        }
        raw.push_str(name.as_str());
        raw.push_str(": ");
        raw.push_str(value.to_str()?);
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).await?;

    let mut response = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            anyhow::bail!("websocket handshake closed before response");
        }
        response.extend_from_slice(&buf[..n]);
        if response.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if response.len() > 16 * 1024 {
            anyhow::bail!("websocket handshake response too large");
        }
    }
    let header_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator found")
        + 4;
    let tail = response[header_end..].to_vec();
    verify_chisel_ws_response(&response[..header_end], &key)?;
    if tail.is_empty() {
        Ok(WebSocketStream::from_raw_socket(
            stream,
            Role::Client,
            Some(websocket_config_from_env()),
        )
        .await)
    } else {
        Ok(WebSocketStream::from_partially_read(
            stream,
            tail,
            Role::Client,
            Some(websocket_config_from_env()),
        )
        .await)
    }
}

fn verify_chisel_ws_response(response: &[u8], key: &str) -> anyhow::Result<()> {
    let text = std::str::from_utf8(response)?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty websocket handshake response"))?;
    if !status.contains(" 101 ") {
        anyhow::bail!("websocket upgrade failed: {status}");
    }
    let expected_accept = derive_accept_key(key.as_bytes());
    let mut saw_upgrade = false;
    let mut saw_connection = false;
    let mut accept_ok = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket") {
            saw_upgrade = true;
        }
        if name.eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
        {
            saw_connection = true;
        }
        if name.eq_ignore_ascii_case("sec-websocket-accept") && value == expected_accept {
            accept_ok = true;
        }
    }
    if !saw_upgrade {
        anyhow::bail!("websocket response missing Upgrade: websocket");
    }
    if !saw_connection {
        anyhow::bail!("websocket response missing Connection: Upgrade");
    }
    if !accept_ok {
        anyhow::bail!("websocket response has invalid Sec-WebSocket-Accept");
    }
    Ok(())
}

impl AsyncRead for ClientTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ClientTransport::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(feature = "client-tls")]
            ClientTransport::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            ClientTransport::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(feature = "client-tls")]
            ClientTransport::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ClientTransport::Plain(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(feature = "client-tls")]
            ClientTransport::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            ClientTransport::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(feature = "client-tls")]
            ClientTransport::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

async fn handle_outbound_channel(
    channel: Channel<russh::client::Msg>,
    destination: String,
) -> anyhow::Result<()> {
    if destination == "socks" {
        return handle_outbound_socks_channel(channel).await;
    }
    #[cfg(feature = "client-udp")]
    if destination.ends_with("/udp") {
        return handle_outbound_udp_channel(channel, destination).await;
    }
    #[cfg(not(feature = "client-udp"))]
    if destination.ends_with("/udp") {
        let _ = channel.close().await;
        anyhow::bail!("this chisel-client was built without reverse SOCKS UDP support");
    }
    #[cfg(feature = "client-reverse-tcp")]
    {
        let mut target = connect_tcp_ipv4(&destination, "connect reverse target").await?;
        configure_tcp_stream(&target);
        let mut stream = channel.into_stream();
        let _ = pipe_bidirectional(&mut stream, &mut target).await?;
        Ok(())
    }
    #[cfg(not(feature = "client-reverse-tcp"))]
    {
        let _ = channel.close().await;
        anyhow::bail!("this chisel-client was built without reverse TCP forwarding support")
    }
}

async fn handle_outbound_socks_channel(channel: Channel<russh::client::Msg>) -> anyhow::Result<()> {
    let mut stream = channel.into_stream();
    let destination = socks::accept_connect(&mut stream).await?;
    let mut target = connect_tcp_ipv4(&destination, "connect reverse socks target").await?;
    configure_tcp_stream(&target);
    let _ = pipe_bidirectional(&mut stream, &mut target).await?;
    Ok(())
}

#[cfg(feature = "client-udp")]
async fn handle_outbound_udp_channel(
    channel: Channel<russh::client::Msg>,
    destination: String,
) -> anyhow::Result<()> {
    let destination = destination
        .strip_suffix("/udp")
        .ok_or_else(|| anyhow::anyhow!("missing udp suffix"))?
        .to_string();
    if destination == "socks" {
        return handle_outbound_socks_udp_channel(channel).await;
    }
    let target = Arc::new(destination);
    let (mut read_half, write_half) = channel.split();
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::unbounded_channel::<UdpPacket>();
    let writer_task = tokio::spawn(async move {
        let mut writer = write_half.make_writer();
        let mut encoder = AsyncUdpPacketEncoder::new();
        while let Some(packet) = reply_rx.recv().await {
            if let Err(err) = encoder.write_packet(&mut writer, &packet).await {
                eprintln!("reverse udp reply encode failed: {err}");
                break;
            }
        }
    });
    let mut reader = read_half.make_reader();
    let mut decoder = AsyncUdpPacketDecoder::new();
    let mut flows: HashMap<String, UdpExitFlow> = HashMap::new();
    while let Some(packet) = decoder.read_packet(&mut reader).await? {
        evict_idle_udp_exit_flows(&mut flows, udp_deadline());
        if !flows.contains_key(&packet.src) {
            let socket =
                Arc::new(connect_udp_target(target.as_str(), "connect reverse udp target").await?);
            let reader_socket = socket.clone();
            let reply_src = packet.src.clone();
            let replies = reply_tx.clone();
            let reader_task = tokio::spawn(async move {
                read_udp_exit_replies(reader_socket, reply_src, replies).await;
            });
            flows.insert(
                packet.src.clone(),
                UdpExitFlow {
                    socket,
                    reader_task,
                    last_used: Instant::now(),
                },
            );
        }
        let flow = flows.get_mut(&packet.src).expect("flow inserted above");
        flow.last_used = Instant::now();
        flow.socket.send(&packet.payload).await?;
    }
    abort_udp_exit_flows(flows);
    writer_task.abort();
    Ok(())
}

#[cfg(feature = "client-udp")]
async fn handle_outbound_socks_udp_channel(
    channel: Channel<russh::client::Msg>,
) -> anyhow::Result<()> {
    let (mut read_half, write_half) = channel.split();
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::unbounded_channel::<UdpPacket>();
    let writer_task = tokio::spawn(async move {
        let mut writer = write_half.make_writer();
        let mut encoder = AsyncUdpPacketEncoder::new();
        while let Some(packet) = reply_rx.recv().await {
            if let Err(err) = encoder.write_packet(&mut writer, &packet).await {
                eprintln!("reverse socks udp reply encode failed: {err}");
                break;
            }
        }
    });
    let mut reader = read_half.make_reader();
    let mut decoder = AsyncUdpPacketDecoder::new();
    let mut ipv4_socket = None;
    let mut ipv6_socket = None;
    let mut resolved_targets: HashMap<String, Vec<SocketAddr>> = HashMap::new();
    let mut send_error_log: HashMap<String, Instant> = HashMap::new();
    let mut reader_tasks = Vec::new();
    while let Some(packet) = decoder.read_packet(&mut reader).await? {
        let target = packet.src.clone();
        let addrs = match resolve_cached_udp_target_addrs(&mut resolved_targets, &target).await {
            Ok(addrs) => addrs,
            Err(err) => {
                log_reverse_socks_udp_target_error(&mut send_error_log, &target, &err);
                continue;
            }
        };
        let mut sent = false;
        let mut last_err = None;
        for addr in addrs {
            let socket = if addr.is_ipv6() {
                ensure_udp_reply_socket(
                    &mut ipv6_socket,
                    "[::]:0",
                    reply_tx.clone(),
                    &mut reader_tasks,
                    "reverse socks udp",
                )
                .await?
            } else {
                ensure_udp_reply_socket(
                    &mut ipv4_socket,
                    "0.0.0.0:0",
                    reply_tx.clone(),
                    &mut reader_tasks,
                    "reverse socks udp",
                )
                .await?
            };
            match socket.send_to(&packet.payload, addr).await {
                Ok(_) => {
                    sent = true;
                    break;
                }
                Err(err) => last_err = Some(anyhow::Error::new(err)),
            }
        }
        if !sent {
            let err = last_err
                .unwrap_or_else(|| {
                    anyhow::anyhow!("resolve udp target {target}: no usable addresses")
                })
                .context(format!("send reverse socks udp target {target}"));
            log_reverse_socks_udp_target_error(&mut send_error_log, &target, &err);
        }
    }
    for task in reader_tasks {
        task.abort();
    }
    writer_task.abort();
    Ok(())
}

#[cfg(feature = "client-udp")]
async fn connect_udp_target(target: &str, action: &str) -> anyhow::Result<UdpSocket> {
    let addrs = resolve_udp_target_addrs(target).await?;
    if addrs.is_empty() {
        anyhow::bail!("resolve udp target {target}: no addresses found");
    }

    let mut last_err = None;
    for addr in addrs {
        let bind_addr = if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        match UdpSocket::bind(bind_addr).await {
            Ok(socket) => match socket.connect(addr).await {
                Ok(()) => return Ok(socket),
                Err(err) => last_err = Some(anyhow::Error::new(err)),
            },
            Err(err) => last_err = Some(anyhow::Error::new(err)),
        }
    }

    Err(last_err
        .unwrap_or_else(|| anyhow::anyhow!("resolve udp target {target}: no usable addresses"))
        .context(format!("{action} {target}")))
}

#[cfg(feature = "client-udp")]
async fn resolve_udp_target_addrs(target: &str) -> anyhow::Result<Vec<SocketAddr>> {
    crate::net::ipv4::resolve_ipv4_addrs(target)
        .await
        .with_context(|| format!("resolve udp target {target}"))
}

#[cfg(feature = "client-udp")]
async fn resolve_cached_udp_target_addrs(
    cache: &mut HashMap<String, Vec<SocketAddr>>,
    target: &str,
) -> anyhow::Result<Vec<SocketAddr>> {
    if let Some(addrs) = cache.get(target) {
        return Ok(addrs.clone());
    }
    let addrs = resolve_udp_target_addrs(target).await?;
    cache.insert(target.to_string(), addrs.clone());
    Ok(addrs)
}

#[cfg(feature = "client-udp")]
async fn ensure_udp_reply_socket(
    slot: &mut Option<Arc<UdpSocket>>,
    bind_addr: &str,
    replies: tokio::sync::mpsc::UnboundedSender<UdpPacket>,
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
    label: &'static str,
) -> anyhow::Result<Arc<UdpSocket>> {
    if let Some(socket) = slot {
        return Ok(socket.clone());
    }
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    let reader_socket = socket.clone();
    tasks.push(tokio::spawn(async move {
        read_multi_target_udp_replies(reader_socket, replies, label).await;
    }));
    *slot = Some(socket.clone());
    Ok(socket)
}

#[cfg(feature = "client-udp")]
async fn read_multi_target_udp_replies(
    socket: Arc<UdpSocket>,
    replies: tokio::sync::mpsc::UnboundedSender<UdpPacket>,
    label: &'static str,
) {
    let mut buf = vec![0u8; udp_max_size()];
    loop {
        match tokio::time::timeout(udp_deadline(), socket.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if replies
                    .send(UdpPacket {
                        src: src.to_string(),
                        payload: buf[..n].to_vec(),
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(Err(err)) => {
                eprintln!("{label} target recv failed: {err}");
                break;
            }
            Err(_) => break,
        }
    }
}

async fn send_config(
    session: &client::Handle<ChiselClient>,
    config: &ClientConfig,
) -> anyhow::Result<()> {
    let payload = ChiselConfig {
        version: BUILD_VERSION.to_string(),
        remotes: Remotes(config.remotes.clone()),
    }
    .encode();
    let (ok, reply) = session.global_request_raw(CONFIG_REQUEST, payload).await?;
    if !ok {
        if reply.is_empty() {
            anyhow::bail!("Config verification failed");
        }
        anyhow::bail!("{}", String::from_utf8_lossy(&reply));
    }
    Ok(())
}

#[cfg(feature = "client-listen")]
async fn bind_forward_remotes(state: SessionState, remotes: Vec<Remote>) -> anyhow::Result<()> {
    let stdio_remotes: Vec<_> = remotes
        .iter()
        .filter(|r| !r.reverse && r.stdio)
        .cloned()
        .collect();
    let udp_remotes: Vec<_> = remotes
        .iter()
        .filter(|r| !r.reverse && !r.stdio && r.local_proto == "udp")
        .cloned()
        .collect();
    let forward_remotes: Vec<_> = remotes
        .into_iter()
        .filter(|r| !r.reverse && !r.stdio && r.local_proto == "tcp")
        .collect();
    if let Some(remote) = stdio_remotes.into_iter().next() {
        if !forward_remotes.is_empty() {
            anyhow::bail!("stdio cannot be combined with listening remotes");
        }
        let stdin = tokio::io::stdin();
        let stdout = tokio::io::stdout();
        let session = wait_for_session(&state).await?;
        return forward_stdio_with_session(session.as_ref(), remote, stdin, stdout).await;
    }
    if forward_remotes.is_empty() && udp_remotes.is_empty() {
        std::future::pending::<()>().await;
        return Ok(());
    }
    for remote in udp_remotes.iter().chain(forward_remotes.iter()) {
        if !remote.can_listen() {
            anyhow::bail!("Client cannot listen on {remote}");
        }
    }

    let mut tasks = Vec::new();
    for remote in udp_remotes {
        let socket = Arc::new(
            UdpSocket::bind(remote.local())
                .await
                .with_context(|| format!("listen udp {}", remote.local()))?,
        );
        let state = state.clone();
        tasks.push(tokio::spawn(async move {
            bind_udp_remote(state, socket, remote).await
        }));
    }
    for remote in forward_remotes {
        let listener = TcpListener::bind(remote.local())
            .await
            .with_context(|| format!("listen {}", remote.local()))?;
        let state = state.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await?;
                let state = state.clone();
                let destination = if remote.socks {
                    None
                } else {
                    Some(remote.remote())
                };
                tokio::spawn(async move {
                    if let Err(err) = handle_inbound_tcp(state, socket, destination).await
                        && !is_probe_disconnect(&err)
                    {
                        eprintln!("tcp forward failed: {err}");
                    }
                });
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }));
    }

    for task in tasks {
        task.await??;
    }
    Ok(())
}

#[cfg(feature = "client-udp")]
fn udp_deadline() -> Duration {
    chisel_env_duration("UDP_DEADLINE", Duration::from_secs(15))
}

#[cfg(feature = "client-udp")]
fn udp_max_size() -> usize {
    chisel_env_int("UDP_MAX_SIZE", 9012)
}

fn ssh_timeout() -> Duration {
    chisel_env_duration("SSH_TIMEOUT", Duration::from_secs(30))
}

fn ws_timeout() -> Duration {
    chisel_env_duration("WS_TIMEOUT", Duration::from_secs(45))
}

fn config_timeout() -> Duration {
    chisel_env_duration("CONFIG_TIMEOUT", Duration::from_secs(10))
}

fn ssh_window_size() -> u32 {
    chisel_env_int("SSH_WINDOW_SIZE", 8 * 1024 * 1024).min(u32::MAX as usize) as u32
}

fn ssh_limits() -> Limits {
    Limits::new(
        chisel_env_int("SSH_REKEY_WRITE_LIMIT", 1 << 30).min(1 << 30),
        chisel_env_int("SSH_REKEY_READ_LIMIT", 1 << 30).min(1 << 30),
        chisel_env_duration("SSH_REKEY_TIME_LIMIT", Duration::from_secs(3600)),
    )
}

fn chisel_preferred() -> russh::Preferred {
    let mut preferred = russh::Preferred::default();
    preferred.kex = Cow::Owned(vec![
        russh::kex::CURVE25519,
        russh::kex::CURVE25519_PRE_RFC_8731,
        russh::kex::MLKEM768X25519_SHA256,
        russh::kex::DH_GEX_SHA256,
        russh::kex::DH_G18_SHA512,
        russh::kex::DH_G17_SHA512,
        russh::kex::DH_G16_SHA512,
        russh::kex::DH_G15_SHA512,
        russh::kex::DH_G14_SHA256,
        russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
        russh::kex::EXTENSION_SUPPORT_AS_SERVER,
        russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
    ]);
    preferred
}

fn ssh_max_packet_size() -> u32 {
    chisel_env_int("SSH_MAX_PACKET_SIZE", 65_535).min(65_535) as u32
}

fn ssh_channel_buffer_size() -> usize {
    chisel_env_int("SSH_CHANNEL_BUFFER_SIZE", 512)
}

fn tcp_nodelay_enabled() -> bool {
    chisel_env_int("TCP_NODELAY", 1) != 0
}

fn configure_tcp_stream(stream: &TcpStream) {
    if tcp_nodelay_enabled() {
        let _ = stream.set_nodelay(true);
    }
}

#[cfg(feature = "client-udp")]
fn log_reverse_socks_udp_target_error(
    errors: &mut HashMap<String, Instant>,
    target: &str,
    err: &anyhow::Error,
) {
    let now = Instant::now();
    if errors
        .get(target)
        .is_none_or(|last| now.duration_since(*last) >= Duration::from_secs(30))
    {
        eprintln!("reverse socks udp target {target} failed: {err:#}");
        errors.insert(target.to_string(), now);
    }
}

#[cfg(all(feature = "client-udp", feature = "client-listen"))]
async fn bind_udp_remote(
    state: SessionState,
    socket: Arc<UdpSocket>,
    remote: Remote,
) -> anyhow::Result<()> {
    bind_udp_remote_with_idle_timeout(state, socket, remote, udp_deadline()).await
}

#[cfg(all(feature = "client-udp", feature = "client-listen"))]
async fn bind_udp_remote_with_idle_timeout(
    state: SessionState,
    socket: Arc<UdpSocket>,
    remote: Remote,
    _idle_timeout: Duration,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; udp_max_size()];
    loop {
        let (n, src) = socket.recv_from(&mut buf).await?;
        let initial = UdpPacket {
            src: src.to_string(),
            payload: buf[..n].to_vec(),
        };
        let session = wait_for_session(&state).await?;
        let channel = session
            .channel_open_unknown_raw(
                SSH_CHANNEL_TYPE,
                channel_extra_for_destination(&format!("{}/udp", remote.remote())),
            )
            .await
            .with_context(|| format!("open udp chisel channel {}", remote.remote()))?;
        if let Err(err) = run_udp_remote_channel(socket.clone(), channel, initial).await {
            eprintln!("udp channel failed, flow reset: {err}");
        }
    }
}

#[cfg(all(feature = "client-udp", feature = "client-listen"))]
async fn run_udp_remote_channel(
    socket: Arc<UdpSocket>,
    channel: Channel<russh::client::Msg>,
    initial: UdpPacket,
) -> anyhow::Result<()> {
    let (mut read_half, write_half) = channel.split();
    let reply_socket = socket.clone();
    let mut reader_task = tokio::spawn(async move {
        let mut reader = read_half.make_reader();
        let mut decoder = AsyncUdpPacketDecoder::new();
        while let Some(packet) = decoder.read_packet(&mut reader).await? {
            reply_socket
                .send_to(&packet.payload, packet.src.as_str())
                .await?;
        }
        Ok::<(), anyhow::Error>(())
    });
    let mut writer = write_half.make_writer();
    let mut encoder = AsyncUdpPacketEncoder::new();
    encoder.write_packet(&mut writer, &initial).await?;
    let mut buf = vec![0u8; udp_max_size()];
    loop {
        tokio::select! {
            result = &mut reader_task => {
                return result?;
            }
            packet = socket.recv_from(&mut buf) => {
                let (n, src) = packet?;
                encoder
                    .write_packet(
                        &mut writer,
                        &UdpPacket {
                            src: src.to_string(),
                            payload: buf[..n].to_vec(),
                        },
                    )
                    .await?;
            }
        }
    }
}

#[cfg(feature = "client-udp")]
struct UdpExitFlow {
    socket: Arc<UdpSocket>,
    reader_task: tokio::task::JoinHandle<()>,
    last_used: Instant,
}

#[cfg(feature = "client-udp")]
async fn read_udp_exit_replies(
    socket: Arc<UdpSocket>,
    src: String,
    replies: tokio::sync::mpsc::UnboundedSender<UdpPacket>,
) {
    let mut buf = vec![0u8; udp_max_size()];
    loop {
        match tokio::time::timeout(udp_deadline(), socket.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                if replies
                    .send(UdpPacket {
                        src: src.clone(),
                        payload: buf[..n].to_vec(),
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(Err(err)) => {
                eprintln!("udp target recv failed: {err}");
                break;
            }
            Err(_) => break,
        }
    }
}

#[cfg(feature = "client-udp")]
fn evict_idle_udp_exit_flows(flows: &mut HashMap<String, UdpExitFlow>, idle_timeout: Duration) {
    let now = Instant::now();
    flows.retain(|_, flow| {
        let keep = now.duration_since(flow.last_used) <= idle_timeout;
        if !keep {
            flow.reader_task.abort();
        }
        keep
    });
}

#[cfg(feature = "client-udp")]
fn abort_udp_exit_flows(flows: HashMap<String, UdpExitFlow>) {
    for flow in flows.into_values() {
        flow.reader_task.abort();
    }
}

#[doc(hidden)]
#[cfg(feature = "client-stdio")]
pub async fn forward_stdio<R, W>(
    session: client::Handle<ChiselClient>,
    remote: Remote,
    stdin: R,
    stdout: W,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_stdio_with_session(&session, remote, stdin, stdout).await
}

#[cfg(feature = "client-stdio")]
async fn forward_stdio_with_session<R, W>(
    session: &ClientSession,
    remote: Remote,
    stdin: R,
    stdout: W,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let destination = remote.remote();
    let channel = session
        .channel_open_unknown_raw(
            SSH_CHANNEL_TYPE,
            channel_extra_for_destination(&destination),
        )
        .await
        .with_context(|| format!("open stdio chisel channel {destination}"))?;
    pipe_stdio_channel(stdin, stdout, channel).await
}

#[cfg(feature = "client-stdio")]
async fn pipe_stdio_channel<R, W>(
    mut stdin: R,
    mut stdout: W,
    channel: Channel<russh::client::Msg>,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut channel_stream = channel.into_stream();
    let mut stdio = tokio::io::join(&mut stdin, &mut stdout);
    let _ = pipe_bidirectional(&mut stdio, &mut channel_stream).await?;
    Ok(())
}

#[cfg(feature = "client-listen")]
async fn handle_inbound_tcp(
    state: SessionState,
    mut socket: TcpStream,
    destination: Option<String>,
) -> anyhow::Result<()> {
    configure_tcp_stream(&socket);
    let destination = match destination {
        Some(destination) => destination,
        None => match socks::accept_request(&mut socket).await? {
            socks::SocksRequest::Connect(destination) => {
                socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                destination
            }
            socks::SocksRequest::UdpAssociate => {
                return handle_socks_udp_associate(state, socket).await;
            }
        },
    };
    let session = wait_for_session(&state).await?;
    let channel = session
        .channel_open_unknown_raw(
            SSH_CHANNEL_TYPE,
            channel_extra_for_destination(&destination),
        )
        .await
        .with_context(|| format!("open chisel channel {destination}"))?;
    pipe_channel(&mut socket, channel).await
}

#[cfg(all(feature = "client-udp", feature = "client-listen"))]
async fn handle_socks_udp_associate(
    state: SessionState,
    mut control: TcpStream,
) -> anyhow::Result<()> {
    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    socks::write_udp_associate_reply(&mut control, relay.local_addr()?).await?;
    let relay_task = tokio::spawn(bind_socks_udp_relay(state, relay));
    let mut buf = [0u8; 1];
    let _ = control.read(&mut buf).await;
    relay_task.abort();
    Ok(())
}

#[cfg(all(feature = "client-udp", feature = "client-listen"))]
struct SocksUdpFlow {
    writer: Box<dyn AsyncWrite + Send + Unpin>,
    encoder: AsyncUdpPacketEncoder,
    last_used: Instant,
}

#[cfg(all(feature = "client-udp", feature = "client-listen"))]
async fn bind_socks_udp_relay(state: SessionState, relay: Arc<UdpSocket>) -> anyhow::Result<()> {
    bind_socks_udp_relay_with_idle_timeout(state, relay, udp_deadline()).await
}

#[cfg(all(feature = "client-udp", feature = "client-listen"))]
async fn bind_socks_udp_relay_with_idle_timeout(
    state: SessionState,
    relay: Arc<UdpSocket>,
    idle_timeout: Duration,
) -> anyhow::Result<()> {
    let mut flows: HashMap<(SocketAddr, String), SocksUdpFlow> = HashMap::new();
    let mut buf = vec![0u8; udp_max_size()];
    loop {
        let (n, client_addr) = relay.recv_from(&mut buf).await?;
        evict_idle_socks_flows(&mut flows, idle_timeout);
        let datagram = socks::decode_udp_datagram(&buf[..n])?;
        let key = (client_addr, datagram.destination.clone());
        if !flows.contains_key(&key) {
            let session = wait_for_session(&state).await?;
            let destination = format!("{}/udp", datagram.destination);
            let channel = session
                .channel_open_unknown_raw(
                    SSH_CHANNEL_TYPE,
                    channel_extra_for_destination(&destination),
                )
                .await
                .with_context(|| format!("open socks udp chisel channel {destination}"))?;
            let (mut read_half, write_half) = channel.split();
            let reply_socket = relay.clone();
            tokio::spawn(async move {
                let mut reader = read_half.make_reader();
                let mut decoder = AsyncUdpPacketDecoder::new();
                loop {
                    match decoder.read_packet(&mut reader).await {
                        Ok(Some(packet)) => {
                            match socks::encode_udp_datagram(&packet.src, &packet.payload) {
                                Ok(reply) => {
                                    if let Err(err) =
                                        reply_socket.send_to(&reply, client_addr).await
                                    {
                                        eprintln!("socks udp reply send failed: {err}");
                                        break;
                                    }
                                }
                                Err(err) => {
                                    eprintln!("socks udp reply encode failed: {err}");
                                    break;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            eprintln!("socks udp reply decode failed: {err}");
                            break;
                        }
                    }
                }
            });
            flows.insert(
                key.clone(),
                SocksUdpFlow {
                    writer: Box::new(write_half.make_writer()),
                    encoder: AsyncUdpPacketEncoder::new(),
                    last_used: Instant::now(),
                },
            );
        }
        let flow = flows.get_mut(&key).expect("flow inserted above");
        flow.last_used = Instant::now();
        if let Err(err) = flow
            .encoder
            .write_packet(
                &mut flow.writer,
                &UdpPacket {
                    src: datagram.destination.clone(),
                    payload: datagram.payload,
                },
            )
            .await
        {
            flows.remove(&key);
            eprintln!("socks udp channel write failed, flow reset: {err}");
        }
    }
}

#[cfg(all(feature = "client-udp", feature = "client-listen"))]
fn evict_idle_socks_flows(
    flows: &mut HashMap<(SocketAddr, String), SocksUdpFlow>,
    idle_timeout: Duration,
) {
    let now = Instant::now();
    flows.retain(|_, flow| now.duration_since(flow.last_used) <= idle_timeout);
}

#[cfg(feature = "client-listen")]
async fn pipe_channel(
    socket: &mut TcpStream,
    channel: Channel<russh::client::Msg>,
) -> anyhow::Result<()> {
    let mut channel_stream = channel.into_stream();
    let _ = pipe_bidirectional(socket, &mut channel_stream).await?;
    Ok(())
}

#[cfg(feature = "client-listen")]
async fn wait_for_session(state: &SessionState) -> anyhow::Result<Arc<ClientSession>> {
    let mut receiver = state.subscribe();
    loop {
        if let Some(session) = state.current().await {
            return Ok(session);
        }
        receiver
            .changed()
            .await
            .map_err(|_| anyhow::anyhow!("session manager stopped"))?;
    }
}

#[cfg(feature = "client-listen")]
fn is_probe_disconnect(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            )
        })
    })
}

fn websocket_url(server: &str) -> anyhow::Result<String> {
    let with_scheme = if server.starts_with("http://")
        || server.starts_with("https://")
        || server.starts_with("ws://")
        || server.starts_with("wss://")
    {
        server.to_string()
    } else {
        format!("http://{server}")
    };
    let (scheme, rest) = with_scheme
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("server URL missing scheme"))?;
    let secure = matches!(scheme, "https" | "wss");
    if !matches!(scheme, "http" | "https" | "ws" | "wss") {
        anyhow::bail!("unsupported server URL scheme: {scheme}");
    }
    let (authority, path) = split_authority_path(rest)?;
    let authority = authority_with_default_port(authority, if secure { 443 } else { 80 })?;
    Ok(format!(
        "{}://{}{}",
        if secure { "wss" } else { "ws" },
        authority,
        path
    ))
}

fn websocket_request(url: &str, config: &ClientConfig) -> anyhow::Result<Request<()>> {
    let mut request: Request<()> = url.into_client_request()?;
    request.headers_mut().insert(
        http::header::SEC_WEBSOCKET_PROTOCOL,
        crate::protocol::PROTOCOL_VERSION.parse()?,
    );
    #[cfg(not(feature = "client-headers"))]
    if !config.headers.is_empty() {
        anyhow::bail!("this chisel-client was built without custom header support");
    }
    #[cfg(feature = "client-headers")]
    for (name, value) in &config.headers {
        request.headers_mut().insert(
            http::header::HeaderName::from_bytes(name.as_bytes())?,
            http::header::HeaderValue::from_str(value)?,
        );
    }
    Ok(request)
}

fn websocket_target(url: &str) -> anyhow::Result<String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("server URL missing scheme"))?;
    let (authority, _) = split_authority_path(rest)?;
    let (host, port) = authority_host_port(authority)?;
    let port = port.unwrap_or(if scheme == "wss" { 443 } else { 80 });
    Ok(format_host_port(&host, port))
}

fn split_authority_path(rest: &str) -> anyhow::Result<(&str, &str)> {
    let idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..idx];
    if authority.is_empty() {
        anyhow::bail!("server URL missing host");
    }
    if authority.contains('@') {
        anyhow::bail!("server URL userinfo is not supported");
    }
    let path = match rest.as_bytes().get(idx).copied() {
        Some(b'/') => &rest[idx..],
        Some(b'?') | Some(b'#') => "/",
        _ => "/",
    };
    Ok((authority, path))
}

fn authority_with_default_port(authority: &str, default_port: u16) -> anyhow::Result<String> {
    let (host, port) = authority_host_port(authority)?;
    Ok(format_host_port(&host, port.unwrap_or(default_port)))
}

fn authority_host_port(authority: &str) -> anyhow::Result<(String, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 host in server URL"))?;
        let host = rest[..end].to_string();
        let tail = &rest[end + 1..];
        let port = if let Some(port) = tail.strip_prefix(':') {
            Some(port.parse()?)
        } else if tail.is_empty() {
            None
        } else {
            anyhow::bail!("invalid server URL authority");
        };
        return Ok((host, port));
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return Ok((authority.to_string(), None));
    };
    if host.contains(':') {
        anyhow::bail!("IPv6 server hosts must be bracketed");
    }
    Ok((host.to_string(), Some(port.parse()?)))
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(feature = "client-tls")]
fn websocket_host(url: &str) -> anyhow::Result<String> {
    let (_, rest) = url
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("server URL missing scheme"))?;
    let (authority, _) = split_authority_path(rest)?;
    authority_host_port(authority).map(|(host, _)| host)
}

#[cfg(feature = "client-tls")]
fn tls_connector(config: &ClientConfig) -> anyhow::Result<TlsConnector> {
    let roots = if let Some(ca) = &config.tls_ca {
        load_root_store(ca)?
    } else {
        rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.into(),
        }
    };
    let builder = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)?
    .with_root_certificates(roots);
    let mut tls = match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => {
            builder.with_client_auth_cert(load_certs(cert)?, load_private_key(key)?)?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => anyhow::bail!("Please specify client BOTH tls-cert and tls-key"),
    };
    if config.tls_skip_verify {
        tls.dangerous()
            .set_certificate_verifier(Arc::new(NoCertificateVerification));
    }
    Ok(TlsConnector::from(Arc::new(tls)))
}

#[cfg(feature = "client-tls")]
fn load_certs(path: &str) -> anyhow::Result<Vec<rustls_pki_types::CertificateDer<'static>>> {
    let bytes = std::fs::read(path).with_context(|| format!("read TLS cert {path}"))?;
    rustls_pemfile::certs(&mut &bytes[..])
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parse TLS cert {path}"))
}

#[cfg(feature = "client-tls")]
fn load_private_key(path: &str) -> anyhow::Result<rustls_pki_types::PrivateKeyDer<'static>> {
    let bytes = std::fs::read(path).with_context(|| format!("read TLS key {path}"))?;
    rustls_pemfile::private_key(&mut &bytes[..])
        .with_context(|| format!("parse TLS key {path}"))?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {path}"))
}

#[cfg(feature = "client-tls")]
fn load_root_store(path: &str) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    add_root_store_path(&mut roots, path)?;
    if roots.is_empty() {
        anyhow::bail!("no valid CA certificates in {path}");
    }
    Ok(roots)
}

#[cfg(feature = "client-tls")]
fn add_root_store_path(roots: &mut rustls::RootCertStore, path: &str) -> anyhow::Result<()> {
    let metadata = std::fs::metadata(path).with_context(|| format!("read CA path {path}"))?;
    if metadata.is_dir() {
        for entry in std::fs::read_dir(path).with_context(|| format!("read CA directory {path}"))? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                let cert_path = entry.path();
                let cert_path = cert_path
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("CA path is not valid UTF-8"))?;
                add_root_certs(roots, cert_path, load_certs(cert_path)?)?;
            }
        }
        Ok(())
    } else {
        add_root_certs(roots, path, load_certs(path)?)
    }
}

#[cfg(feature = "client-tls")]
fn add_root_certs(
    roots: &mut rustls::RootCertStore,
    path: &str,
    certs: Vec<rustls_pki_types::CertificateDer<'static>>,
) -> anyhow::Result<()> {
    let (valid, invalid) = roots.add_parsable_certificates(certs);
    if valid == 0 {
        anyhow::bail!("no valid CA certificates in {path}");
    }
    if invalid > 0 {
        eprintln!("ignored {invalid} invalid CA certificates in {path}");
    }
    Ok(())
}

#[cfg(feature = "client-tls")]
fn tls_server_name(
    url: &str,
    config: &ClientConfig,
) -> anyhow::Result<rustls_pki_types::ServerName<'static>> {
    let name = match &config.tls_server_name {
        Some(name) => name.clone(),
        None => websocket_host(url)?,
    };
    rustls_pki_types::ServerName::try_from(name)
        .map_err(|err| anyhow::anyhow!("invalid TLS server name: {err}"))
}

#[cfg(feature = "client-tls")]
#[derive(Debug)]
struct NoCertificateVerification;

#[cfg(feature = "client-tls")]
impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}
